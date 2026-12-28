package relay

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"sync"
	"time"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
	"github.com/coder/websocket"
	"github.com/google/uuid"
)

// ==============================
// 导出配置、默认参数与票据代理结构
// ==============================

// TicketBroker 默认运行参数常量（依据 design/0004 §四.2–§四.4、design/0085 与 runbook/0001 §5.4）。
const (
	DefaultTicketTTL            = 30 * time.Second // 一次性票据绝对有效期（30 秒）
	DefaultPairTimeout          = 15 * time.Second // 半开配对超时窗口（15 秒，触发关闭码 4408）
	DefaultMaxTunnelsPerAccount = 32               // 单账号最大并发活跃隧道配额（按 design/0085 由 16 扩容至 32）
	DefaultSweepInterval        = 5 * time.Second  // 后台清理过期未消费票据槽的巡检间隔
	DefaultMaxFrameBytes        = 4 * 1024 * 1024  // 数据面单帧上限（4 MiB）
	DefaultHeartbeatInterval    = 20 * time.Second // 数据面 WebSocket 协议层 Ping 保活间隔

	ticketEntropyBytes = 32 // 一次性票据随机熵字节数
)

// BrokerConfig 控制 [TicketBroker] 的票据寿命、半开配对窗口、配额上限、帧限制与测试探针。
type BrokerConfig struct {
	TicketTTL            time.Duration // 一次性票据绝对有效期（默认 30s）
	PairTimeout          time.Duration // 一侧到达后等待对侧的半开配对超时窗口（默认 15s）
	MaxTunnelsPerAccount int           // 单账号允许的最大并发中继隧道数（默认 32）
	SweepInterval        time.Duration // 后台清扫未使用过期票据的周期（默认 5s）
	MaxFrameBytes        int64         // 数据面单条二进制帧最大字节数（默认 4 MiB）
	HeartbeatInterval    time.Duration // 数据面 WebSocket 协议层 Ping 保活间隔（默认 20s）
	Tap                  TapFunc       // 可选只读密文探针（生产环境必须保持 nil）
}

// TicketBroker 管理一次性双侧中继票据签发、单账号并发配额、任意先后到达配对以及活跃盲转发隧道索引
// （依据 design/0004 §四.2 状态机）。
type TicketBroker struct {
	cfg BrokerConfig // 不可变票据代理配置

	mu        sync.Mutex                                   // 保护槽位状态与所有索引表
	closed    bool                                         // 标记代理是否已关闭
	userQuota map[string]int                               // 按 user_id 统计的已占用并发隧道配额
	bySession map[string]*tunnelSlot                       // 按 session_id 索引的槽位表
	byTicket  map[string]ticketEntry                       // 按未消费明文票据索引的入口表
	byToken   map[string]map[string]*tunnelSlot            // 按 relay_token_id 索引的级联清理表
	byNode    map[contracts.NodeKey]map[string]*tunnelSlot // 按 (user_id, daemon_id) 索引的级联清理表

	stopCh    chan struct{}  // 停止后台清理协程的广播信号
	closeOnce sync.Once      // 确保 Close 仅执行一次
	sweepWG   sync.WaitGroup // 等待后台 sweepLoop 退出
	activeWG  sync.WaitGroup // 等待所有在途盲转发收尾退出
}

// NewTicketBroker 创建并启动带后台过期清扫协程的 [TicketBroker]。
func NewTicketBroker(cfg BrokerConfig) *TicketBroker {
	if cfg.TicketTTL <= 0 {
		cfg.TicketTTL = DefaultTicketTTL
	}
	if cfg.PairTimeout <= 0 {
		cfg.PairTimeout = DefaultPairTimeout
	}
	if cfg.MaxTunnelsPerAccount <= 0 {
		cfg.MaxTunnelsPerAccount = DefaultMaxTunnelsPerAccount
	}
	if cfg.SweepInterval <= 0 {
		cfg.SweepInterval = DefaultSweepInterval
	}
	if cfg.MaxFrameBytes <= 0 {
		cfg.MaxFrameBytes = DefaultMaxFrameBytes
	}
	if cfg.HeartbeatInterval == 0 {
		cfg.HeartbeatInterval = DefaultHeartbeatInterval
	}

	b := &TicketBroker{
		cfg:       cfg,
		userQuota: make(map[string]int),
		bySession: make(map[string]*tunnelSlot),
		byTicket:  make(map[string]ticketEntry),
		byToken:   make(map[string]map[string]*tunnelSlot),
		byNode:    make(map[contracts.NodeKey]map[string]*tunnelSlot),
		stopCh:    make(chan struct{}),
	}

	b.sweepWG.Add(1)
	go b.sweepLoop()
	return b
}

// IssuePair 校验并预占指定账号的并发隧道配额，签发一对高熵 32 字节 Base64URL Raw 一次性票据。
// 若该账号已达到并发上限则返回 [contracts.ErrTunnelQuotaExceeded]。
func (b *TicketBroker) IssuePair(userID, daemonID, relayTokenID string) (contracts.RelaySessionTicket, error) {
	if userID == "" || daemonID == "" {
		return contracts.RelaySessionTicket{}, fmt.Errorf("%w: user_id and daemon_id cannot be empty", contracts.ErrInvalidArgument)
	}

	clientTicket, err := generateRandomTicket()
	if err != nil {
		return contracts.RelaySessionTicket{}, err
	}
	daemonTicket, err := generateRandomTicket()
	if err != nil {
		return contracts.RelaySessionTicket{}, err
	}

	now := time.Now()
	expiresAt := now.Add(b.cfg.TicketTTL)
	sessionID := uuid.NewString()

	slot := &tunnelSlot{
		sessionID:    sessionID,
		userID:       userID,
		daemonID:     daemonID,
		relayTokenID: relayTokenID,
		clientTicket: clientTicket,
		daemonTicket: daemonTicket,
		expiresAt:    expiresAt,
		state:        slotPending,
		pairedCh:     make(chan struct{}),
		cancelCh:     make(chan struct{}),
		doneCh:       make(chan struct{}),
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return contracts.RelaySessionTicket{}, fmt.Errorf("%w: ticket broker is closed", contracts.ErrNodeOffline)
	}
	if b.userQuota[userID] >= b.cfg.MaxTunnelsPerAccount {
		return contracts.RelaySessionTicket{}, contracts.ErrTunnelQuotaExceeded
	}

	b.userQuota[userID]++
	b.bySession[sessionID] = slot
	b.byTicket[clientTicket] = ticketEntry{slot: slot, side: contracts.RelaySideClient}
	b.byTicket[daemonTicket] = ticketEntry{slot: slot, side: contracts.RelaySideDaemon}

	if relayTokenID != "" {
		tokenSet := b.byToken[relayTokenID]
		if tokenSet == nil {
			tokenSet = make(map[string]*tunnelSlot)
			b.byToken[relayTokenID] = tokenSet
		}
		tokenSet[sessionID] = slot
	}

	nodeKey := contracts.NodeKey{UserID: userID, DaemonID: daemonID}
	nodeSet := b.byNode[nodeKey]
	if nodeSet == nil {
		nodeSet = make(map[string]*tunnelSlot)
		b.byNode[nodeKey] = nodeSet
	}
	nodeSet[sessionID] = slot

	return contracts.RelaySessionTicket{
		SessionID:    sessionID,
		UserID:       userID,
		DaemonID:     daemonID,
		RelayTokenID: relayTokenID,
		ClientTicket: clientTicket,
		DaemonTicket: daemonTicket,
		ExpiresAtMs:  expiresAt.UnixMilli(),
	}, nil
}

// CancelSession 取消尚未进入转发态的票据槽，唤醒任何等待中的先到达方并精确归还配额。
func (b *TicketBroker) CancelSession(sessionID string) {
	if sessionID == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	slot, ok := b.bySession[sessionID]
	if !ok {
		return
	}
	b.abortSlotLocked(slot)
}

// ClaimedTicket 表示在 WebSocket 升级前已完成原子核销的一次性票据句柄。
// 调用方在 websocket.Accept 成功后必须调用 [ClaimedTicket.Pipe]；若升级失败则必须调用 [ClaimedTicket.Release]。
type ClaimedTicket struct {
	broker *TicketBroker       // 所属票据代理
	slot   *tunnelSlot         // 关联的中继配对槽位
	side   contracts.RelaySide // 当前已核销票据对应的端侧角色（client / daemon）
	used   sync.Once           // 保证 Pipe 与 Release 之间互斥且至多生效一次
}

// ClaimTicket 在 WebSocket Upgrade 前原子校验并一次性消费 ticket。
// 若票据不存在、已消费、已过期或接入侧不匹配，返回 [contracts.ErrUnauthorized]，便于 HTTP 层直接返回 401。
func (b *TicketBroker) ClaimTicket(side contracts.RelaySide, ticket string) (*ClaimedTicket, error) {
	if side != contracts.RelaySideClient && side != contracts.RelaySideDaemon {
		return nil, contracts.ErrUnauthorized
	}
	if ticket == "" {
		return nil, contracts.ErrUnauthorized
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	entry, ok := b.byTicket[ticket]
	if !ok || entry.side != side {
		return nil, contracts.ErrUnauthorized
	}
	delete(b.byTicket, ticket)

	slot := entry.slot
	if b.closed || slot.state == slotClosed || slot.state == slotActive {
		return nil, contracts.ErrUnauthorized
	}
	if time.Now().After(slot.expiresAt) {
		b.abortSlotLocked(slot)
		return nil, contracts.ErrUnauthorized
	}
	return &ClaimedTicket{
		broker: b,
		slot:   slot,
		side:   side,
	}, nil
}

// Release 在 WebSocket Upgrade 失败时中止关联槽位并归还账号并发配额。
func (c *ClaimedTicket) Release() {
	if c == nil || c.broker == nil || c.slot == nil {
		return
	}
	c.used.Do(func() {
		c.broker.mu.Lock()
		c.broker.abortSlotLocked(c.slot)
		c.broker.mu.Unlock()
	})
}

// Pipe 将已升级的 WebSocket 连接接入已核销的票据槽并执行配对与 1:1 盲转发。
func (c *ClaimedTicket) Pipe(ctx context.Context, conn *websocket.Conn) error {
	if c == nil || c.broker == nil || c.slot == nil {
		return contracts.ErrUnauthorized
	}
	if conn == nil {
		c.Release()
		return fmt.Errorf("%w: websocket connection cannot be nil", contracts.ErrInvalidArgument)
	}
	var pipeErr error
	entered := false
	c.used.Do(func() {
		entered = true
		pipeErr = c.broker.attachClaimedSlot(ctx, c.slot, c.side, conn)
	})
	if !entered {
		return contracts.ErrUnauthorized
	}
	return pipeErr
}

// AttachAndPipe 原子消费一次性票据并完成双侧配对与 1:1 二进制盲转发。
//
// 行为契约：
//   - 票据不存在、已消费、已过期或接入侧不匹配时立即返回 [contracts.ErrUnauthorized]；
//   - 支持 Client 与 Daemon 任意先后到达：先到达方最多等待 PairTimeout（且不超过票据剩余寿命与 ctx）；
//   - 若半开等待超时，以关闭码 [contracts.WSCloseCodePairTimeout]（4408）关闭先到达方并返回 [contracts.ErrPairTimeout]；
//   - 双侧配对成功后，两端均阻塞至 1:1 盲转发结束并释放配额后返回，避免外层 HTTP Handler 过早退出。
func (b *TicketBroker) AttachAndPipe(ctx context.Context, side contracts.RelaySide, ticket string, conn *websocket.Conn) error {
	if conn == nil {
		return fmt.Errorf("%w: websocket connection cannot be nil", contracts.ErrInvalidArgument)
	}
	claimed, err := b.ClaimTicket(side, ticket)
	if err != nil {
		return err
	}
	return claimed.Pipe(ctx, conn)
}

func (b *TicketBroker) attachClaimedSlot(ctx context.Context, slot *tunnelSlot, side contracts.RelaySide, conn *websocket.Conn) error {
	b.activeWG.Add(1)
	defer b.activeWG.Done()

	b.mu.Lock()
	now := time.Now()
	if b.closed || slot.state == slotClosed || slot.state == slotActive {
		b.mu.Unlock()
		_ = conn.Close(websocket.StatusGoingAway, "relay ticket unavailable")
		_ = conn.CloseNow()
		return contracts.ErrUnauthorized
	}
	if now.After(slot.expiresAt) {
		b.abortSlotLocked(slot)
		b.mu.Unlock()
		_ = conn.Close(websocket.StatusPolicyViolation, "relay ticket expired")
		_ = conn.CloseNow()
		return contracts.ErrUnauthorized
	}

	switch slot.state {
	case slotPending:
		waitDur := b.cfg.PairTimeout
		if rem := slot.expiresAt.Sub(now); rem < waitDur {
			waitDur = rem
		}
		if waitDur <= 0 {
			b.abortSlotLocked(slot)
			b.mu.Unlock()
			_ = conn.Close(websocket.StatusCode(contracts.WSCloseCodePairTimeout), "relay pair timeout")
			_ = conn.CloseNow()
			return contracts.ErrPairTimeout
		}

		slot.state = slotWaiting
		slot.firstSide = side
		slot.firstConn = conn
		b.mu.Unlock()

		return b.waitAsFirstArrival(ctx, slot, conn, waitDur)

	case slotWaiting:
		if slot.firstSide == side || slot.firstConn == nil {
			b.abortSlotLocked(slot)
			b.mu.Unlock()
			_ = conn.Close(websocket.StatusPolicyViolation, "duplicate relay side")
			_ = conn.CloseNow()
			return contracts.ErrUnauthorized
		}

		var clientConn, daemonConn *websocket.Conn
		if slot.firstSide == contracts.RelaySideClient {
			clientConn = slot.firstConn
			daemonConn = conn
		} else {
			clientConn = conn
			daemonConn = slot.firstConn
		}

		pipeCtx, pipeCancel := context.WithCancel(ctx)
		slot.state = slotActive
		slot.pipeCancel = pipeCancel
		close(slot.pairedCh)
		b.mu.Unlock()

		return b.runPipeAsSecondArrival(pipeCtx, pipeCancel, slot, clientConn, daemonConn)

	default:
		b.mu.Unlock()
		_ = conn.Close(websocket.StatusPolicyViolation, "invalid relay slot state")
		_ = conn.CloseNow()
		return contracts.ErrUnauthorized
	}
}

// CloseActiveByTokenID 取消所有关联到指定 Relay 中心令牌的待配对票据槽及正在运行中的盲转发隧道。
func (b *TicketBroker) CloseActiveByTokenID(tokenID string) {
	if tokenID == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	slots := b.byToken[tokenID]
	if len(slots) == 0 {
		return
	}
	snapshot := make([]*tunnelSlot, 0, len(slots))
	for _, slot := range slots {
		snapshot = append(snapshot, slot)
	}
	for _, slot := range snapshot {
		b.abortSlotLocked(slot)
	}
}

// CloseActiveByNode 取消所有关联到指定节点的待配对票据槽及正在运行中的盲转发隧道。
func (b *TicketBroker) CloseActiveByNode(key contracts.NodeKey) {
	if key.UserID == "" || key.DaemonID == "" {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()

	slots := b.byNode[key]
	if len(slots) == 0 {
		return
	}
	snapshot := make([]*tunnelSlot, 0, len(slots))
	for _, slot := range slots {
		snapshot = append(snapshot, slot)
	}
	for _, slot := range snapshot {
		b.abortSlotLocked(slot)
	}
}

// ActiveCount 返回指定账号当前已占用的并发中继隧道数（包含待配对槽位与活跃盲转发隧道）。
func (b *TicketBroker) ActiveCount(userID string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.userQuota[userID]
}

// Close 停止后台清扫协程并中止全部待配对与活跃隧道，保证 0 goroutine 泄漏（幂等）。
func (b *TicketBroker) Close() {
	b.closeOnce.Do(func() {
		b.mu.Lock()
		b.closed = true
		snapshot := make([]*tunnelSlot, 0, len(b.bySession))
		for _, slot := range b.bySession {
			snapshot = append(snapshot, slot)
		}
		for _, slot := range snapshot {
			b.abortSlotLocked(slot)
		}
		b.mu.Unlock()

		close(b.stopCh)
		b.sweepWG.Wait()
	})
}

// Shutdown 触发停止清扫与中止活跃隧道，并在 ctx 预算内等待全部在途盲转发收尾退出。
func (b *TicketBroker) Shutdown(ctx context.Context) error {
	b.Close()
	done := make(chan struct{})
	go func() {
		b.activeWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ==============================
// 私有槽位状态机、清扫与配额归还实现
// ==============================

type slotState int

const (
	slotPending slotState = iota
	slotWaiting
	slotActive
	slotClosed
)

type ticketEntry struct {
	slot *tunnelSlot         // 关联的中继配对槽位
	side contracts.RelaySide // 该票据绑定的接入端侧角色（client / daemon）
}

type tunnelSlot struct {
	sessionID    string    // 中继会话 UUID
	userID       string    // 所属账号 ID
	daemonID     string    // 目标节点 ID
	relayTokenID string    // 目标节点关联的 Relay 中心令牌 ID
	clientTicket string    // 客户端侧一次性明文票据
	daemonTicket string    // Daemon 侧一次性明文票据
	expiresAt    time.Time // 票据绝对过期时间

	state      slotState           // 槽位当前生命周期状态
	firstSide  contracts.RelaySide // 先到达一侧的角色
	firstConn  *websocket.Conn     // 先到达一侧的 WebSocket 连接
	pairedCh   chan struct{}       // 双侧配对完成时关闭的通知通道
	cancelCh   chan struct{}       // 外部中止等待槽位时关闭的通知通道
	doneCh     chan struct{}       // 盲转发彻底结束并回收索引后关闭的通知通道
	pipeCancel context.CancelFunc  // 中止正在运行盲转发的取消函数
	pipeErr    error               // 盲转发退出错误（在 doneCh 关闭前写入）

	cancelOnce  sync.Once // 确保 cancelCh 仅关闭一次
	releaseOnce sync.Once // 确保账号并发隧道配额精确归还一次
}

func (s *tunnelSlot) signalCancel() {
	s.cancelOnce.Do(func() {
		close(s.cancelCh)
	})
}

// waitAsFirstArrival 让先到达方等待对侧配对、超时、外部取消或上下文结束。
func (b *TicketBroker) waitAsFirstArrival(ctx context.Context, slot *tunnelSlot, conn *websocket.Conn, waitDur time.Duration) error {
	timer := time.NewTimer(waitDur)
	defer timer.Stop()

	select {
	case <-slot.pairedCh:
		return b.waitPipeDone(ctx, slot)

	case <-slot.cancelCh:
		_ = conn.Close(websocket.StatusGoingAway, "relay session cancelled")
		return context.Canceled

	case <-timer.C:
		b.mu.Lock()
		if slot.state == slotActive {
			b.mu.Unlock()
			return b.waitPipeDone(ctx, slot)
		}
		if slot.state == slotWaiting {
			b.finalizeNonActiveLocked(slot)
			b.mu.Unlock()
			_ = conn.Close(websocket.StatusCode(contracts.WSCloseCodePairTimeout), "relay pair timeout")
			return contracts.ErrPairTimeout
		}
		b.mu.Unlock()
		_ = conn.Close(websocket.StatusGoingAway, "relay session closed")
		return context.Canceled

	case <-ctx.Done():
		b.mu.Lock()
		if slot.state == slotActive {
			cancel := slot.pipeCancel
			b.mu.Unlock()
			if cancel != nil {
				cancel()
			}
			<-slot.doneCh
			return ctx.Err()
		}
		if slot.state == slotWaiting {
			b.finalizeNonActiveLocked(slot)
		}
		b.mu.Unlock()
		_ = conn.Close(websocket.StatusGoingAway, "relay client canceled")
		return ctx.Err()
	}
}

// waitPipeDone 让已完成配对的先到达方阻塞直至 1:1 盲转发彻底退出。
func (b *TicketBroker) waitPipeDone(ctx context.Context, slot *tunnelSlot) error {
	select {
	case <-slot.doneCh:
		return slot.pipeErr
	case <-ctx.Done():
		b.mu.Lock()
		cancel := slot.pipeCancel
		b.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		<-slot.doneCh
		return ctx.Err()
	}
}

// runPipeAsSecondArrival 由后到达方主持 1:1 盲转发，结束后原子清理槽位、归还配额并唤醒先到达方。
func (b *TicketBroker) runPipeAsSecondArrival(
	pipeCtx context.Context,
	pipeCancel context.CancelFunc,
	slot *tunnelSlot,
	clientConn *websocket.Conn,
	daemonConn *websocket.Conn,
) error {
	var pipeErr error
	defer func() {
		pipeCancel()
		b.mu.Lock()
		slot.pipeErr = pipeErr
		slot.pipeCancel = nil
		slot.state = slotClosed
		b.removeIndexesLocked(slot)
		b.releaseQuotaLocked(slot)
		b.mu.Unlock()
		close(slot.doneCh)
	}()

	pipeErr = pipeWebSockets(
		pipeCtx,
		slot.sessionID,
		clientConn,
		daemonConn,
		b.cfg.MaxFrameBytes,
		b.cfg.HeartbeatInterval,
		b.cfg.Tap,
	)
	return pipeErr
}

// sweepLoop 定期清扫超过 TicketTTL 仍未有任意一侧连入的过期票据槽。
func (b *TicketBroker) sweepLoop() {
	defer b.sweepWG.Done()
	ticker := time.NewTicker(b.cfg.SweepInterval)
	defer ticker.Stop()

	for {
		select {
		case <-b.stopCh:
			return
		case now := <-ticker.C:
			b.sweepExpired(now)
		}
	}
}

// sweepExpired 扫描并回收所有已过期且尚未配对的 slotPending 槽位。
func (b *TicketBroker) sweepExpired(now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()

	for _, slot := range b.bySession {
		if slot.state == slotPending && now.After(slot.expiresAt) {
			b.finalizeNonActiveLocked(slot)
		}
	}
}

// abortSlotLocked 在持锁状态下中止单个槽位（待配对直接回收，活跃中触发盲转发取消）。
func (b *TicketBroker) abortSlotLocked(slot *tunnelSlot) {
	switch slot.state {
	case slotPending:
		b.finalizeNonActiveLocked(slot)
	case slotWaiting:
		b.finalizeNonActiveLocked(slot)
		slot.signalCancel()
	case slotActive:
		if slot.pipeCancel != nil {
			slot.pipeCancel()
		}
	}
}

// finalizeNonActiveLocked 在持锁状态下将非活跃槽位转为 slotClosed、摘除全部索引并归还一次配额。
func (b *TicketBroker) finalizeNonActiveLocked(slot *tunnelSlot) {
	slot.state = slotClosed
	b.removeIndexesLocked(slot)
	b.releaseQuotaLocked(slot)
}

// removeIndexesLocked 在持锁状态下清理槽位在所有内存查找表中的引用。
func (b *TicketBroker) removeIndexesLocked(slot *tunnelSlot) {
	delete(b.bySession, slot.sessionID)
	delete(b.byTicket, slot.clientTicket)
	delete(b.byTicket, slot.daemonTicket)

	if slot.relayTokenID != "" {
		if tokenSet := b.byToken[slot.relayTokenID]; tokenSet != nil {
			delete(tokenSet, slot.sessionID)
			if len(tokenSet) == 0 {
				delete(b.byToken, slot.relayTokenID)
			}
		}
	}

	nodeKey := contracts.NodeKey{UserID: slot.userID, DaemonID: slot.daemonID}
	if nodeSet := b.byNode[nodeKey]; nodeSet != nil {
		delete(nodeSet, slot.sessionID)
		if len(nodeSet) == 0 {
			delete(b.byNode, nodeKey)
		}
	}
}

// releaseQuotaLocked 在持锁状态下通过 sync.Once 精确归还该槽位占用的单次账号配额。
func (b *TicketBroker) releaseQuotaLocked(slot *tunnelSlot) {
	slot.releaseOnce.Do(func() {
		if n := b.userQuota[slot.userID]; n <= 1 {
			delete(b.userQuota, slot.userID)
		} else {
			b.userQuota[slot.userID] = n - 1
		}
	})
}

// generateRandomTicket 生成 32 字节密码学高熵随机数的 Base64URL Raw 编码票据串。
func generateRandomTicket() (string, error) {
	var buf [ticketEntropyBytes]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate relay ticket entropy: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf[:]), nil
}
