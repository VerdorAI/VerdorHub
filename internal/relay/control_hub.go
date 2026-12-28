package relay

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
	"github.com/coder/websocket"
)

// ==============================
// 导出控制枢纽配置与接口断言
// ==============================

// DaemonControlHub 默认运行参数常量（依据 design/0004 §三.4 与 §四.4 锁定）。
const (
	DefaultRegisterTimeout   = 10 * time.Second // 首包 register_control 最大等待窗口
	DefaultControlReadWindow = 60 * time.Second // 控制通道最大静默读超时

	controlSendQueueSize = 32               // 单条控制连接出站缓冲队列容量
	controlWriteTimeout  = 10 * time.Second // 单帧出站写入超时
	revokeWriteTimeout   = 2 * time.Second  // 断连前发送 revoke_notice 的最长等待时间
)

// 编译期接口一致性断言，确保 DaemonControlHub 同时满足在线查询、吊销通知与票据调度三项契约。
var (
	_ contracts.OnlineNodeRegistry   = (*DaemonControlHub)(nil)
	_ contracts.RelayControlNotifier = (*DaemonControlHub)(nil)
	_ contracts.RelaySessionOpener   = (*DaemonControlHub)(nil)
)

// ControlHubConfig 聚合构造 [DaemonControlHub] 所需的依赖与保活超时参数。
type ControlHubConfig struct {
	NodeRepo          contracts.NodeRepository // 节点目录持久化仓储（用于上线 UpsertNode）
	Broker            *TicketBroker            // 一次性中继票据与盲转发隧道代理
	RegisterTimeout   time.Duration            // 首包 register_control 最大等待时间（默认 10s）
	HeartbeatInterval time.Duration            // 控制通道 Ping/应用层 ping 发送间隔（默认 20s）
	ReadTimeout       time.Duration            // 控制通道最大静默读超时（默认 60s）
	Logger            *slog.Logger             // 结构化日志器（为空时回落至 slog.Default）
}

// DaemonControlHub 维护全站在线 Daemon 的常驻 WebSocket 控制连接与 conn_gen 代际围栏
// （依据 design/0004 §四.1 与 design/0085），并协调内存态直连元数据刷新、中继票据下发与令牌/节点级联踢下线。
type DaemonControlHub struct {
	nodeRepo          contracts.NodeRepository // 节点目录持久化仓储
	broker            *TicketBroker            // 一次性票据与活跃隧道代理
	registerTimeout   time.Duration            // 首包注册超时
	heartbeatInterval time.Duration            // 心跳保活周期
	readTimeout       time.Duration            // 静默读超时
	logger            *slog.Logger             // 结构化日志器

	nextGen atomic.Uint64 // 全局单调递增的 conn_gen 分配器

	mu        sync.RWMutex                                // 保护 closed、nodes 与 pending 索引表
	closed    bool                                        // 标识控制枢纽是否已进入关闭态
	nodes     map[contracts.NodeKey]*daemonControlConn    // 按 (user_id, daemon_id) 索引的当前活跃连接
	pending   map[string]map[*pendingControlConn]struct{} // 按 tokenID 索引的注册窗口待决连接（防 TOCTOU）
	closeOnce sync.Once                                   // 确保 Close 仅执行一次
	activeWG  sync.WaitGroup                              // 跟踪所有在途控制连接协程以保障零泄漏退出
}

type pendingControlConn struct {
	tokenID string             // 本连接认证使用的 Relay 中心令牌 ID
	conn    *websocket.Conn    // 尚在等待首包的 WebSocket 连接
	cancel  context.CancelFunc // 注册等待上下文取消函数
	revoked atomic.Bool        // 标记在首包注册窗口内是否已收到吊销指令
}

// NewDaemonControlHub 创建在线 Daemon 控制枢纽实例。
func NewDaemonControlHub(cfg ControlHubConfig) *DaemonControlHub {
	if cfg.RegisterTimeout <= 0 {
		cfg.RegisterTimeout = DefaultRegisterTimeout
	}
	if cfg.HeartbeatInterval <= 0 {
		cfg.HeartbeatInterval = DefaultHeartbeatInterval
	}
	if cfg.ReadTimeout <= 0 {
		cfg.ReadTimeout = DefaultControlReadWindow
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	return &DaemonControlHub{
		nodeRepo:          cfg.NodeRepo,
		broker:            cfg.Broker,
		registerTimeout:   cfg.RegisterTimeout,
		heartbeatInterval: cfg.HeartbeatInterval,
		readTimeout:       cfg.ReadTimeout,
		logger:            cfg.Logger,
		nodes:             make(map[contracts.NodeKey]*daemonControlConn),
		pending:           make(map[string]map[*pendingControlConn]struct{}),
	}
}

// ServeControlConn 接管一条已完成 Relay 中心令牌认证的 Daemon 控制 WebSocket 连接（依据 design/0004 §三.4 与 §四.1），
// 依次执行首包注册校验、节点元数据落库、conn_gen 覆盖上线、心跳保活与围栏退出清理。
func (h *DaemonControlHub) ServeControlConn(ctx context.Context, conn *websocket.Conn, token *contracts.RelayToken) error {
	if conn == nil || token == nil || token.UserID == "" || token.ID == "" {
		return contracts.ErrUnauthorized
	}

	h.activeWG.Add(1)
	defer h.activeWG.Done()

	// 将尚未完成首包注册的连接登记到 pending 表，彻底封堵 10s 注册窗口内的令牌吊销 TOCTOU。
	regCtx, regCancel := context.WithTimeout(ctx, h.registerTimeout)
	pc := &pendingControlConn{
		tokenID: token.ID,
		conn:    conn,
		cancel:  regCancel,
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		regCancel()
		_ = conn.Close(websocket.StatusGoingAway, "hub shutting down")
		_ = conn.CloseNow()
		return context.Canceled
	}
	pSet := h.pending[token.ID]
	if pSet == nil {
		pSet = make(map[*pendingControlConn]struct{})
		h.pending[token.ID] = pSet
	}
	pSet[pc] = struct{}{}
	h.mu.Unlock()

	removePending := func() {
		h.mu.Lock()
		if set := h.pending[token.ID]; set != nil {
			delete(set, pc)
			if len(set) == 0 {
				delete(h.pending, token.ID)
			}
		}
		h.mu.Unlock()
	}

	conn.SetReadLimit(MaxControlFrameBytes)

	// 1. 限时读取并校验首包 register_control JSON 文本帧。
	typ, raw, err := conn.Read(regCtx)
	regCancel()
	if err != nil {
		removePending()
		if pc.revoked.Load() {
			_ = conn.CloseNow()
			return nil
		}
		_ = conn.Close(websocket.StatusPolicyViolation, "register_control timeout or read failed")
		_ = conn.CloseNow()
		return err
	}
	if typ != websocket.MessageText {
		removePending()
		_ = conn.Close(websocket.StatusUnsupportedData, "control channel accepts text frames only")
		_ = conn.CloseNow()
		return fmt.Errorf("%w: expected text register_control frame", contracts.ErrInvalidArgument)
	}

	regFrame, pubKey, err := DecodeRegisterControl(raw)
	if err != nil {
		removePending()
		_ = conn.Close(websocket.StatusPolicyViolation, "invalid register_control frame")
		_ = conn.CloseNow()
		return err
	}

	// 若在等待首包期间该令牌已被吊销，直接拒绝落库与上线。
	if pc.revoked.Load() {
		removePending()
		_ = conn.CloseNow()
		return nil
	}

	// 2. 持久化节点目录记录与 32 字节 Curve25519 静态公钥；若节点切换了新令牌，原子作废其旧独占令牌。
	nowMs := time.Now().UnixMilli()
	var supersededTokenID string
	if h.nodeRepo != nil {
		record := contracts.NodeRecord{
			UserID:             token.UserID,
			DaemonID:           regFrame.DaemonID,
			RelayTokenID:       token.ID,
			Hostname:           regFrame.Hostname,
			OSArch:             regFrame.OSArch,
			DaemonStaticPubKey: cloneBytes(pubKey),
			LastSeenAtMs:       nowMs,
			CreatedAtMs:        nowMs,
			UpdatedAtMs:        nowMs,
		}
		var upsertErr error
		supersededTokenID, upsertErr = h.nodeRepo.UpsertNodeAndRotateToken(ctx, record)
		if upsertErr != nil {
			removePending()
			_ = conn.Close(websocket.StatusInternalError, "failed to persist node")
			_ = conn.CloseNow()
			return upsertErr
		}
	}

	// 3. 构造连接上下文与单调 conn_gen，预装 register_ack 为首条出站帧后原子从 pending 转正上线。
	connCtx, connCancel := context.WithCancel(ctx)
	key := contracts.NodeKey{UserID: token.UserID, DaemonID: regFrame.DaemonID}
	myGen := h.nextGen.Add(1)

	dc := &daemonControlConn{
		key:          key,
		relayTokenID: token.ID,
		hostname:     regFrame.Hostname,
		osArch:       regFrame.OSArch,
		pubKey:       cloneBytes(pubKey),
		connGen:      myGen,
		conn:         conn,
		ctx:          connCtx,
		cancel:       connCancel,
		sendCh:       make(chan []byte, controlSendQueueSize),
		revokeCh:     make(chan controlCloseCmd, 1),
	}
	dc.setDirectMeta(
		toContractDirectEndpoints(regFrame.DirectEndpoints),
		regFrame.DirectCertSHA256,
		regFrame.DirectMetaTsMs,
		regFrame.DecodedDirectMetaSig(),
	)
	dc.lastSeenAtMs.Store(nowMs)

	hbSec := int64(h.heartbeatInterval / time.Second)
	if hbSec <= 0 {
		hbSec = 1
	}
	ackBytes, err := EncodeControlFrame(RegisterAckFrame{
		Type:                 FrameTypeRegisterAck,
		ConnGen:              myGen,
		HeartbeatIntervalSec: hbSec,
	})
	if err != nil {
		removePending()
		connCancel()
		_ = conn.Close(websocket.StatusInternalError, "failed to encode register_ack")
		_ = conn.CloseNow()
		return err
	}
	dc.sendCh <- ackBytes

	var prev *daemonControlConn
	h.mu.Lock()
	if set := h.pending[token.ID]; set != nil {
		delete(set, pc)
		if len(set) == 0 {
			delete(h.pending, token.ID)
		}
	}
	if h.closed {
		h.mu.Unlock()
		connCancel()
		_ = conn.Close(websocket.StatusGoingAway, "hub shutting down")
		_ = conn.CloseNow()
		return context.Canceled
	}
	if pc.revoked.Load() {
		h.mu.Unlock()
		connCancel()
		_ = conn.CloseNow()
		return nil
	}
	prev = h.nodes[key]
	h.nodes[key] = dc
	h.mu.Unlock()

	// 若原位存在旧控制连接，非阻塞投递替换吊销指令（由旧连接自身写协程发送并关闭）。
	if prev != nil {
		prev.requestRevoke(contracts.RevokeReasonReplacedByNewConnection)
	}
	// 若本次上线触发令牌无缝轮换，彻底断连并清理旧令牌上的残留或待注册控制连接。
	if supersededTokenID != "" && supersededTokenID != token.ID {
		h.DisconnectByTokenID(supersededTokenID, contracts.RevokeReasonTokenRevoked)
	}

	// 4. 启动单写协程与心跳保活协程，退出时严格执行 conn_gen 围栏清理与协程回收。
	var loopWG sync.WaitGroup
	loopWG.Add(2)
	go func() {
		defer loopWG.Done()
		dc.writeLoop()
	}()
	go func() {
		defer loopWG.Done()
		h.heartbeatLoop(dc)
	}()

	readErr := h.readLoop(dc)

	connCancel()
	loopWG.Wait()

	// 严格按 conn_gen 围栏移除在线态：绝不误删已接管同节点的更高代际新连接。
	h.mu.Lock()
	isCurrent := false
	if cur, ok := h.nodes[key]; ok && cur.connGen == myGen {
		delete(h.nodes, key)
		isCurrent = true
	}
	h.mu.Unlock()

	// 退出时将内存最新心跳时间轻量刷盘，保障离线节点展示准确 last_seen_at。
	if isCurrent && h.nodeRepo != nil {
		updCtx, updCancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = h.nodeRepo.UpdateNodeLastSeen(updCtx, key.UserID, key.DaemonID, dc.lastSeenAtMs.Load())
		updCancel()
	}

	_ = conn.CloseNow()

	if readErr == nil || isBenignCloseErr(readErr, ctx) || dc.revoked.Load() {
		return nil
	}
	return readErr
}

// GetOnlineNode 返回指定节点当前的内存实时在线快照；离线时返回 (zero, false)。
func (h *DaemonControlHub) GetOnlineNode(userID, daemonID string) (contracts.OnlineNodeSnapshot, bool) {
	key := contracts.NodeKey{UserID: userID, DaemonID: daemonID}
	h.mu.RLock()
	dc, ok := h.nodes[key]
	h.mu.RUnlock()
	if !ok {
		return contracts.OnlineNodeSnapshot{}, false
	}
	return dc.snapshot(), true
}

// ListOnlineNodesByUser 返回指定账号当前全部在线节点的实时快照映射（键为 daemon_id）。
func (h *DaemonControlHub) ListOnlineNodesByUser(userID string) map[string]contracts.OnlineNodeSnapshot {
	h.mu.RLock()
	defer h.mu.RUnlock()

	result := make(map[string]contracts.OnlineNodeSnapshot)
	for key, dc := range h.nodes {
		if key.UserID != userID {
			continue
		}
		result[key.DaemonID] = dc.snapshot()
	}
	return result
}

// DisconnectByTokenID 向所有凭指定 Relay 中心令牌在线（含尚在首包注册窗口内）的控制连接发送 revoke_notice 并关闭，
// 同时级联切断 TicketBroker 中归属该令牌的待配对槽位与活跃盲转发隧道。
func (h *DaemonControlHub) DisconnectByTokenID(tokenID string, reason contracts.RevokeReason) int {
	if tokenID == "" {
		return 0
	}

	var targets []*daemonControlConn
	var pendingTargets []*pendingControlConn
	h.mu.Lock()
	for key, dc := range h.nodes {
		if dc.relayTokenID == tokenID {
			targets = append(targets, dc)
			delete(h.nodes, key)
		}
	}
	if set := h.pending[tokenID]; len(set) > 0 {
		for pc := range set {
			pc.revoked.Store(true)
			pendingTargets = append(pendingTargets, pc)
		}
		delete(h.pending, tokenID)
	}
	h.mu.Unlock()

	for _, dc := range targets {
		dc.requestRevoke(reason)
	}
	for _, pc := range pendingTargets {
		pc.cancel()
		_ = pc.conn.Close(websocket.StatusPolicyViolation, string(reason))
		_ = pc.conn.CloseNow()
	}
	if h.broker != nil {
		h.broker.CloseActiveByTokenID(tokenID)
	}
	return len(targets) + len(pendingTargets)
}

// DisconnectNode 向指定账号下的目标节点控制连接发送 revoke_notice 并关闭，
// 同时级联切断 TicketBroker 中该节点关联的待配对槽位与活跃盲转发隧道。
func (h *DaemonControlHub) DisconnectNode(userID, daemonID string, reason contracts.RevokeReason) bool {
	if userID == "" || daemonID == "" {
		return false
	}

	key := contracts.NodeKey{UserID: userID, DaemonID: daemonID}
	h.mu.Lock()
	dc, ok := h.nodes[key]
	if ok {
		delete(h.nodes, key)
	}
	h.mu.Unlock()

	if ok {
		dc.requestRevoke(reason)
	}
	if h.broker != nil {
		h.broker.CloseActiveByNode(key)
	}
	return ok
}

// OpenSession 为指定在线节点签发一次性双侧票据，经控制连接推送 connect_request，
// 并返回客户端接入中继所需的 [contracts.RelaySessionInfo]。
func (h *DaemonControlHub) OpenSession(ctx context.Context, userID, daemonID string) (contracts.RelaySessionInfo, error) {
	daemonID = strings.TrimSpace(daemonID)
	if userID == "" || daemonID == "" {
		return contracts.RelaySessionInfo{}, fmt.Errorf("%w: user_id and daemon_id cannot be empty", contracts.ErrInvalidArgument)
	}
	if h.broker == nil {
		return contracts.RelaySessionInfo{}, fmt.Errorf("relay ticket broker is not configured")
	}

	key := contracts.NodeKey{UserID: userID, DaemonID: daemonID}
	h.mu.RLock()
	dc, ok := h.nodes[key]
	h.mu.RUnlock()
	if !ok {
		return contracts.RelaySessionInfo{}, contracts.ErrNodeOffline
	}

	ticket, err := h.broker.IssuePair(userID, daemonID, dc.relayTokenID)
	if err != nil {
		return contracts.RelaySessionInfo{}, err
	}

	reqPayload, err := EncodeControlFrame(ConnectRequestFrame{
		Type:            FrameTypeConnectRequest,
		SessionID:       ticket.SessionID,
		DaemonTicket:    ticket.DaemonTicket,
		RelayWSPath:     contracts.RelayDaemonDataWSPath,
		ExpiresAtUnixMs: ticket.ExpiresAtMs,
	})
	if err != nil {
		h.broker.CancelSession(ticket.SessionID)
		return contracts.RelaySessionInfo{}, err
	}

	if err := dc.enqueue(ctx, reqPayload); err != nil {
		h.broker.CancelSession(ticket.SessionID)
		return contracts.RelaySessionInfo{}, contracts.ErrNodeOffline
	}

	pubCopy := cloneBytes(dc.pubKey)
	return contracts.RelaySessionInfo{
		SessionID:          ticket.SessionID,
		ClientTicket:       ticket.ClientTicket,
		DaemonStaticPubKey: pubCopy,
		PubKeyFingerprint:  contracts.FormatPubKeyFingerprint(pubCopy),
		RelayWSPath:        contracts.RelayClientWSPath,
		ExpiresAtMs:        ticket.ExpiresAtMs,
	}, nil
}

// Close 优雅关闭所有在线及待注册 Daemon 控制连接并关闭关联的 [TicketBroker]（幂等）。
func (h *DaemonControlHub) Close() {
	h.closeOnce.Do(func() {
		h.mu.Lock()
		h.closed = true
		targets := make([]*daemonControlConn, 0, len(h.nodes))
		for key, dc := range h.nodes {
			targets = append(targets, dc)
			delete(h.nodes, key)
		}
		var pendingTargets []*pendingControlConn
		for tokenID, set := range h.pending {
			for pc := range set {
				pc.revoked.Store(true)
				pendingTargets = append(pendingTargets, pc)
			}
			delete(h.pending, tokenID)
		}
		h.mu.Unlock()

		for _, dc := range targets {
			dc.requestShutdown()
		}
		for _, pc := range pendingTargets {
			pc.cancel()
			_ = pc.conn.Close(websocket.StatusGoingAway, "hub shutting down")
			_ = pc.conn.CloseNow()
		}
		if h.broker != nil {
			h.broker.Close()
		}
	})
}

// Shutdown 向所有在线控制连接发送 GoingAway 关闭帧并在 ctx 预算内等待全部活跃控制循环与盲转发退出。
func (h *DaemonControlHub) Shutdown(ctx context.Context) error {
	h.Close()
	done := make(chan struct{})
	go func() {
		h.activeWG.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	if h.broker != nil {
		return h.broker.Shutdown(ctx)
	}
	return nil
}

// ==============================
// 私有控制连接读写与保活循环
// ==============================

type controlCloseCmd struct {
	payload []byte               // 可选：关闭前需优先发送的控制文本帧（如 revoke_notice）
	code    websocket.StatusCode // 关闭 WebSocket 时发送的状态码
	reason  string               // 关闭原因描述文本
}

type daemonControlConn struct {
	key          contracts.NodeKey // 节点联合主键 (user_id, daemon_id)
	relayTokenID string            // 当前控制连接绑定的 Relay 中心令牌 ID
	hostname     string            // 注册时上报的宿主机名
	osArch       string            // 注册时上报的系统架构
	pubKey       []byte            // 严格 32 字节 Curve25519 静态公钥
	connGen      uint64            // 当前连接单调代际号
	lastSeenAtMs atomic.Int64      // 最近心跳或控制帧活跃时间（Unix 毫秒）
	revoked      atomic.Bool       // 标识是否已被主动吊销或替换下线

	directMu         sync.RWMutex                   // 保护内存态候选直连元数据字段的读写锁
	directEndpoints  []contracts.DirectEndpointHint // 内存态候选直连端点列表（依据 design/0085）
	directCertSHA256 string                         // 内存态直连叶证书 SHA-256 摘要
	directMetaTsMs   int64                          // 内存态直连元数据签名时间戳（Unix 毫秒）
	directMetaSig    []byte                         // 内存态直连元数据不透明签名载荷

	conn       *websocket.Conn      // 底层控制面 WebSocket 连接
	ctx        context.Context      // 单条控制连接的生命周期上下文
	cancel     context.CancelFunc   // 取消该控制连接所有子协程的函数
	sendCh     chan []byte          // 有界出站文本帧发送队列
	revokeCh   chan controlCloseCmd // 高优先级吊销/关机关闭指令通道
	revokeOnce sync.Once            // 确保关闭指令仅投递一次
}

func (dc *daemonControlConn) setDirectMeta(endpoints []contracts.DirectEndpointHint, certSHA256 string, tsMs int64, sig []byte) {
	dc.directMu.Lock()
	dc.directEndpoints = cloneDirectEndpoints(endpoints)
	dc.directCertSHA256 = certSHA256
	dc.directMetaTsMs = tsMs
	dc.directMetaSig = cloneBytes(sig)
	dc.directMu.Unlock()
}

func (dc *daemonControlConn) snapshot() contracts.OnlineNodeSnapshot {
	dc.directMu.RLock()
	endpoints := cloneDirectEndpoints(dc.directEndpoints)
	certSHA256 := dc.directCertSHA256
	tsMs := dc.directMetaTsMs
	sig := cloneBytes(dc.directMetaSig)
	dc.directMu.RUnlock()

	return contracts.OnlineNodeSnapshot{
		UserID:             dc.key.UserID,
		DaemonID:           dc.key.DaemonID,
		RelayTokenID:       dc.relayTokenID,
		Hostname:           dc.hostname,
		OSArch:             dc.osArch,
		DaemonStaticPubKey: cloneBytes(dc.pubKey),
		ConnGen:            dc.connGen,
		LastSeenAtMs:       dc.lastSeenAtMs.Load(),
		DirectEndpoints:    endpoints,
		DirectCertSHA256:   certSHA256,
		DirectMetaTsMs:     tsMs,
		DirectMetaSig:      sig,
	}
}

func (dc *daemonControlConn) enqueue(ctx context.Context, payload []byte) error {
	if dc.revoked.Load() {
		return contracts.ErrNodeOffline
	}
	select {
	case <-dc.ctx.Done():
		return contracts.ErrNodeOffline
	default:
	}

	select {
	case dc.sendCh <- payload:
		return nil
	case <-dc.ctx.Done():
		return contracts.ErrNodeOffline
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (dc *daemonControlConn) requestRevoke(reason contracts.RevokeReason) {
	dc.revokeOnce.Do(func() {
		dc.revoked.Store(true)
		payload, _ := EncodeControlFrame(RevokeNoticeFrame{
			Type:   FrameTypeRevokeNotice,
			Reason: reason,
		})
		dc.revokeCh <- controlCloseCmd{
			payload: payload,
			code:    websocket.StatusNormalClosure,
			reason:  string(reason),
		}
	})
}

func (dc *daemonControlConn) requestShutdown() {
	dc.revokeOnce.Do(func() {
		dc.revoked.Store(true)
		dc.revokeCh <- controlCloseCmd{
			code:   websocket.StatusGoingAway,
			reason: "hub shutting down",
		}
	})
}

// writeLoop 作为该控制连接的唯一写协程，串行写出所有控制帧并高优处理吊销/关闭命令。
func (dc *daemonControlConn) writeLoop() {
	for {
		// 优先响应高优先级吊销或关闭命令，防止被普通发送队列阻塞。
		select {
		case cmd := <-dc.revokeCh:
			dc.executeCloseCmd(cmd)
			dc.cancel()
			return
		default:
		}

		select {
		case cmd := <-dc.revokeCh:
			dc.executeCloseCmd(cmd)
			dc.cancel()
			return
		case payload := <-dc.sendCh:
			wCtx, wCancel := context.WithTimeout(dc.ctx, controlWriteTimeout)
			err := dc.conn.Write(wCtx, websocket.MessageText, payload)
			wCancel()
			if err != nil {
				dc.cancel()
				return
			}
		case <-dc.ctx.Done():
			return
		}
	}
}

func (dc *daemonControlConn) executeCloseCmd(cmd controlCloseCmd) {
	if len(cmd.payload) > 0 {
		wCtx, wCancel := context.WithTimeout(context.Background(), revokeWriteTimeout)
		_ = dc.conn.Write(wCtx, websocket.MessageText, cmd.payload)
		wCancel()
	}
	_ = dc.conn.Close(cmd.code, cmd.reason)
}

// heartbeatLoop 周期性发送应用层 JSON ping 与 WebSocket 协议层 Ping，探测失效控制连接。
func (h *DaemonControlHub) heartbeatLoop(dc *daemonControlConn) {
	ticker := time.NewTicker(h.heartbeatInterval)
	defer ticker.Stop()

	pingTimeout := h.heartbeatInterval / 2
	if pingTimeout > 10*time.Second {
		pingTimeout = 10 * time.Second
	}
	if pingTimeout <= 0 {
		pingTimeout = h.heartbeatInterval
	}

	for {
		select {
		case <-dc.ctx.Done():
			return
		case <-ticker.C:
			pingPayload, err := EncodeControlFrame(PingFrame{
				Type: FrameTypePing,
				TsMs: time.Now().UnixMilli(),
			})
			if err == nil {
				// 队列已满时不阻塞心跳，交由读超时与协议层 Ping 判定连接健康。
				select {
				case dc.sendCh <- pingPayload:
				default:
				}
			}

			pingCtx, pingCancel := context.WithTimeout(dc.ctx, pingTimeout)
			pingErr := dc.conn.Ping(pingCtx)
			pingCancel()
			if pingErr != nil {
				if dc.ctx.Err() == nil {
					h.logger.Debug("daemon control websocket ping failed",
						slog.String("user_id", dc.key.UserID),
						slog.String("daemon_id", dc.key.DaemonID),
						slog.Uint64("conn_gen", dc.connGen),
						slog.Any("err", pingErr),
					)
				}
				dc.cancel()
				return
			}
		}
	}
}

// readLoop 持续读取 Daemon 发来的控制文本帧，校验 pong 并刷新内存最后活跃时间。
func (h *DaemonControlHub) readLoop(dc *daemonControlConn) error {
	for {
		readCtx, readCancel := context.WithTimeout(dc.ctx, h.readTimeout)
		typ, raw, err := dc.conn.Read(readCtx)
		readCancel()
		if err != nil {
			return err
		}
		if typ != websocket.MessageText {
			_ = dc.conn.Close(websocket.StatusUnsupportedData, "control channel accepts text frames only")
			return fmt.Errorf("%w: unexpected binary frame on control channel", contracts.ErrInvalidArgument)
		}

		frameType, err := DecodeControlFrameType(raw)
		if err != nil {
			_ = dc.conn.Close(websocket.StatusPolicyViolation, "invalid control frame")
			return err
		}

		switch frameType {
		case FrameTypePong:
			if _, err := DecodePongFrame(raw); err != nil {
				_ = dc.conn.Close(websocket.StatusPolicyViolation, "invalid pong frame")
				return err
			}
			dc.lastSeenAtMs.Store(time.Now().UnixMilli())
		case FrameTypeEndpointsUpdated:
			updFrame, sigBytes, err := DecodeEndpointsUpdated(raw)
			if err != nil {
				_ = dc.conn.Close(websocket.StatusPolicyViolation, "invalid endpoints_updated frame")
				return err
			}
			dc.setDirectMeta(
				toContractDirectEndpoints(updFrame.DirectEndpoints),
				updFrame.DirectCertSHA256,
				updFrame.DirectMetaTsMs,
				sigBytes,
			)
			dc.lastSeenAtMs.Store(time.Now().UnixMilli())
		default:
			// 未知控制帧保持向前兼容静默忽略，仅记录调试日志。
			h.logger.Debug("ignoring unknown daemon control frame type",
				slog.String("type", frameType),
				slog.String("daemon_id", dc.key.DaemonID),
			)
		}
	}
}

// cloneBytes 返回字节切片的独立副本，防止外部篡改内部只读公钥或签名载荷。
func cloneBytes(src []byte) []byte {
	if len(src) == 0 {
		return nil
	}
	dst := make([]byte, len(src))
	copy(dst, src)
	return dst
}

// cloneDirectEndpoints 返回候选直连端点切片的独立副本，避免并发读写竞争。
func cloneDirectEndpoints(src []contracts.DirectEndpointHint) []contracts.DirectEndpointHint {
	if len(src) == 0 {
		return nil
	}
	dst := make([]contracts.DirectEndpointHint, len(src))
	copy(dst, src)
	return dst
}
