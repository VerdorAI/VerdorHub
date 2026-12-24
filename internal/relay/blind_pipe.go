package relay

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
	"github.com/coder/websocket"
)

// ==============================
// 导出密文探针类型定义
// ==============================

// TapFunc 是面向集成测试（如 e2ee_integration_test.go）的只读密文分流探针回调（依据 design/0004 §四.4 密文盲视验证）。
// 生产环境必须保持 nil；启用后每转发一帧二进制载荷前，探针将收到载荷的独立只读副本。
type TapFunc func(sessionID string, side contracts.RelaySide, payload []byte)

// ==============================
// 私有 1:1 WebSocket 盲转发实现
// ==============================

const (
	// defaultRelayPipeQueueDepth 单向二进制帧有界缓冲深度，解耦 src.Read 与 dst.Write（BUG 0184）。
	defaultRelayPipeQueueDepth = 32
	// defaultRelayFrameWriteTimeout 单帧写对端的最大阻塞超时，防止半开死连接永久占锁（BUG 0184）。
	defaultRelayFrameWriteTimeout = 45 * time.Second
	// defaultRelayGracefulDrainTimeout 一侧正常关闭后冲刷已入队尾帧的最大宽限期。
	defaultRelayGracefulDrainTimeout = 5 * time.Second
)

// relayPipeOptions 控制盲转管道的缓冲深度与写超时，供生产默认值与快速回归单测共享。
type relayPipeOptions struct {
	queueDepth           int
	writeTimeout         time.Duration
	gracefulDrainTimeout time.Duration
}

func (o relayPipeOptions) withDefaults() relayPipeOptions {
	if o.queueDepth <= 0 {
		o.queueDepth = defaultRelayPipeQueueDepth
	}
	if o.writeTimeout <= 0 {
		o.writeTimeout = defaultRelayFrameWriteTimeout
	}
	if o.gracefulDrainTimeout <= 0 {
		o.gracefulDrainTimeout = defaultRelayGracefulDrainTimeout
	}
	return o
}

// relaySideActivity 记录单侧 WebSocket 连接的收包活跃时间戳与在途写/背压状态（BUG 0184）。
type relaySideActivity struct {
	lastActivityNano   atomic.Int64 // 最近一次收到入站帧或完成 Pong 的 UnixNano 时间戳
	writing            atomic.Bool  // 当前是否正持有该侧连接执行 dst.Write
	readBackpressured  atomic.Bool  // 该侧 src.Read 是否因对端慢写满队列而短暂背压挂起
	gracefullyClosing  atomic.Bool  // 该侧是否已收到 StatusNormalClosure / StatusGoingAway
}

func newRelaySideActivity(nowNano int64) *relaySideActivity {
	s := &relaySideActivity{}
	s.lastActivityNano.Store(nowNano)
	return s
}

// pipeWebSockets 在 clientConn 与 daemonConn 之间建立严格 1:1 的零知识二进制帧盲转发管道。
//
// 行为契约：
//   - 双侧均施加 maxFrameBytes 单帧读上限；
//   - 仅放行 Binary WebSocket 帧，遇到 Text 帧立即以 StatusUnsupportedData 关闭违规侧并中止管道；
//   - 每个方向拆分为独立读协程 + 有界帧队列 + 带单帧写超时的写协程，确保对端慢写背压期间本端 Read 仍持续消费控制帧（opPong/opPing/opClose，修复 BUG 0184）；
//   - 协议层心跳仅在单侧空闲且无在途写锁竞争时发送 WebSocket Ping（零数据字节注入），彻底消除 coder/websocket writeControl 5s 锁竞争误杀；
//   - 任一侧出错、关闭或外层 ctx 取消时，等待全部子协程退出后再关闭双侧连接，保证 0 goroutine 泄漏。
func pipeWebSockets(
	ctx context.Context,
	sessionID string,
	clientConn *websocket.Conn,
	daemonConn *websocket.Conn,
	maxFrameBytes int64,
	heartbeat time.Duration,
	tap TapFunc,
) error {
	return pipeWebSocketsWithOptions(
		ctx,
		sessionID,
		clientConn,
		daemonConn,
		maxFrameBytes,
		heartbeat,
		tap,
		relayPipeOptions{},
	)
}

func pipeWebSocketsWithOptions(
	ctx context.Context,
	sessionID string,
	clientConn *websocket.Conn,
	daemonConn *websocket.Conn,
	maxFrameBytes int64,
	heartbeat time.Duration,
	tap TapFunc,
	opts relayPipeOptions,
) error {
	if clientConn == nil || daemonConn == nil {
		return fmt.Errorf("%w: relay websocket connections cannot be nil", contracts.ErrInvalidArgument)
	}
	opts = opts.withDefaults()

	if maxFrameBytes > 0 {
		clientConn.SetReadLimit(maxFrameBytes)
		daemonConn.SetReadLimit(maxFrameBytes)
	}

	pipeCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	nowNano := time.Now().UnixNano()
	clientState := newRelaySideActivity(nowNano)
	daemonState := newRelaySideActivity(nowNano)

	c2dCh := make(chan []byte, opts.queueDepth)
	d2cCh := make(chan []byte, opts.queueDepth)

	var (
		errMu    sync.Mutex
		firstErr error
		wg       sync.WaitGroup
	)
	recordErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
	}

	// 启动 Client -> Daemon 读写解耦双协程。
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := readBinaryLoop(pipeCtx, contracts.RelaySideClient, clientConn, clientState, c2dCh); err != nil {
			recordErr(err)
			if !clientState.gracefullyClosing.Load() {
				cancel()
			}
		}
	}()
	go func() {
		defer wg.Done()
		defer cancel()
		if err := writeBinaryLoop(pipeCtx, sessionID, contracts.RelaySideClient, daemonConn, clientState, daemonState, c2dCh, opts, tap); err != nil {
			recordErr(err)
		}
	}()

	// 启动 Daemon -> Client 读写解耦双协程。
	wg.Add(2)
	go func() {
		defer wg.Done()
		if err := readBinaryLoop(pipeCtx, contracts.RelaySideDaemon, daemonConn, daemonState, d2cCh); err != nil {
			recordErr(err)
			if !daemonState.gracefullyClosing.Load() {
				cancel()
			}
		}
	}()
	go func() {
		defer wg.Done()
		defer cancel()
		if err := writeBinaryLoop(pipeCtx, sessionID, contracts.RelaySideDaemon, clientConn, daemonState, clientState, d2cCh, opts, tap); err != nil {
			recordErr(err)
		}
	}()

	// 启动活动感知的协议层空闲心跳 Ping 协程（仅发送 WebSocket 控制帧 Ping，零数据字节注入）。
	if heartbeat > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := runPipeHeartbeat(pipeCtx, clientConn, daemonConn, clientState, daemonState, heartbeat); err != nil {
				recordErr(err)
				cancel()
			}
		}()
	}

	wg.Wait()

	// 并发优雅收尾双侧连接（已关闭的连接调用 Close 为幂等空操作）。
	closeBothConns(clientConn, daemonConn)

	if firstErr == nil || isBenignCloseErr(firstErr, ctx) {
		return nil
	}
	return firstErr
}

// readBinaryLoop 独占消费 src.Read，持续处理入站 Binary 帧与底层 WebSocket 控制帧，并将密文帧投递至有界队列 outCh。
func readBinaryLoop(
	ctx context.Context,
	side contracts.RelaySide,
	src *websocket.Conn,
	srcState *relaySideActivity,
	outCh chan<- []byte,
) error {
	defer close(outCh)
	for {
		typ, payload, err := src.Read(ctx)
		if err != nil {
			if isGracefulWSClose(err) {
				srcState.gracefullyClosing.Store(true)
			}
			return err
		}
		srcState.lastActivityNano.Store(time.Now().UnixNano())
		if typ != websocket.MessageBinary {
			_ = src.Close(websocket.StatusUnsupportedData, "binary frames only")
			return fmt.Errorf("%w: non-binary websocket frame from %s", contracts.ErrInvalidArgument, side)
		}

		select {
		case outCh <- payload:
		default:
			srcState.readBackpressured.Store(true)
			select {
			case outCh <- payload:
				srcState.lastActivityNano.Store(time.Now().UnixNano())
				srcState.readBackpressured.Store(false)
			case <-ctx.Done():
				srcState.readBackpressured.Store(false)
				return ctx.Err()
			}
		}
	}
}

// writeBinaryLoop 从有界队列 inCh 按序取出密文帧并在单帧写超时保护下原样写入 dst。
func writeBinaryLoop(
	ctx context.Context,
	sessionID string,
	srcSide contracts.RelaySide,
	dst *websocket.Conn,
	srcState *relaySideActivity,
	dstState *relaySideActivity,
	inCh <-chan []byte,
	opts relayPipeOptions,
	tap TapFunc,
) error {
	var drainDeadline time.Time
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case payload, ok := <-inCh:
			if !ok {
				return nil
			}
			if tap != nil {
				copied := make([]byte, len(payload))
				copy(copied, payload)
				tap(sessionID, srcSide, copied)
			}
			now := time.Now()
			frameDeadline := now.Add(opts.writeTimeout)
			if srcState.gracefullyClosing.Load() {
				if drainDeadline.IsZero() {
					drainDeadline = now.Add(opts.gracefulDrainTimeout)
				}
				if drainDeadline.Before(frameDeadline) {
					frameDeadline = drainDeadline
				}
			}
			dstState.writing.Store(true)
			writeCtx, writeCancel := context.WithDeadline(ctx, frameDeadline)
			err := dst.Write(writeCtx, websocket.MessageBinary, payload)
			writeCancel()
			dstState.writing.Store(false)
			if err != nil {
				return err
			}
		}
	}
}

// runPipeHeartbeat 按固定间隔检查双侧空闲态，仅对空闲且未处于活跃写/背压中的一侧发送协议层 Ping 保活。
func runPipeHeartbeat(
	ctx context.Context,
	clientConn *websocket.Conn,
	daemonConn *websocket.Conn,
	clientState *relaySideActivity,
	daemonState *relaySideActivity,
	interval time.Duration,
) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	pingTimeout := computeRelayPingTimeout(interval)
	idleThreshold := interval / 2

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			nowNano := time.Now().UnixNano()
			pingClient := shouldPingSide(clientState, nowNano, idleThreshold)
			pingDaemon := shouldPingSide(daemonState, nowNano, idleThreshold)
			if !pingClient && !pingDaemon {
				continue
			}

			pingCtx, pingCancel := context.WithTimeout(ctx, pingTimeout)
			var (
				pingWG    sync.WaitGroup
				clientErr error
				daemonErr error
			)
			if pingClient {
				pingWG.Add(1)
				go func() {
					defer pingWG.Done()
					if err := clientConn.Ping(pingCtx); err != nil {
						// 若 Ping 期间恰逢写协程抢占 writeFrameMu 或已收到新入站帧，则交由写超时接管而非误判死链。
						if clientState.writing.Load() || clientState.readBackpressured.Load() || clientState.lastActivityNano.Load() > nowNano {
							return
						}
						clientErr = err
						return
					}
					clientState.lastActivityNano.Store(time.Now().UnixNano())
				}()
			}
			if pingDaemon {
				pingWG.Add(1)
				go func() {
					defer pingWG.Done()
					if err := daemonConn.Ping(pingCtx); err != nil {
						if daemonState.writing.Load() || daemonState.readBackpressured.Load() || daemonState.lastActivityNano.Load() > nowNano {
							return
						}
						daemonErr = err
						return
					}
					daemonState.lastActivityNano.Store(time.Now().UnixNano())
				}()
			}
			pingWG.Wait()
			pingCancel()

			if ctx.Err() != nil {
				return nil
			}
			if clientErr != nil {
				return fmt.Errorf("client websocket ping failed: %w", clientErr)
			}
			if daemonErr != nil {
				return fmt.Errorf("daemon websocket ping failed: %w", daemonErr)
			}
		}
	}
}

func shouldPingSide(state *relaySideActivity, nowNano int64, idleThreshold time.Duration) bool {
	if state.writing.Load() || state.readBackpressured.Load() || state.gracefullyClosing.Load() {
		return false
	}
	if idleThreshold > 0 && nowNano-state.lastActivityNano.Load() < int64(idleThreshold) {
		return false
	}
	return true
}

func computeRelayPingTimeout(interval time.Duration) time.Duration {
	if interval >= 10*time.Second {
		timeout := interval / 2
		if timeout < 15*time.Second {
			timeout = 15 * time.Second
		}
		if timeout >= interval {
			timeout = interval * 3 / 4
		}
		return timeout
	}
	timeout := interval * 3 / 4
	if timeout <= 0 {
		return interval
	}
	return timeout
}

func isGracefulWSClose(err error) bool {
	switch websocket.CloseStatus(err) {
	case websocket.StatusNormalClosure, websocket.StatusGoingAway:
		return true
	default:
		return false
	}
}

// closeBothConns 并发优雅关闭双侧 WebSocket 连接，确保所有协程退出前无悬挂句柄。
func closeBothConns(clientConn, daemonConn *websocket.Conn) {
	var closeWG sync.WaitGroup
	closeWG.Add(2)
	go func() {
		defer closeWG.Done()
		_ = clientConn.Close(websocket.StatusNormalClosure, "relay closed")
	}()
	go func() {
		defer closeWG.Done()
		_ = daemonConn.Close(websocket.StatusNormalClosure, "relay closed")
	}()
	closeWG.Wait()
}

// isBenignCloseErr 判断退出错误是否属于对端正常关闭或管线主动取消。
func isBenignCloseErr(err error, parentCtx context.Context) bool {
	if err == nil {
		return true
	}
	if isGracefulWSClose(err) {
		return true
	}
	if errors.Is(err, context.Canceled) && parentCtx.Err() == nil {
		return true
	}
	return false
}
