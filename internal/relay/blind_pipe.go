package relay

import (
	"context"
	"errors"
	"fmt"
	"sync"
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

// pipeWebSockets 在 clientConn 与 daemonConn 之间建立严格 1:1 的零知识二进制帧盲转发管道。
//
// 行为契约：
//   - 双侧均施加 maxFrameBytes 单帧读上限；
//   - 仅放行 Binary WebSocket 帧，遇到 Text 帧立即以 StatusUnsupportedData 关闭违规侧并中止管道；
//   - 每隔 heartbeat 对双侧并发执行纯协议层 WebSocket Ping（绝不向数据面注入任何应用层字节）；
//   - 任一侧出错、关闭或外层 ctx 取消时，立即取消共享 pipeCtx 并等待全部子协程退出后再关闭双侧连接，保证 0 goroutine 泄漏。
func pipeWebSockets(
	ctx context.Context,
	sessionID string,
	clientConn *websocket.Conn,
	daemonConn *websocket.Conn,
	maxFrameBytes int64,
	heartbeat time.Duration,
	tap TapFunc,
) error {
	if clientConn == nil || daemonConn == nil {
		return fmt.Errorf("%w: relay websocket connections cannot be nil", contracts.ErrInvalidArgument)
	}

	if maxFrameBytes > 0 {
		clientConn.SetReadLimit(maxFrameBytes)
		daemonConn.SetReadLimit(maxFrameBytes)
	}

	pipeCtx, cancel := context.WithCancel(ctx)
	defer cancel()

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

	// 启动双向对称盲拷贝协程。
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer cancel()
		if err := copyBinaryLoop(pipeCtx, sessionID, contracts.RelaySideClient, clientConn, daemonConn, tap); err != nil {
			recordErr(err)
		}
	}()
	go func() {
		defer wg.Done()
		defer cancel()
		if err := copyBinaryLoop(pipeCtx, sessionID, contracts.RelaySideDaemon, daemonConn, clientConn, tap); err != nil {
			recordErr(err)
		}
	}()

	// 启动协议层心跳 Ping 协程（仅发送 WebSocket 控制帧 Ping，零数据字节注入）。
	if heartbeat > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := runPipeHeartbeat(pipeCtx, clientConn, daemonConn, heartbeat); err != nil {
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

// copyBinaryLoop 从 src 持续读取 Binary 帧并原样写入 dst，直到发生错误、违规帧或 ctx 取消。
func copyBinaryLoop(
	ctx context.Context,
	sessionID string,
	side contracts.RelaySide,
	src *websocket.Conn,
	dst *websocket.Conn,
	tap TapFunc,
) error {
	for {
		typ, payload, err := src.Read(ctx)
		if err != nil {
			return err
		}
		if typ != websocket.MessageBinary {
			_ = src.Close(websocket.StatusUnsupportedData, "binary frames only")
			return fmt.Errorf("%w: non-binary websocket frame from %s", contracts.ErrInvalidArgument, side)
		}
		if tap != nil {
			copied := make([]byte, len(payload))
			copy(copied, payload)
			tap(sessionID, side, copied)
		}
		if err := dst.Write(ctx, websocket.MessageBinary, payload); err != nil {
			return err
		}
	}
}

// runPipeHeartbeat 按固定间隔并发向双侧连接发送协议层 Ping 保活。
func runPipeHeartbeat(ctx context.Context, clientConn, daemonConn *websocket.Conn, interval time.Duration) error {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	pingTimeout := interval / 2
	if pingTimeout > 10*time.Second {
		pingTimeout = 10 * time.Second
	}
	if pingTimeout <= 0 {
		pingTimeout = interval
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			pingCtx, pingCancel := context.WithTimeout(ctx, pingTimeout)
			var (
				pingWG    sync.WaitGroup
				clientErr error
				daemonErr error
			)
			pingWG.Add(2)
			go func() {
				defer pingWG.Done()
				clientErr = clientConn.Ping(pingCtx)
			}()
			go func() {
				defer pingWG.Done()
				daemonErr = daemonConn.Ping(pingCtx)
			}()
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
	switch websocket.CloseStatus(err) {
	case websocket.StatusNormalClosure, websocket.StatusGoingAway:
		return true
	}
	if errors.Is(err, context.Canceled) && parentCtx.Err() == nil {
		return true
	}
	return false
}
