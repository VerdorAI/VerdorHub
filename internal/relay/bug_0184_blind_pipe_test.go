package relay

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// ==============================
// BUG 0184 盲转管道背压防误杀与死链回收回归测试
// ==============================

// TestBug0184_BlindPipeSurvivesSlowReceiverAcrossMultipleHeartbeats 验证当单侧接收端因 TCP 拥塞/慢消费产生写背压时：
//   - 解耦后的读协程仍能持续处理对端控制帧（Pong），不会因慢写饿死 Pong 读取；
//   - 空闲心跳不会在活跃写锁期间误杀健康隧道，且所有背压期间入队的帧在接收端恢复消费后 100% 保序送达；
//   - 发送端紧跟尾帧发起正常关闭时不会丢弃在途尾帧。
func TestBug0184_BlindPipeSurvivesSlowReceiverAcrossMultipleHeartbeats(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()

	// 在服务端 Listener 层仅对首个接入的 /client 连接注入可暂停下行写门控，
	// 规避 Linux loopback 4 MiB tcp_wmem / SetReadBuffer(4096) SWS 零窗口差异，
	// 跨平台 100% 确定性地在 Hub -> Client 方向制造真实写锁占用与有界队列满载背压，
	// 同时保持 Client -> Hub 上行 Read 完全畅通。
	clientGate := &writeGate{}
	srv, pipeDone, bothLinked := startBug0184PipeServer(
		t,
		"sess-bug-0184-backpressure",
		256*1024,
		50*time.Millisecond,
		relayPipeOptions{queueDepth: 8, writeTimeout: 3 * time.Second, gracefulDrainTimeout: 2 * time.Second},
		clientGate,
	)
	defer srv.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()

	wsAddr := strings.TrimPrefix(srv.URL, "http://")
	clientWS := dialWS(t, ctx, "ws://"+wsAddr+"/client")
	defer clientWS.CloseNow()
	clientWS.SetReadLimit(256 * 1024)

	daemonWS := dialWS(t, ctx, "ws://"+wsAddr+"/daemon")
	defer daemonWS.CloseNow()
	daemonWS.SetReadLimit(256 * 1024)

	<-bothLinked

	// 开启下行写门控，随后由 Daemon 连续推送 20 帧 32 KiB 密文块，确定性阻塞 Hub -> Client 写入并填满有界队列。
	clientGate.Pause()
	defer clientGate.Resume()
	const (
		frameCount = 20
		frameBytes = 32 * 1024
	)
	sendErrCh := make(chan error, 1)
	go func() {
		for i := 0; i < frameCount; i++ {
			frame := bytes.Repeat([]byte{byte(i + 1)}, frameBytes)
			if werr := daemonWS.Write(ctx, websocket.MessageBinary, frame); werr != nil {
				sendErrCh <- werr
				return
			}
		}
		// 紧随最后一帧发起优雅关闭，验证管道冲刷全部在途尾帧后再向对端发送 StatusNormalClosure。
		sendErrCh <- daemonWS.Close(websocket.StatusNormalClosure, "stream complete")
	}()

	// 维持下行写背压 260ms（跨越 5 个以上 50ms 心跳周期），期间 Client 持续保持读循环以响应任何控制帧。
	received := make([][]byte, 0, frameCount)
	readDone := make(chan error, 1)
	go func() {
		for len(received) < frameCount {
			typ, data, rerr := clientWS.Read(ctx)
			if rerr != nil {
				readDone <- rerr
				return
			}
			if typ != websocket.MessageBinary {
				readDone <- io.ErrUnexpectedEOF
				return
			}
			cp := make([]byte, len(data))
			copy(cp, data)
			received = append(received, cp)
		}
		readDone <- nil
	}()

	time.Sleep(260 * time.Millisecond)
	blocked := clientGate.blockedWrites.Load()
	clientGate.Resume()

	if blocked == 0 {
		t.Fatalf("expected Hub->Client write path to hit backpressure during pause")
	}
	if err := <-sendErrCh; err != nil {
		t.Fatalf("daemon burst send failed under backpressure: %v", err)
	}
	if err := <-readDone; err != nil {
		t.Fatalf("client read failed after backpressure lifted (got %d/%d frames): %v", len(received), frameCount, err)
	}
	for i := 0; i < frameCount; i++ {
		if len(received[i]) != frameBytes || received[i][0] != byte(i+1) {
			t.Fatalf("frame %d corrupted or out-of-order: len=%d firstByte=%d", i, len(received[i]), received[i][0])
		}
	}

	// 验证对端随后收到规范 StatusNormalClosure 握手，而非硬断连接。
	if _, _, closeErr := clientWS.Read(ctx); websocket.CloseStatus(closeErr) != websocket.StatusNormalClosure {
		t.Fatalf("expected StatusNormalClosure after graceful drain, got %v", closeErr)
	}
	select {
	case perr := <-pipeDone:
		if perr != nil {
			t.Fatalf("expected clean nil pipe exit after graceful drain, got %v", perr)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for pipeWebSockets to finish")
	}

	srv.Close()
	waitForCondition(t, 2*time.Second, func() bool {
		return runtime.NumGoroutine() <= baseGoroutines+4
	})
}

// TestBug0184_BlindPipeReapsSilentBlackholedPeer 验证当单侧连接彻底黑洞失联（既不发数据也不响应 Ping）时，
// 空闲心跳仍能在预期超时内精准判定死链并回收全部协程与连接句柄。
func TestBug0184_BlindPipeReapsSilentBlackholedPeer(t *testing.T) {
	srv, pipeDone, _ := startBug0184PipeServer(
		t,
		"sess-bug-0184-dead-peer",
		64*1024,
		80*time.Millisecond,
		relayPipeOptions{queueDepth: 4, writeTimeout: 300 * time.Millisecond, gracefulDrainTimeout: 200 * time.Millisecond},
		nil,
	)
	defer srv.Close()

	// 为 Client 端套一层黑洞 TCP 代理：握手后黑洞化双向字节（模拟 NAT 表项静默蒸发 / 半开死连接）。
	var blackhole atomic.Bool
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen blackhole proxy failed: %v", err)
	}
	defer proxyLn.Close()

	upstreamAddr := strings.TrimPrefix(srv.URL, "http://")
	go func() {
		for {
			dc, aerr := proxyLn.Accept()
			if aerr != nil {
				return
			}
			go func(down net.Conn) {
				defer down.Close()
				up, derr := net.Dial("tcp", upstreamAddr)
				if derr != nil {
					return
				}
				defer up.Close()

				pump := func(dst, src net.Conn) {
					buf := make([]byte, 4096)
					for {
						n, rerr := src.Read(buf)
						if n > 0 && !blackhole.Load() {
							if _, werr := dst.Write(buf[:n]); werr != nil {
								return
							}
						}
						if rerr != nil {
							return
						}
					}
				}
				go pump(up, down)
				pump(down, up)
			}(dc)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	clientWS := dialWS(t, ctx, "ws://"+proxyLn.Addr().String()+"/client")
	defer clientWS.CloseNow()
	daemonWS := dialWS(t, ctx, "ws://"+upstreamAddr+"/daemon")
	defer daemonWS.CloseNow()

	// 保持 Daemon 正常读循环（及时自动回 Pong），仅将 Client 切入静默黑洞。
	go func() {
		for {
			if _, _, rerr := daemonWS.Read(ctx); rerr != nil {
				return
			}
		}
	}()

	time.Sleep(30 * time.Millisecond)
	blackhole.Store(true)

	select {
	case perr := <-pipeDone:
		if perr == nil || !strings.Contains(perr.Error(), "client websocket ping failed") {
			t.Fatalf("expected client websocket ping failed error, got %v", perr)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("blackholed silent peer was not reaped within timeout")
	}
}

// TestBug0184_ShouldPingSideSkipsOutboundBurstAndPeerBackpressure 验证空闲心跳判定严格避让出站队列未清空、
// 对端读背压及突发写冷却窗，防止 Ping 的 setupWriteTimeout 在内核发送缓冲满载时误杀健康连接。
func TestBug0184_ShouldPingSideSkipsOutboundBurstAndPeerBackpressure(t *testing.T) {
	base := time.Now().UnixNano()
	idleAfter := base + int64(50*time.Millisecond)
	client := newRelaySideActivity(base)
	daemon := newRelaySideActivity(base)

	if !shouldPingSide(client, daemon, 0, idleAfter, 25*time.Millisecond, 25*time.Millisecond) {
		t.Fatalf("expected idle peer with empty outbound queue to be pingable")
	}
	if shouldPingSide(client, daemon, 3, idleAfter, 25*time.Millisecond, 25*time.Millisecond) {
		t.Fatalf("expected non-empty outbound queue to suppress ping")
	}
	daemon.readBackpressured.Store(true)
	if shouldPingSide(client, daemon, 0, idleAfter, 25*time.Millisecond, 25*time.Millisecond) {
		t.Fatalf("expected peer read backpressure to suppress ping on slow receiver")
	}
	daemon.readBackpressured.Store(false)

	client.lastWriteNano.Store(idleAfter - int64(5*time.Millisecond))
	if shouldPingSide(client, daemon, 0, idleAfter, 25*time.Millisecond, 25*time.Millisecond) {
		t.Fatalf("expected recent outbound write within burst cooldown to suppress ping")
	}
}

func startBug0184PipeServer(
	t *testing.T,
	sessionID string,
	maxFrameBytes int64,
	heartbeat time.Duration,
	opts relayPipeOptions,
	clientGate *writeGate,
) (*httptest.Server, <-chan error, <-chan struct{}) {
	t.Helper()
	pipeDone := make(chan error, 1)
	bothLinked := make(chan struct{})
	var (
		mu        sync.Mutex
		clientSrv *websocket.Conn
		daemonSrv *websocket.Conn
		readyOnce sync.Once
	)
	tryStart := func() {
		mu.Lock()
		c, d := clientSrv, daemonSrv
		mu.Unlock()
		if c != nil && d != nil {
			readyOnce.Do(func() {
				close(bothLinked)
				go func() {
					pipeDone <- pipeWebSocketsWithOptions(context.Background(), sessionID, c, d, maxFrameBytes, heartbeat, nil, opts)
				}()
			})
		}
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		mu.Lock()
		if r.URL.Path == "/client" {
			clientSrv = conn
		} else {
			daemonSrv = conn
		}
		mu.Unlock()
		tryStart()
		<-r.Context().Done()
	})
	if clientGate == nil {
		return httptest.NewServer(handler), pipeDone, bothLinked
	}
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen gated server failed: %v", err)
	}
	srv := httptest.NewUnstartedServer(handler)
	srv.Listener = &firstConnGatedListener{Listener: rawLn, gate: clientGate}
	srv.Start()
	return srv, pipeDone, bothLinked
}

type writeGate struct {
	mu            sync.Mutex
	paused        bool
	resumeCh      chan struct{}
	blockedWrites atomic.Int64
}

func (g *writeGate) Pause() {
	g.mu.Lock()
	if !g.paused {
		g.paused = true
		g.resumeCh = make(chan struct{})
	}
	g.mu.Unlock()
}

func (g *writeGate) Resume() {
	g.mu.Lock()
	if g.paused {
		g.paused = false
		close(g.resumeCh)
	}
	g.mu.Unlock()
}

func (g *writeGate) wait(connClosed <-chan struct{}) error {
	g.mu.Lock()
	if !g.paused {
		g.mu.Unlock()
		return nil
	}
	ch := g.resumeCh
	g.mu.Unlock()
	g.blockedWrites.Add(1)
	select {
	case <-ch:
		return nil
	case <-connClosed:
		return net.ErrClosed
	}
}

type gatedWriteConn struct {
	net.Conn
	gate      *writeGate
	closed    chan struct{}
	closeOnce sync.Once
}

func (c *gatedWriteConn) Write(p []byte) (int, error) {
	if err := c.gate.wait(c.closed); err != nil {
		return 0, err
	}
	return c.Conn.Write(p)
}

func (c *gatedWriteConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

type firstConnGatedListener struct {
	net.Listener
	gate    *writeGate
	wrapped atomic.Bool
}

func (l *firstConnGatedListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	if l.wrapped.CompareAndSwap(false, true) {
		return &gatedWriteConn{Conn: conn, gate: l.gate, closed: make(chan struct{})}, nil
	}
	return conn, nil
}
