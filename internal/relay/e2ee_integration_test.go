package relay_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	hubv1 "github.com/VerdorAI/VerdorHub/gen/verdor/hub/v1"
	"github.com/VerdorAI/VerdorHub/gen/verdor/hub/v1/hubv1connect"
	"github.com/VerdorAI/VerdorHub/internal/app"
	"github.com/VerdorAI/VerdorHub/internal/config"
	"github.com/VerdorAI/VerdorHub/internal/contracts"
	"github.com/VerdorAI/VerdorHub/internal/relay"
	"github.com/coder/websocket"
	"github.com/flynn/noise"
	"github.com/hashicorp/yamux"
)

// ==============================
// 端到端零知识穿透与协议解耦综合验收测试
// ==============================

const (
	mockV99MethodEcho = "MockV99Service/Echo"
	secretMarker      = "SECRET_VERDOR_PROMPT_42"
	noiseMaxChunkSize = 16 * 1024 // 单帧明文 16 KiB，确保加 AEAD tag 后远小于 Noise 65535 上限
)

func TestZeroKnowledgeE2EEPenetrationAndIsolation(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()

	// 1. 拉起完整 app.Runtime + httptest.Server（注入只读密文探针 TapFunc），全程不重启。
	var (
		tapMu       sync.Mutex
		tapTotal    int64
		tapCaptured bytes.Buffer
	)
	tapFunc := func(_ string, _ contracts.RelaySide, payload []byte) {
		tapMu.Lock()
		tapTotal += int64(len(payload))
		_, _ = tapCaptured.Write(payload)
		tapMu.Unlock()
	}

	dataDir := t.TempDir()
	cfg := config.DefaultConfig(dataDir)
	cfg.Storage.SQLitePath = filepath.Join(dataDir, "hub.sqlite3")
	cfg.Auth.MfaRequired = false
	cfg.Auth.BootstrapOwnerUser = "owner"
	cfg.Auth.BootstrapOwnerPass = "OwnerZeroKnowledge1!"
	cfg.Relay.HeartbeatIntervalSec = 10
	cfg.Relay.ControlReadTimeoutSec = 30
	cfg.Relay.PairTimeoutSec = 5

	quietLogger := slog.New(slog.NewTextHandler(io.Discard, nil))
	rt, err := app.New(cfg, app.Options{
		Logger: quietLogger,
		Tap:    tapFunc,
	})
	if err != nil {
		t.Fatalf("app.New failed: %v", err)
	}
	httpSrv := httptest.NewServer(rt.Handler())
	defer func() {
		_ = rt.Close()
		httpSrv.Close()
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	authClient := hubv1connect.NewAuthServiceClient(httpSrv.Client(), httpSrv.URL)
	daemonPairClient := hubv1connect.NewDaemonPairingServiceClient(httpSrv.Client(), httpSrv.URL)
	tokenClient := hubv1connect.NewRelayTokenServiceClient(httpSrv.Client(), httpSrv.URL)
	nodeClient := hubv1connect.NewNodeDirectoryServiceClient(httpSrv.Client(), httpSrv.URL)

	// 登录唯一主账号获取短期 JWT，并经由 DaemonPairingService 临时配对链接兑换长期 vhub_ 节点令牌。
	loginResp, err := authClient.Login(ctx, connect.NewRequest(&hubv1.LoginRequest{
		Username: "owner",
		Password: "OwnerZeroKnowledge1!",
	}))
	if err != nil {
		t.Fatalf("owner Login failed: %v", err)
	}
	accessToken := loginResp.Msg.GetTokens().GetAccessToken()
	userID := loginResp.Msg.GetTokens().GetUser().GetUserId()

	const daemonID = "daemon-e2ee-01"
	linkReq := connect.NewRequest(&hubv1.CreateDaemonPairingLinkRequest{Label: "mac-studio-e2ee"})
	linkReq.Header().Set("Authorization", "Bearer "+accessToken)
	linkResp, err := daemonPairClient.CreateDaemonPairingLink(ctx, linkReq)
	if err != nil {
		t.Fatalf("CreateDaemonPairingLink failed: %v", err)
	}
	exResp, err := daemonPairClient.ExchangeDaemonPairingKey(ctx, connect.NewRequest(&hubv1.ExchangeDaemonPairingKeyRequest{
		PairingCode: linkResp.Msg.GetPlaintextCode(),
		DaemonId:    daemonID,
		Hostname:    "mac-studio-e2ee",
		OsArch:      "darwin/arm64",
		Label:       "mac-studio-e2ee",
	}))
	if err != nil {
		t.Fatalf("ExchangeDaemonPairingKey failed: %v", err)
	}
	relayTokenID := exResp.Msg.GetToken().GetTokenId()
	relayPlainToken := exResp.Msg.GetRelayToken()

	// 2. 启动模拟 Daemon：生成真实 Curve25519 静态密钥对，注册控制连接并在 yamux Stream 上提供 MockV99Service/Echo。
	daemonKeypair, err := noise.DH25519.GenerateKeypair(rand.Reader)
	if err != nil {
		t.Fatalf("generate daemon Curve25519 keypair failed: %v", err)
	}
	wsBaseURL := "ws" + strings.TrimPrefix(httpSrv.URL, "http")

	simDaemon := startMockE2EEDaemon(t, ctx, wsBaseURL, relayPlainToken, daemonID, daemonKeypair)
	defer simDaemon.stop()

	// 客户端 TOFU 信任库（记录首次静默钉扎的公钥与 8 位短指纹）。
	tofu := newTOFUTrustStore()

	// ------------------------------
	// 场景 1：版本解耦与 512 KiB 大载荷穿透
	// ------------------------------
	clientA := openE2EEClientTunnel(t, ctx, httpSrv.URL, wsBaseURL, accessToken, nodeClient, daemonID, tofu, nil)
	defer clientA.close()

	// 验证首次静默钉扎已记录 8 位短指纹 XXXX-XXXX。
	pinnedFP, pinned := tofu.fingerprint(daemonID)
	wantFP := contracts.FormatPubKeyFingerprint(daemonKeypair.Public)
	if !pinned || pinnedFP != wantFP || len(pinnedFP) != 9 || pinnedFP[4] != '-' {
		t.Fatalf("unexpected TOFU pinned fingerprint: pinned=%v got=%q want=%q", pinned, pinnedFP, wantFP)
	}

	// 小消息（含敏感明文标记）穿透测试。
	smallPayload := []byte("hello-from-client-a:" + secretMarker)
	gotSmall, err := callMockV99Echo(clientA.yamuxSess, smallPayload)
	if err != nil {
		t.Fatalf("clientA small MockV99Service/Echo failed: %v", err)
	}
	if !bytes.Equal(gotSmall, smallPayload) {
		t.Fatalf("small echo payload mismatch: got=%q want=%q", gotSmall, smallPayload)
	}

	// 512 KiB 大载荷穿透测试（内嵌敏感明文与伪随机字节）。
	largePayload := make([]byte, 512*1024)
	if _, err := rand.Read(largePayload); err != nil {
		t.Fatalf("generate 512 KiB payload failed: %v", err)
	}
	copy(largePayload[1024:], []byte(secretMarker))
	copy(largePayload[256*1024:], []byte(mockV99MethodEcho))

	gotLarge, err := callMockV99Echo(clientA.yamuxSess, largePayload)
	if err != nil {
		t.Fatalf("clientA 512 KiB MockV99Service/Echo failed: %v", err)
	}
	if !bytes.Equal(gotLarge, largePayload) {
		t.Fatalf("512 KiB echo payload mismatch: gotLen=%d wantLen=%d", len(gotLarge), len(largePayload))
	}

	// ------------------------------
	// 场景 2：零知识密文探针断言
	// ------------------------------
	tapMu.Lock()
	totalBytes := tapTotal
	rawTransit := append([]byte(nil), tapCaptured.Bytes()...)
	tapMu.Unlock()

	if totalBytes <= 512*1024 {
		t.Fatalf("expected tapped ciphertext bytes > 512 KiB, got %d", totalBytes)
	}
	if bytes.Contains(rawTransit, []byte(secretMarker)) {
		t.Fatalf("ZERO-KNOWLEDGE VIOLATION: tapped relay bytes contain plaintext marker %q", secretMarker)
	}
	if bytes.Contains(rawTransit, []byte("MockV99Service")) {
		t.Fatalf("ZERO-KNOWLEDGE VIOLATION: tapped relay bytes contain inner protocol name MockV99Service")
	}

	// ------------------------------
	// 场景 3：双客户端并发隔离（关闭 Client A 后 Client B 零中断）
	// ------------------------------
	clientB := openE2EEClientTunnel(t, ctx, httpSrv.URL, wsBaseURL, accessToken, nodeClient, daemonID, tofu, nil)
	defer clientB.close()

	if got := rt.Broker().ActiveCount(userID); got != 2 {
		t.Fatalf("expected 2 concurrent active tunnels, got %d", got)
	}

	// Client B 在并行状态先验证收发正常。
	gotB1, err := callMockV99Echo(clientB.yamuxSess, []byte("client-b-before-close-a"))
	if err != nil || string(gotB1) != "client-b-before-close-a" {
		t.Fatalf("clientB pre-close echo failed: got=%q err=%v", gotB1, err)
	}

	// 主动关闭 Client A，等待其配额释放至 1。
	clientA.close()
	waitUntil(t, 3*time.Second, func() bool {
		return rt.Broker().ActiveCount(userID) == 1
	})

	// Client B 继续多次收发（含 64 KiB 载荷），确认零中断。
	afterClosePayload := bytes.Repeat([]byte("CLIENT_B_ALIVE_"), 4096)
	gotB2, err := callMockV99Echo(clientB.yamuxSess, afterClosePayload)
	if err != nil || !bytes.Equal(gotB2, afterClosePayload) {
		t.Fatalf("clientB echo after closing clientA failed: len=%d err=%v", len(gotB2), err)
	}

	// ------------------------------
	// 场景 4：TOFU 防被攻陷 Hub 篡改公钥
	// ------------------------------
	forgedKeypair, err := noise.DH25519.GenerateKeypair(rand.Reader)
	if err != nil {
		t.Fatalf("generate forged keypair failed: %v", err)
	}
	openTamperReq := connect.NewRequest(&hubv1.OpenRelaySessionRequest{DaemonId: daemonID})
	openTamperReq.Header().Set("Authorization", "Bearer "+accessToken)
	openTamperResp, err := nodeClient.OpenRelaySession(ctx, openTamperReq)
	if err != nil {
		t.Fatalf("OpenRelaySession for TOFU test failed: %v", err)
	}
	// 模拟恶意/被攻陷 Hub 篡改返回的 daemon_static_pubkey，客户端在进入 Noise 握手前必须立刻拒绝。
	tamperedPub := forgedKeypair.Public
	tamperedFP := contracts.FormatPubKeyFingerprint(tamperedPub)
	if err := tofu.verifyOrPin(daemonID, tamperedPub, tamperedFP); !errors.Is(err, errTOFUKeyMismatch) {
		t.Fatalf("expected errTOFUKeyMismatch for tampered daemon pubkey, got %v", err)
	}
	// 客户端中止握手，取消该次未消费的测试会话以归还配额。
	rt.Broker().CancelSession(openTamperResp.Msg.GetSessionId())

	// ------------------------------
	// 场景 5：吊销令牌即时级联断开（控制面 + Client B 数据面 + 重连 401）
	// ------------------------------
	revokeReq := connect.NewRequest(&hubv1.RevokeRelayTokenRequest{TokenId: relayTokenID})
	revokeReq.Header().Set("Authorization", "Bearer "+accessToken)
	if _, err := tokenClient.RevokeRelayToken(ctx, revokeReq); err != nil {
		t.Fatalf("RevokeRelayToken failed: %v", err)
	}

	// 验证在线 Daemon 控制连接立即收到 revoke_notice(token_revoked) 并退出。
	select {
	case reason := <-simDaemon.revokeReasonCh:
		if reason != contracts.RevokeReasonTokenRevoked {
			t.Fatalf("expected revoke_notice reason %q, got %q", contracts.RevokeReasonTokenRevoked, reason)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for daemon revoke_notice(token_revoked)")
	}

	// 验证活跃的 Client B 隧道被同步切断。
	waitUntil(t, 3*time.Second, func() bool {
		if clientB.yamuxSess.IsClosed() {
			return true
		}
		_, echoErr := callMockV99Echo(clientB.yamuxSess, []byte("should-fail-after-revoke"))
		return echoErr != nil
	})
	clientB.close()

	// 验证再次携带已吊销令牌拨入 /bridge/v1/relay/daemon/control 收到 HTTP 401。
	_, redialResp, redialErr := websocket.Dial(ctx, wsBaseURL+contracts.RelayDaemonControlWSPath, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + relayPlainToken}},
	})
	if redialErr == nil {
		t.Fatalf("expected revoked token dial to fail")
	}
	if redialResp == nil || redialResp.StatusCode != http.StatusUnauthorized {
		status := 0
		if redialResp != nil {
			status = redialResp.StatusCode
		}
		t.Fatalf("expected HTTP 401 for revoked relay token, got status=%d err=%v", status, redialErr)
	}

	// ------------------------------
	// 场景 6：配额归零与 goroutine 无泄漏回收
	// ------------------------------
	simDaemon.stop()
	waitUntil(t, 3*time.Second, func() bool {
		return rt.Broker().ActiveCount(userID) == 0
	})

	_ = rt.Close()
	httpSrv.Close()

	waitUntil(t, 3*time.Second, func() bool {
		return runtime.NumGoroutine() <= baseGoroutines+6
	})
}

// ==============================
// 客户端 TOFU 信任库与连接夹具
// ==============================

var errTOFUKeyMismatch = errors.New("tofu: daemon static pubkey mismatch")

type tofuRecord struct {
	pubKey      []byte
	fingerprint string
}

type tofuTrustStore struct {
	mu      sync.Mutex
	records map[string]tofuRecord
}

func newTOFUTrustStore() *tofuTrustStore {
	return &tofuTrustStore{records: make(map[string]tofuRecord)}
}

func (s *tofuTrustStore) verifyOrPin(daemonID string, pubKey []byte, fingerprint string) error {
	if err := contracts.ValidatePubKey(pubKey); err != nil {
		return err
	}
	computedFP := contracts.FormatPubKeyFingerprint(pubKey)
	if fingerprint != "" && fingerprint != computedFP {
		return fmt.Errorf("%w: fingerprint mismatch got=%s computed=%s", errTOFUKeyMismatch, fingerprint, computedFP)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.records[daemonID]; ok {
		if !bytes.Equal(existing.pubKey, pubKey) || existing.fingerprint != computedFP {
			return fmt.Errorf("%w: pinned=%s received=%s", errTOFUKeyMismatch, existing.fingerprint, computedFP)
		}
		return nil
	}
	copied := make([]byte, len(pubKey))
	copy(copied, pubKey)
	s.records[daemonID] = tofuRecord{pubKey: copied, fingerprint: computedFP}
	return nil
}

func (s *tofuTrustStore) fingerprint(daemonID string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.records[daemonID]
	return rec.fingerprint, ok
}

type e2eeClientTunnel struct {
	wsConn    *websocket.Conn
	noiseConn *noiseWSConn
	yamuxSess *yamux.Session
	once      sync.Once
}

func (c *e2eeClientTunnel) close() {
	c.once.Do(func() {
		if c.yamuxSess != nil {
			_ = c.yamuxSess.Close()
		}
		if c.noiseConn != nil {
			_ = c.noiseConn.Close()
		}
	})
}

func openE2EEClientTunnel(
	t *testing.T,
	ctx context.Context,
	_ string,
	wsBaseURL string,
	accessToken string,
	nodeClient hubv1connect.NodeDirectoryServiceClient,
	daemonID string,
	tofu *tofuTrustStore,
	overridePubKey []byte,
) *e2eeClientTunnel {
	t.Helper()

	openReq := connect.NewRequest(&hubv1.OpenRelaySessionRequest{DaemonId: daemonID})
	openReq.Header().Set("Authorization", "Bearer "+accessToken)
	openResp, err := nodeClient.OpenRelaySession(ctx, openReq)
	if err != nil {
		t.Fatalf("OpenRelaySession failed: %v", err)
	}

	daemonPub := openResp.Msg.GetDaemonStaticPubkey()
	fp := openResp.Msg.GetPubkeyFingerprint()
	if overridePubKey != nil {
		daemonPub = overridePubKey
		fp = contracts.FormatPubKeyFingerprint(overridePubKey)
	}
	if err := tofu.verifyOrPin(daemonID, daemonPub, fp); err != nil {
		t.Fatalf("TOFU verification failed unexpectedly: %v", err)
	}

	wsURL := wsBaseURL + openResp.Msg.GetRelayWsPath() + "?ticket=" + openResp.Msg.GetClientTicket()
	wsConn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial client relay ws failed: %v", err)
	}
	wsConn.SetReadLimit(4 * 1024 * 1024)

	nc, err := handshakeNoiseNKInitiator(ctx, wsConn, daemonPub)
	if err != nil {
		_ = wsConn.CloseNow()
		t.Fatalf("Noise NK initiator handshake failed: %v", err)
	}

	ymCfg := yamux.DefaultConfig()
	ymCfg.LogOutput = io.Discard
	ymCfg.EnableKeepAlive = false
	sess, err := yamux.Client(nc, ymCfg)
	if err != nil {
		_ = nc.Close()
		t.Fatalf("yamux.Client failed: %v", err)
	}
	return &e2eeClientTunnel{
		wsConn:    wsConn,
		noiseConn: nc,
		yamuxSess: sess,
	}
}

// ==============================
// 模拟 Daemon 控制面 + Noise NK Responder + yamux MockV99Service/Echo
// ==============================

type mockE2EEDaemon struct {
	cancel         context.CancelFunc
	controlConn    *websocket.Conn
	revokeReasonCh chan contracts.RevokeReason
	wg             sync.WaitGroup
	stopOnce       sync.Once
}

func startMockE2EEDaemon(
	t *testing.T,
	parentCtx context.Context,
	wsBaseURL string,
	relayPlainToken string,
	daemonID string,
	keypair noise.DHKey,
) *mockE2EEDaemon {
	t.Helper()

	dCtx, cancel := context.WithCancel(parentCtx)
	controlConn, _, err := websocket.Dial(dCtx, wsBaseURL+contracts.RelayDaemonControlWSPath, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + relayPlainToken}},
	})
	if err != nil {
		cancel()
		t.Fatalf("daemon control dial failed: %v", err)
	}

	regRaw, err := relay.EncodeControlFrame(relay.RegisterControlFrame{
		Type:               relay.FrameTypeRegisterControl,
		DaemonID:           daemonID,
		Hostname:           "mac-studio.e2ee",
		OSArch:             "darwin/arm64",
		DaemonStaticPubKey: base64.StdEncoding.EncodeToString(keypair.Public),
	})
	if err != nil {
		cancel()
		_ = controlConn.CloseNow()
		t.Fatalf("encode register_control failed: %v", err)
	}
	if err := controlConn.Write(dCtx, websocket.MessageText, regRaw); err != nil {
		cancel()
		_ = controlConn.CloseNow()
		t.Fatalf("write register_control failed: %v", err)
	}
	_, ackRaw, err := controlConn.Read(dCtx)
	if err != nil {
		cancel()
		_ = controlConn.CloseNow()
		t.Fatalf("read register_ack failed: %v", err)
	}
	var ack relay.RegisterAckFrame
	if err := json.Unmarshal(ackRaw, &ack); err != nil || ack.Type != relay.FrameTypeRegisterAck {
		cancel()
		_ = controlConn.CloseNow()
		t.Fatalf("unexpected register_ack: raw=%s err=%v", string(ackRaw), err)
	}

	d := &mockE2EEDaemon{
		cancel:         cancel,
		controlConn:    controlConn,
		revokeReasonCh: make(chan contracts.RevokeReason, 4),
	}

	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		for {
			_, raw, readErr := controlConn.Read(dCtx)
			if readErr != nil {
				return
			}
			frameType, err := relay.DecodeControlFrameType(raw)
			if err != nil {
				continue
			}
			switch frameType {
			case relay.FrameTypePing:
				pongRaw, _ := relay.EncodeControlFrame(relay.PongFrame{
					Type: relay.FrameTypePong,
					TsMs: time.Now().UTC().UnixMilli(),
				})
				_ = controlConn.Write(dCtx, websocket.MessageText, pongRaw)
			case relay.FrameTypeRevokeNotice:
				var notice relay.RevokeNoticeFrame
				if json.Unmarshal(raw, &notice) == nil {
					select {
					case d.revokeReasonCh <- notice.Reason:
					default:
					}
				}
				return
			case relay.FrameTypeConnectRequest:
				var req relay.ConnectRequestFrame
				if json.Unmarshal(raw, &req) != nil {
					continue
				}
				d.wg.Add(1)
				go func(connReq relay.ConnectRequestFrame) {
					defer d.wg.Done()
					serveDaemonDataTunnel(dCtx, wsBaseURL, connReq, keypair)
				}(req)
			}
		}
	}()

	return d
}

func (d *mockE2EEDaemon) stop() {
	d.stopOnce.Do(func() {
		d.cancel()
		if d.controlConn != nil {
			_ = d.controlConn.CloseNow()
		}
		d.wg.Wait()
	})
}

func serveDaemonDataTunnel(ctx context.Context, wsBaseURL string, req relay.ConnectRequestFrame, keypair noise.DHKey) {
	dataURL := wsBaseURL + req.RelayWSPath + "?ticket=" + req.DaemonTicket
	wsConn, _, err := websocket.Dial(ctx, dataURL, nil)
	if err != nil {
		return
	}
	wsConn.SetReadLimit(4 * 1024 * 1024)

	nc, err := handshakeNoiseNKResponder(ctx, wsConn, keypair)
	if err != nil {
		_ = wsConn.CloseNow()
		return
	}
	defer func() { _ = nc.Close() }()

	ymCfg := yamux.DefaultConfig()
	ymCfg.LogOutput = io.Discard
	ymCfg.EnableKeepAlive = false
	sess, err := yamux.Server(nc, ymCfg)
	if err != nil {
		return
	}
	defer func() { _ = sess.Close() }()

	go func() {
		<-ctx.Done()
		_ = sess.Close()
		_ = nc.Close()
	}()

	for {
		stream, err := sess.AcceptStream()
		if err != nil {
			return
		}
		go handleMockV99Stream(stream)
	}
}

// ==============================
// Hub 完全不知情的自定义内层协议 MockV99Service/Echo
// ==============================

func handleMockV99Stream(stream net.Conn) {
	defer func() { _ = stream.Close() }()

	methodBytes, err := readLengthPrefixed(stream)
	if err != nil {
		return
	}
	bodyBytes, err := readLengthPrefixed(stream)
	if err != nil {
		return
	}
	if string(methodBytes) != mockV99MethodEcho {
		_ = writeLengthPrefixed(stream, []byte("ERR_UNSUPPORTED"))
		_ = writeLengthPrefixed(stream, nil)
		return
	}
	if err := writeLengthPrefixed(stream, []byte("OK")); err != nil {
		return
	}
	_ = writeLengthPrefixed(stream, bodyBytes)
}

func callMockV99Echo(sess *yamux.Session, payload []byte) ([]byte, error) {
	stream, err := sess.OpenStream()
	if err != nil {
		return nil, err
	}
	defer func() { _ = stream.Close() }()

	if err := writeLengthPrefixed(stream, []byte(mockV99MethodEcho)); err != nil {
		return nil, err
	}
	if err := writeLengthPrefixed(stream, payload); err != nil {
		return nil, err
	}
	status, err := readLengthPrefixed(stream)
	if err != nil {
		return nil, err
	}
	if string(status) != "OK" {
		return nil, fmt.Errorf("mock v99 status=%q", string(status))
	}
	return readLengthPrefixed(stream)
}

func writeLengthPrefixed(w io.Writer, data []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(data) == 0 {
		return nil
	}
	_, err := w.Write(data)
	return err
}

func readLengthPrefixed(r io.Reader) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 {
		return []byte{}, nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// ==============================
// Noise NK over WebSocket Binary 帧封装（实现 net.Conn 承载 yamux）
// ==============================

var noiseCipherSuite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)

type noiseWSConn struct {
	ws      *websocket.Conn
	ctx     context.Context
	cancel  context.CancelFunc
	sendCS  *noise.CipherState
	recvCS  *noise.CipherState
	readMu  sync.Mutex
	writeMu sync.Mutex
	readBuf bytes.Buffer
}

var _ net.Conn = (*noiseWSConn)(nil)

func handshakeNoiseNKInitiator(parentCtx context.Context, ws *websocket.Conn, peerStaticPub []byte) (*noiseWSConn, error) {
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite: noiseCipherSuite,
		Random:      rand.Reader,
		Pattern:     noise.HandshakeNK,
		Initiator:   true,
		PeerStatic:  peerStaticPub,
	})
	if err != nil {
		return nil, err
	}

	// -> e, es
	msg1, _, _, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, err
	}
	if err := writeFramedWSBinary(parentCtx, ws, msg1); err != nil {
		return nil, err
	}

	// <- e, ee
	msg2, err := readFramedWSBinary(parentCtx, ws)
	if err != nil {
		return nil, err
	}
	_, cs1, cs2, err := hs.ReadMessage(nil, msg2)
	if err != nil {
		return nil, err
	}
	// Noise Split(): cs1 为 Initiator->Responder，cs2 为 Responder->Initiator。
	connCtx, cancel := context.WithCancel(context.Background())
	return &noiseWSConn{
		ws:     ws,
		ctx:    connCtx,
		cancel: cancel,
		sendCS: cs1,
		recvCS: cs2,
	}, nil
}

func handshakeNoiseNKResponder(parentCtx context.Context, ws *websocket.Conn, staticKeypair noise.DHKey) (*noiseWSConn, error) {
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   noiseCipherSuite,
		Random:        rand.Reader,
		Pattern:       noise.HandshakeNK,
		Initiator:     false,
		StaticKeypair: staticKeypair,
	})
	if err != nil {
		return nil, err
	}

	// -> e, es
	msg1, err := readFramedWSBinary(parentCtx, ws)
	if err != nil {
		return nil, err
	}
	if _, _, _, err := hs.ReadMessage(nil, msg1); err != nil {
		return nil, err
	}

	// <- e, ee
	msg2, cs1, cs2, err := hs.WriteMessage(nil, nil)
	if err != nil {
		return nil, err
	}
	if err := writeFramedWSBinary(parentCtx, ws, msg2); err != nil {
		return nil, err
	}

	// Noise Split(): Responder 使用 cs2 加密发送，使用 cs1 解密接收。
	connCtx, cancel := context.WithCancel(context.Background())
	return &noiseWSConn{
		ws:     ws,
		ctx:    connCtx,
		cancel: cancel,
		sendCS: cs2,
		recvCS: cs1,
	}, nil
}

func (c *noiseWSConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	for c.readBuf.Len() == 0 {
		ciphertext, err := readFramedWSBinary(c.ctx, c.ws)
		if err != nil {
			return 0, err
		}
		plaintext, err := c.recvCS.Decrypt(nil, nil, ciphertext)
		if err != nil {
			return 0, fmt.Errorf("noise decrypt failed: %w", err)
		}
		_, _ = c.readBuf.Write(plaintext)
	}
	return c.readBuf.Read(p)
}

func (c *noiseWSConn) Write(p []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	written := 0
	for len(p) > 0 {
		chunkLen := len(p)
		if chunkLen > noiseMaxChunkSize {
			chunkLen = noiseMaxChunkSize
		}
		ciphertext, err := c.sendCS.Encrypt(nil, nil, p[:chunkLen])
		if err != nil {
			return written, fmt.Errorf("noise encrypt failed: %w", err)
		}
		if err := writeFramedWSBinary(c.ctx, c.ws, ciphertext); err != nil {
			return written, err
		}
		written += chunkLen
		p = p[chunkLen:]
	}
	return written, nil
}

func (c *noiseWSConn) Close() error {
	c.cancel()
	return c.ws.CloseNow()
}

func (c *noiseWSConn) LocalAddr() net.Addr                { return dummyAddr("noise-ws-local") }
func (c *noiseWSConn) RemoteAddr() net.Addr               { return dummyAddr("noise-ws-remote") }
func (c *noiseWSConn) SetDeadline(_ time.Time) error      { return nil }
func (c *noiseWSConn) SetReadDeadline(_ time.Time) error  { return nil }
func (c *noiseWSConn) SetWriteDeadline(_ time.Time) error { return nil }

type dummyAddr string

func (d dummyAddr) Network() string { return "websocket-noise" }
func (d dummyAddr) String() string  { return string(d) }

func writeFramedWSBinary(ctx context.Context, ws *websocket.Conn, payload []byte) error {
	frame := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(payload)))
	copy(frame[4:], payload)
	return ws.Write(ctx, websocket.MessageBinary, frame)
}

func readFramedWSBinary(ctx context.Context, ws *websocket.Conn) ([]byte, error) {
	typ, frame, err := ws.Read(ctx)
	if err != nil {
		return nil, err
	}
	if typ != websocket.MessageBinary {
		return nil, fmt.Errorf("expected binary websocket frame, got %v", typ)
	}
	if len(frame) < 4 {
		return nil, io.ErrUnexpectedEOF
	}
	n := binary.BigEndian.Uint32(frame[:4])
	if int(n) != len(frame)-4 {
		return nil, fmt.Errorf("framed ciphertext length mismatch: header=%d actual=%d", n, len(frame)-4)
	}
	return frame[4:], nil
}

func waitUntil(t *testing.T, timeout time.Duration, check func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if check() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("condition not met within %v", timeout)
}
