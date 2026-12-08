package relay

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
	"github.com/coder/websocket"
)

// ==============================
// 协议帧校验单元测试
// ==============================

func TestDecodeRegisterControlValidation(t *testing.T) {
	validPub := bytes.Repeat([]byte{0x42}, contracts.Curve25519PubKeyLen)
	validB64 := base64.StdEncoding.EncodeToString(validPub)

	validRaw, _ := json.Marshal(RegisterControlFrame{
		Type:               FrameTypeRegisterControl,
		DaemonID:           "daemon-mac-01",
		Hostname:           "mac-studio.local",
		OSArch:             "darwin/arm64",
		DaemonStaticPubKey: validB64,
	})
	frame, pub, err := DecodeRegisterControl(validRaw)
	if err != nil {
		t.Fatalf("expected valid register_control, got err=%v", err)
	}
	if frame.DaemonID != "daemon-mac-01" || !bytes.Equal(pub, validPub) {
		t.Fatalf("unexpected decoded frame=%+v pubLen=%d", frame, len(pub))
	}

	cases := []struct {
		name  string
		frame RegisterControlFrame
	}{
		{
			name: "empty_daemon_id",
			frame: RegisterControlFrame{
				Type:               FrameTypeRegisterControl,
				DaemonID:           "   ",
				DaemonStaticPubKey: validB64,
			},
		},
		{
			name: "daemon_id_too_long",
			frame: RegisterControlFrame{
				Type:               FrameTypeRegisterControl,
				DaemonID:           strings.Repeat("a", MaxDaemonIDLen+1),
				DaemonStaticPubKey: validB64,
			},
		},
		{
			name: "hostname_too_long",
			frame: RegisterControlFrame{
				Type:               FrameTypeRegisterControl,
				DaemonID:           "d1",
				Hostname:           strings.Repeat("h", MaxHostnameLen+1),
				DaemonStaticPubKey: validB64,
			},
		},
		{
			name: "os_arch_too_long",
			frame: RegisterControlFrame{
				Type:               FrameTypeRegisterControl,
				DaemonID:           "d1",
				OSArch:             strings.Repeat("x", MaxOSArchLen+1),
				DaemonStaticPubKey: validB64,
			},
		},
		{
			name: "wrong_pubkey_len",
			frame: RegisterControlFrame{
				Type:               FrameTypeRegisterControl,
				DaemonID:           "d1",
				DaemonStaticPubKey: base64.StdEncoding.EncodeToString([]byte("too-short")),
			},
		},
		{
			name: "wrong_frame_type",
			frame: RegisterControlFrame{
				Type:               FrameTypePong,
				DaemonID:           "d1",
				DaemonStaticPubKey: validB64,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(tc.frame)
			if _, _, err := DecodeRegisterControl(raw); !errors.Is(err, contracts.ErrInvalidArgument) {
				t.Fatalf("expected ErrInvalidArgument, got %v", err)
			}
		})
	}
}

// ==============================
// TicketBroker 配对、配额、超时与盲转发测试
// ==============================

func TestTicketBrokerPairAnyOrderAndTapAndQuota(t *testing.T) {
	for _, daemonFirst := range []bool{false, true} {
		name := "client_first"
		if daemonFirst {
			name = "daemon_first"
		}
		t.Run(name, func(t *testing.T) {
			var (
				tapMu  sync.Mutex
				tapped [][]byte
			)
			broker := NewTicketBroker(BrokerConfig{
				TicketTTL:            5 * time.Second,
				PairTimeout:          2 * time.Second,
				MaxTunnelsPerAccount: 2,
				SweepInterval:        100 * time.Millisecond,
				MaxFrameBytes:        1024 * 1024,
				HeartbeatInterval:    500 * time.Millisecond,
				Tap: func(_ string, _ contracts.RelaySide, payload []byte) {
					tapMu.Lock()
					tapped = append(tapped, payload)
					tapMu.Unlock()
				},
			})
			defer broker.Close()

			srv := newRelayTestServer(t, broker)
			defer srv.Close()

			ticket, err := broker.IssuePair("u1", "d1", "tok1")
			if err != nil {
				t.Fatalf("IssuePair failed: %v", err)
			}
			if got := broker.ActiveCount("u1"); got != 1 {
				t.Fatalf("expected ActiveCount=1, got %d", got)
			}

			wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()

			var clientConn, daemonConn *websocket.Conn
			if daemonFirst {
				daemonConn = dialWS(t, ctx, wsURL+"/daemon?ticket="+ticket.DaemonTicket)
				time.Sleep(30 * time.Millisecond)
				clientConn = dialWS(t, ctx, wsURL+"/client?ticket="+ticket.ClientTicket)
			} else {
				clientConn = dialWS(t, ctx, wsURL+"/client?ticket="+ticket.ClientTicket)
				time.Sleep(30 * time.Millisecond)
				daemonConn = dialWS(t, ctx, wsURL+"/daemon?ticket="+ticket.DaemonTicket)
			}

			// 双向二进制盲转发校验。
			msgC2D := []byte{0xde, 0xad, 0xbe, 0xef}
			if err := clientConn.Write(ctx, websocket.MessageBinary, msgC2D); err != nil {
				t.Fatalf("client write failed: %v", err)
			}
			typ, gotC2D, err := daemonConn.Read(ctx)
			if err != nil || typ != websocket.MessageBinary || !bytes.Equal(gotC2D, msgC2D) {
				t.Fatalf("daemon read mismatch: typ=%v data=%x err=%v", typ, gotC2D, err)
			}

			msgD2C := []byte{0xca, 0xfe, 0xba, 0xbe}
			if err := daemonConn.Write(ctx, websocket.MessageBinary, msgD2C); err != nil {
				t.Fatalf("daemon write failed: %v", err)
			}
			typ, gotD2C, err := clientConn.Read(ctx)
			if err != nil || typ != websocket.MessageBinary || !bytes.Equal(gotD2C, msgD2C) {
				t.Fatalf("client read mismatch: typ=%v data=%x err=%v", typ, gotD2C, err)
			}

			// 关闭一侧后验证对端退出且配额精确归零。
			_ = clientConn.Close(websocket.StatusNormalClosure, "done")
			_, _, _ = daemonConn.Read(ctx)
			_ = daemonConn.CloseNow()

			waitForCondition(t, 2*time.Second, func() bool {
				return broker.ActiveCount("u1") == 0
			})

			tapMu.Lock()
			gotTapped := len(tapped)
			tapMu.Unlock()
			if gotTapped != 2 {
				t.Fatalf("expected 2 tapped frames, got %d", gotTapped)
			}
		})
	}
}

func TestTicketBrokerPairTimeout4408AndQuotaRelease(t *testing.T) {
	broker := NewTicketBroker(BrokerConfig{
		TicketTTL:            5 * time.Second,
		PairTimeout:          150 * time.Millisecond,
		MaxTunnelsPerAccount: 1,
		SweepInterval:        50 * time.Millisecond,
		HeartbeatInterval:    time.Second,
	})
	defer broker.Close()

	srv := newRelayTestServer(t, broker)
	defer srv.Close()

	ticket, err := broker.IssuePair("u1", "d1", "tok1")
	if err != nil {
		t.Fatalf("IssuePair failed: %v", err)
	}
	// 达到单账号上限 1，再次签发应立即返回 ErrTunnelQuotaExceeded。
	if _, err := broker.IssuePair("u1", "d1", "tok1"); !errors.Is(err, contracts.ErrTunnelQuotaExceeded) {
		t.Fatalf("expected ErrTunnelQuotaExceeded, got %v", err)
	}

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	clientConn := dialWS(t, ctx, wsURL+"/client?ticket="+ticket.ClientTicket)
	defer clientConn.CloseNow()

	_, _, err = clientConn.Read(ctx)
	if status := websocket.CloseStatus(err); status != websocket.StatusCode(contracts.WSCloseCodePairTimeout) {
		t.Fatalf("expected close code %d, got %d (err=%v)", contracts.WSCloseCodePairTimeout, status, err)
	}

	waitForCondition(t, 2*time.Second, func() bool {
		return broker.ActiveCount("u1") == 0
	})

	// 配额归还后可重新签发。
	nextTicket, err := broker.IssuePair("u1", "d1", "tok1")
	if err != nil {
		t.Fatalf("IssuePair after quota release failed: %v", err)
	}
	broker.CancelSession(nextTicket.SessionID)
	if got := broker.ActiveCount("u1"); got != 0 {
		t.Fatalf("expected ActiveCount=0 after CancelSession, got %d", got)
	}
}

func TestTicketBrokerRejectReplayWrongSideAndTextFrame(t *testing.T) {
	broker := NewTicketBroker(BrokerConfig{
		TicketTTL:            5 * time.Second,
		PairTimeout:          2 * time.Second,
		MaxTunnelsPerAccount: 4,
		SweepInterval:        100 * time.Millisecond,
		HeartbeatInterval:    time.Second,
	})
	defer broker.Close()

	srv := newRelayTestServer(t, broker)
	defer srv.Close()

	ticket, err := broker.IssuePair("u1", "d1", "tok1")
	if err != nil {
		t.Fatalf("IssuePair failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 错误 side 使用 daemon_ticket 接入 client 端应返回 ErrUnauthorized。
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	wrongSideConn := dialWS(t, ctx, wsURL+"/client?ticket="+ticket.DaemonTicket)
	_, _, wrongErr := wrongSideConn.Read(ctx)
	if wrongErr == nil {
		t.Fatalf("expected wrong side ticket to be closed")
	}
	_ = wrongSideConn.CloseNow()

	// 正常配对后验证重放拒绝与非 Binary 帧拒绝。
	clientConn := dialWS(t, ctx, wsURL+"/client?ticket="+ticket.ClientTicket)
	defer clientConn.CloseNow()
	daemonConn := dialWS(t, ctx, wsURL+"/daemon?ticket="+ticket.DaemonTicket)
	defer daemonConn.CloseNow()

	// 重放已消费的 client_ticket 必须被拒。
	replayConn := dialWS(t, ctx, wsURL+"/client?ticket="+ticket.ClientTicket)
	_, _, replayErr := replayConn.Read(ctx)
	if replayErr == nil {
		t.Fatalf("expected replayed ticket to be rejected")
	}
	_ = replayConn.CloseNow()

	// 发送 Text 帧必须被 StatusUnsupportedData 关闭。
	if err := clientConn.Write(ctx, websocket.MessageText, []byte("forbidden text")); err != nil {
		t.Fatalf("write text frame failed: %v", err)
	}
	_, _, readErr := clientConn.Read(ctx)
	if status := websocket.CloseStatus(readErr); status != websocket.StatusUnsupportedData {
		t.Fatalf("expected StatusUnsupportedData (1003), got %d (err=%v)", status, readErr)
	}

	waitForCondition(t, 2*time.Second, func() bool {
		return broker.ActiveCount("u1") == 0
	})
}

// ==============================
// DaemonControlHub 围栏、调度与吊销级联测试
// ==============================

func TestDaemonControlHubConnGenFencingAndRevokeCascade(t *testing.T) {
	baseGoroutines := runtime.NumGoroutine()

	repo := &memNodeRepo{}
	broker := NewTicketBroker(BrokerConfig{
		TicketTTL:            5 * time.Second,
		PairTimeout:          2 * time.Second,
		MaxTunnelsPerAccount: 4,
		SweepInterval:        50 * time.Millisecond,
		HeartbeatInterval:    500 * time.Millisecond,
	})
	hub := NewDaemonControlHub(ControlHubConfig{
		NodeRepo:          repo,
		Broker:            broker,
		RegisterTimeout:   2 * time.Second,
		HeartbeatInterval: 200 * time.Millisecond,
		ReadTimeout:       2 * time.Second,
	})
	defer hub.Close()

	token := &contracts.RelayToken{ID: "tok-1", UserID: "user-1"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		switch r.URL.Path {
		case "/control":
			_ = hub.ServeControlConn(r.Context(), conn, token)
		case "/client":
			_ = broker.AttachAndPipe(r.Context(), contracts.RelaySideClient, r.URL.Query().Get("ticket"), conn)
		case "/daemon":
			_ = broker.AttachAndPipe(r.Context(), contracts.RelaySideDaemon, r.URL.Query().Get("ticket"), conn)
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pubKey := bytes.Repeat([]byte{0x7a}, contracts.Curve25519PubKeyLen)
	pubB64 := base64.StdEncoding.EncodeToString(pubKey)

	// 1. 旧连接 conn_gen=1 上线。
	conn1 := dialWS(t, ctx, wsURL+"/control")
	ack1 := registerDaemonControl(t, ctx, conn1, "daemon-1", "host-1", "darwin/arm64", pubB64)
	if ack1.ConnGen != 1 {
		t.Fatalf("expected conn_gen=1, got %d", ack1.ConnGen)
	}

	// 2. 新连接 conn_gen=2 覆盖上线，旧连接应收到 revoke_notice(replaced_by_new_connection)。
	conn2 := dialWS(t, ctx, wsURL+"/control")
	ack2 := registerDaemonControl(t, ctx, conn2, "daemon-1", "host-1-new", "darwin/arm64", pubB64)
	if ack2.ConnGen != 2 {
		t.Fatalf("expected conn_gen=2, got %d", ack2.ConnGen)
	}

	// 校验旧连接收到 replaced_by_new_connection 并关闭，且不误删 conn_gen=2。
	gotRevoke := readUntilFrameType(t, ctx, conn1, FrameTypeRevokeNotice)
	var revoke1 RevokeNoticeFrame
	if err := json.Unmarshal(gotRevoke, &revoke1); err != nil {
		t.Fatalf("unmarshal revoke1 failed: %v", err)
	}
	if revoke1.Reason != contracts.RevokeReasonReplacedByNewConnection {
		t.Fatalf("expected reason replaced_by_new_connection, got %q", revoke1.Reason)
	}
	_ = conn1.CloseNow()

	time.Sleep(50 * time.Millisecond)
	snap, ok := hub.GetOnlineNode("user-1", "daemon-1")
	if !ok || snap.ConnGen != 2 || snap.Hostname != "host-1-new" {
		t.Fatalf("expected online node with conn_gen=2, got ok=%v snap=%+v", ok, snap)
	}

	// 3. 发起 OpenSession 并建立真实盲转发隧道，随后吊销令牌验证控制流与数据流级联断开。
	info, err := hub.OpenSession(ctx, "user-1", "daemon-1")
	if err != nil {
		t.Fatalf("OpenSession failed: %v", err)
	}
	if info.PubKeyFingerprint != contracts.FormatPubKeyFingerprint(pubKey) {
		t.Fatalf("unexpected fingerprint: %s", info.PubKeyFingerprint)
	}

	rawReq := readUntilFrameType(t, ctx, conn2, FrameTypeConnectRequest)
	var connReq ConnectRequestFrame
	if err := json.Unmarshal(rawReq, &connReq); err != nil {
		t.Fatalf("unmarshal connect_request failed: %v", err)
	}
	if connReq.SessionID != info.SessionID || connReq.RelayWSPath != contracts.RelayDaemonDataWSPath {
		t.Fatalf("unexpected connect_request: %+v", connReq)
	}

	dataClient := dialWS(t, ctx, wsURL+"/client?ticket="+info.ClientTicket)
	defer dataClient.CloseNow()
	dataDaemon := dialWS(t, ctx, wsURL+"/daemon?ticket="+connReq.DaemonTicket)
	defer dataDaemon.CloseNow()

	// 先跑通一帧确认隧道已进入活跃态。
	if err := dataClient.Write(ctx, websocket.MessageBinary, []byte("cipher-1")); err != nil {
		t.Fatalf("write dataClient failed: %v", err)
	}
	if _, got, err := dataDaemon.Read(ctx); err != nil || string(got) != "cipher-1" {
		t.Fatalf("read dataDaemon failed: got=%q err=%v", got, err)
	}

	// 吊销令牌：控制连接收到 token_revoked，活跃数据隧道立刻断开且配额归零。
	kicked := hub.DisconnectByTokenID("tok-1", contracts.RevokeReasonTokenRevoked)
	if kicked != 1 {
		t.Fatalf("expected kicked=1, got %d", kicked)
	}
	rawRevoke2 := readUntilFrameType(t, ctx, conn2, FrameTypeRevokeNotice)
	var revoke2 RevokeNoticeFrame
	_ = json.Unmarshal(rawRevoke2, &revoke2)
	if revoke2.Reason != contracts.RevokeReasonTokenRevoked {
		t.Fatalf("expected reason token_revoked, got %q", revoke2.Reason)
	}
	_ = conn2.CloseNow()

	if _, _, err := dataClient.Read(ctx); err == nil {
		t.Fatalf("expected dataClient to be closed after token revoke")
	}
	if _, _, err := dataDaemon.Read(ctx); err == nil {
		t.Fatalf("expected dataDaemon to be closed after token revoke")
	}

	waitForCondition(t, 2*time.Second, func() bool {
		return broker.ActiveCount("user-1") == 0
	})
	if _, ok := hub.GetOnlineNode("user-1", "daemon-1"); ok {
		t.Fatalf("expected daemon-1 offline after revoke")
	}

	// 关闭服务与枢纽，核验无明显 goroutine 泄漏。
	hub.Close()
	srv.Close()
	waitForCondition(t, 2*time.Second, func() bool {
		return runtime.NumGoroutine() <= baseGoroutines+4
	})
}

// ==============================
// 测试辅助夹具
// ==============================

type memNodeRepo struct {
	mu            sync.Mutex
	nodes         map[contracts.NodeKey]contracts.NodeRecord
	revokedTokens map[string]int64
}

func (m *memNodeRepo) UpsertNode(_ context.Context, node contracts.NodeRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.nodes == nil {
		m.nodes = make(map[contracts.NodeKey]contracts.NodeRecord)
	}
	m.nodes[contracts.NodeKey{UserID: node.UserID, DaemonID: node.DaemonID}] = node
	return nil
}

func (m *memNodeRepo) UpsertNodeAndRotateToken(_ context.Context, node contracts.NodeRecord) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.nodes == nil {
		m.nodes = make(map[contracts.NodeKey]contracts.NodeRecord)
	}
	key := contracts.NodeKey{UserID: node.UserID, DaemonID: node.DaemonID}
	prevTokenID := m.nodes[key].RelayTokenID
	m.nodes[key] = node
	if prevTokenID != "" && prevTokenID != node.RelayTokenID {
		inUse := false
		for k, v := range m.nodes {
			if k.UserID == node.UserID && v.RelayTokenID == prevTokenID {
				inUse = true
				break
			}
		}
		if !inUse {
			if m.revokedTokens == nil {
				m.revokedTokens = make(map[string]int64)
			}
			m.revokedTokens[prevTokenID] = node.UpdatedAtMs
			return prevTokenID, nil
		}
	}
	return "", nil
}

func (m *memNodeRepo) GetNode(_ context.Context, userID, daemonID string) (*contracts.NodeRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.nodes[contracts.NodeKey{UserID: userID, DaemonID: daemonID}]
	if !ok {
		return nil, contracts.ErrNotFound
	}
	return &rec, nil
}

func (m *memNodeRepo) ListNodesByUser(_ context.Context, userID string) ([]contracts.NodeRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []contracts.NodeRecord
	for k, v := range m.nodes {
		if k.UserID == userID {
			out = append(out, v)
		}
	}
	return out, nil
}

func (m *memNodeRepo) DeleteNode(_ context.Context, userID, daemonID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := contracts.NodeKey{UserID: userID, DaemonID: daemonID}
	if _, ok := m.nodes[key]; !ok {
		return contracts.ErrNotFound
	}
	delete(m.nodes, key)
	return nil
}

func (m *memNodeRepo) DeleteNodeAndRevokeToken(_ context.Context, userID, daemonID string, revokedAtMs int64) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := contracts.NodeKey{UserID: userID, DaemonID: daemonID}
	rec, ok := m.nodes[key]
	if !ok {
		return "", contracts.ErrNotFound
	}
	delete(m.nodes, key)
	if rec.RelayTokenID != "" {
		for k, v := range m.nodes {
			if k.UserID == userID && v.RelayTokenID == rec.RelayTokenID {
				return "", nil
			}
		}
		if m.revokedTokens == nil {
			m.revokedTokens = make(map[string]int64)
		}
		m.revokedTokens[rec.RelayTokenID] = revokedAtMs
		return rec.RelayTokenID, nil
	}
	return "", nil
}

func (m *memNodeRepo) UpdateNodeLastSeen(_ context.Context, userID, daemonID string, lastSeenAtMs int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := contracts.NodeKey{UserID: userID, DaemonID: daemonID}
	rec, ok := m.nodes[key]
	if !ok {
		return contracts.ErrNotFound
	}
	rec.LastSeenAtMs = lastSeenAtMs
	m.nodes[key] = rec
	return nil
}

func newRelayTestServer(t *testing.T, broker *TicketBroker) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		var side contracts.RelaySide
		switch r.URL.Path {
		case "/client":
			side = contracts.RelaySideClient
		case "/daemon":
			side = contracts.RelaySideDaemon
		default:
			_ = conn.Close(websocket.StatusPolicyViolation, "unknown path")
			return
		}
		if err := broker.AttachAndPipe(r.Context(), side, r.URL.Query().Get("ticket"), conn); err != nil {
			_ = conn.Close(websocket.StatusPolicyViolation, "attach failed")
		}
	}))
}

func dialWS(t *testing.T, ctx context.Context, url string) *websocket.Conn {
	t.Helper()
	conn, _, err := websocket.Dial(ctx, url, nil)
	if err != nil {
		t.Fatalf("dial %s failed: %v", url, err)
	}
	return conn
}

func registerDaemonControl(t *testing.T, ctx context.Context, conn *websocket.Conn, daemonID, hostname, osArch, pubB64 string) RegisterAckFrame {
	t.Helper()
	raw, err := EncodeControlFrame(RegisterControlFrame{
		Type:               FrameTypeRegisterControl,
		DaemonID:           daemonID,
		Hostname:           hostname,
		OSArch:             osArch,
		DaemonStaticPubKey: pubB64,
	})
	if err != nil {
		t.Fatalf("encode register_control failed: %v", err)
	}
	if err := conn.Write(ctx, websocket.MessageText, raw); err != nil {
		t.Fatalf("write register_control failed: %v", err)
	}
	_, ackRaw, err := conn.Read(ctx)
	if err != nil {
		t.Fatalf("read register_ack failed: %v", err)
	}
	var ack RegisterAckFrame
	if err := json.Unmarshal(ackRaw, &ack); err != nil {
		t.Fatalf("unmarshal register_ack failed: %v", err)
	}
	if ack.Type != FrameTypeRegisterAck {
		t.Fatalf("expected register_ack, got %+v", ack)
	}
	return ack
}

func readUntilFrameType(t *testing.T, ctx context.Context, conn *websocket.Conn, wantType string) []byte {
	t.Helper()
	for {
		_, raw, err := conn.Read(ctx)
		if err != nil {
			t.Fatalf("read waiting for %q failed: %v", wantType, err)
		}
		typ, err := DecodeControlFrameType(raw)
		if err != nil {
			t.Fatalf("decode frame type failed: %v", err)
		}
		if typ == wantType {
			return raw
		}
		// 收到 ping 时自动回复 pong。
		if typ == FrameTypePing {
			pongRaw, _ := EncodeControlFrame(PongFrame{Type: FrameTypePong, TsMs: time.Now().UnixMilli()})
			_ = conn.Write(ctx, websocket.MessageText, pongRaw)
		}
	}
}

func waitForCondition(t *testing.T, timeout time.Duration, check func() bool) {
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
