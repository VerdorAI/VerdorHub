package relay

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
	"github.com/coder/websocket"
)

// ==============================
// 候选直连元数据控制帧边界校验测试
// ==============================

func TestDirectMetaValidationOnRegisterAndEndpointsUpdated(t *testing.T) {
	validPub := bytes.Repeat([]byte{0x42}, contracts.Curve25519PubKeyLen)
	validPubB64 := base64.StdEncoding.EncodeToString(validPub)
	upperCert := strings.Repeat("AB12", 16) // 64 hex chars (uppercase)
	lowerCert := strings.ToLower(upperCert)
	maxSig := bytes.Repeat([]byte{0x5a}, MaxDirectMetaSigBytes)
	maxSigB64 := base64.StdEncoding.EncodeToString(maxSig)
	maxAddr := strings.Repeat("a", MaxDirectEndpointAddrLen)

	eightEndpoints := []DirectEndpointHint{
		{Kind: "lan", Addr: " 192.168.1.10:54321 "},
		{Kind: "tailscale", Addr: "100.64.0.1:54321"},
		{Kind: "custom", Addr: "[fd7a:115c:a1e0::1]:54321"},
		{Kind: "lan", Addr: "10.0.0.2:54321"},
		{Kind: "lan", Addr: "10.0.0.3:54321"},
		{Kind: "tailscale", Addr: "100.64.0.2:54321"},
		{Kind: "custom", Addr: "host.internal:54321"},
		{Kind: "custom", Addr: maxAddr},
	}

	// 1. register_control 携带合法极限载荷：归一化 cert 为小写、裁剪 addr、解码不透明签名。
	regRaw, _ := json.Marshal(RegisterControlFrame{
		Type:               FrameTypeRegisterControl,
		DaemonID:           "d-valid",
		Hostname:           "mac-studio",
		OSArch:             "darwin/arm64",
		DaemonStaticPubKey: validPubB64,
		DirectEndpoints:    eightEndpoints,
		DirectCertSHA256:   " " + upperCert + " ",
		DirectMetaTsMs:     1735000000000,
		DirectMetaSig:      maxSigB64,
	})
	regFrame, pub, err := DecodeRegisterControl(regRaw)
	if err != nil {
		t.Fatalf("expected valid register_control with direct meta, got err=%v", err)
	}
	if !bytes.Equal(pub, validPub) {
		t.Fatalf("unexpected decoded pubkey")
	}
	if len(regFrame.DirectEndpoints) != MaxDirectEndpoints || regFrame.DirectEndpoints[0].Addr != "192.168.1.10:54321" {
		t.Fatalf("unexpected normalized direct_endpoints: %+v", regFrame.DirectEndpoints)
	}
	if regFrame.DirectCertSHA256 != lowerCert {
		t.Fatalf("expected lowercase cert %q, got %q", lowerCert, regFrame.DirectCertSHA256)
	}
	if !bytes.Equal(regFrame.DecodedDirectMetaSig(), maxSig) {
		t.Fatalf("expected decoded direct_meta_sig len=%d, got %d", len(maxSig), len(regFrame.DecodedDirectMetaSig()))
	}

	// 2. endpoints_updated 携带合法载荷与清空载荷均须通过。
	updRaw, _ := json.Marshal(EndpointsUpdatedFrame{
		Type:             FrameTypeEndpointsUpdated,
		DirectEndpoints:  eightEndpoints,
		DirectCertSHA256: upperCert,
		DirectMetaTsMs:   1735000001000,
		DirectMetaSig:    maxSigB64,
	})
	updFrame, sig, err := DecodeEndpointsUpdated(updRaw)
	if err != nil {
		t.Fatalf("expected valid endpoints_updated, got err=%v", err)
	}
	if updFrame.DirectCertSHA256 != lowerCert || !bytes.Equal(sig, maxSig) || len(updFrame.DirectEndpoints) != 8 {
		t.Fatalf("unexpected decoded endpoints_updated: frame=%+v sigLen=%d", updFrame, len(sig))
	}

	emptyUpdRaw, _ := json.Marshal(EndpointsUpdatedFrame{Type: FrameTypeEndpointsUpdated})
	emptyUpd, emptySig, err := DecodeEndpointsUpdated(emptyUpdRaw)
	if err != nil || len(emptyUpd.DirectEndpoints) != 0 || emptyUpd.DirectCertSHA256 != "" || len(emptySig) != 0 {
		t.Fatalf("expected valid empty endpoints_updated clear frame, got frame=%+v sig=%v err=%v", emptyUpd, emptySig, err)
	}

	// 3. 错误边界矩阵：同时验证 register_control 与 endpoints_updated 均严格拒返 ErrInvalidArgument。
	nineEndpoints := append(append([]DirectEndpointHint(nil), eightEndpoints...), DirectEndpointHint{Kind: "lan", Addr: "10.0.0.9:54321"})
	tooBigSigB64 := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, MaxDirectMetaSigBytes+1))

	invalidCases := []struct {
		name      string
		endpoints []DirectEndpointHint
		cert      string
		sig       string
	}{
		{name: "too_many_endpoints", endpoints: nineEndpoints},
		{name: "invalid_kind_wan", endpoints: []DirectEndpointHint{{Kind: "wan", Addr: "1.2.3.4:54321"}}},
		{name: "invalid_kind_uppercase", endpoints: []DirectEndpointHint{{Kind: "LAN", Addr: "192.168.1.1:54321"}}},
		{name: "empty_kind", endpoints: []DirectEndpointHint{{Kind: "", Addr: "192.168.1.1:54321"}}},
		{name: "empty_addr", endpoints: []DirectEndpointHint{{Kind: "lan", Addr: "   "}}},
		{name: "addr_exceeds_128_bytes", endpoints: []DirectEndpointHint{{Kind: "lan", Addr: strings.Repeat("b", MaxDirectEndpointAddrLen+1)}}},
		{name: "cert_too_short", cert: strings.Repeat("a", DirectCertSHA256HexLen-1)},
		{name: "cert_too_long", cert: strings.Repeat("a", DirectCertSHA256HexLen+1)},
		{name: "cert_non_hex", cert: strings.Repeat("g", DirectCertSHA256HexLen)},
		{name: "sig_invalid_base64", sig: "!!!not-base64!!!"},
		{name: "sig_exceeds_512_bytes", sig: tooBigSigB64},
	}

	for _, tc := range invalidCases {
		t.Run("register_"+tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(RegisterControlFrame{
				Type:               FrameTypeRegisterControl,
				DaemonID:           "d-bad",
				DaemonStaticPubKey: validPubB64,
				DirectEndpoints:    tc.endpoints,
				DirectCertSHA256:   tc.cert,
				DirectMetaSig:      tc.sig,
			})
			if _, _, err := DecodeRegisterControl(raw); !errors.Is(err, contracts.ErrInvalidArgument) {
				t.Fatalf("expected ErrInvalidArgument, got %v", err)
			}
		})
		t.Run("endpoints_updated_"+tc.name, func(t *testing.T) {
			raw, _ := json.Marshal(EndpointsUpdatedFrame{
				Type:             FrameTypeEndpointsUpdated,
				DirectEndpoints:  tc.endpoints,
				DirectCertSHA256: tc.cert,
				DirectMetaSig:    tc.sig,
			})
			if _, _, err := DecodeEndpointsUpdated(raw); !errors.Is(err, contracts.ErrInvalidArgument) {
				t.Fatalf("expected ErrInvalidArgument, got %v", err)
			}
		})
	}

	// 4. endpoints_updated 类型不匹配与非法 JSON 拒返。
	wrongTypeRaw, _ := json.Marshal(EndpointsUpdatedFrame{Type: FrameTypePong})
	if _, _, err := DecodeEndpointsUpdated(wrongTypeRaw); !errors.Is(err, contracts.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for wrong type, got %v", err)
	}
	if _, _, err := DecodeEndpointsUpdated([]byte("{not-json")); !errors.Is(err, contracts.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for malformed json, got %v", err)
	}
}

// ==============================
// ControlHub 在线直连元数据实时刷新与竞态安全测试
// ==============================

func TestControlHubDirectMetaLiveUpdateOfflineClearAndInvalidClose(t *testing.T) {
	repo := &memNodeRepo{}
	broker := NewTicketBroker(BrokerConfig{
		TicketTTL:         5 * time.Second,
		PairTimeout:       2 * time.Second,
		SweepInterval:     50 * time.Millisecond,
		HeartbeatInterval: 500 * time.Millisecond,
	})
	hub := NewDaemonControlHub(ControlHubConfig{
		NodeRepo:          repo,
		Broker:            broker,
		RegisterTimeout:   2 * time.Second,
		HeartbeatInterval: 200 * time.Millisecond,
		ReadTimeout:       2 * time.Second,
	})
	defer hub.Close()

	token := &contracts.RelayToken{ID: "tok-dm", UserID: "user-dm"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		_ = hub.ServeControlConn(r.Context(), conn, token)
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	pubKey := bytes.Repeat([]byte{0x66}, contracts.Curve25519PubKeyLen)
	pubB64 := base64.StdEncoding.EncodeToString(pubKey)
	cert1 := strings.Repeat("1a", 32)
	cert2 := strings.Repeat("2b", 32)
	sig1 := []byte("opaque-ecdsa-sig-v1")
	sig2 := []byte("opaque-ecdsa-sig-v2")

	conn := dialWS(t, ctx, wsURL)
	regRaw, _ := EncodeControlFrame(RegisterControlFrame{
		Type:               FrameTypeRegisterControl,
		DaemonID:           "daemon-dm",
		Hostname:           "studio",
		OSArch:             "darwin/arm64",
		DaemonStaticPubKey: pubB64,
		DirectEndpoints:    []DirectEndpointHint{{Kind: "lan", Addr: "192.168.1.5:54321"}},
		DirectCertSHA256:   strings.ToUpper(cert1),
		DirectMetaTsMs:     1001,
		DirectMetaSig:      base64.StdEncoding.EncodeToString(sig1),
	})
	if err := conn.Write(ctx, websocket.MessageText, regRaw); err != nil {
		t.Fatalf("write register_control failed: %v", err)
	}
	if _, _, err := conn.Read(ctx); err != nil {
		t.Fatalf("read register_ack failed: %v", err)
	}

	snap, ok := hub.GetOnlineNode("user-dm", "daemon-dm")
	if !ok || len(snap.DirectEndpoints) != 1 || snap.DirectEndpoints[0].Addr != "192.168.1.5:54321" ||
		snap.DirectCertSHA256 != cert1 || snap.DirectMetaTsMs != 1001 || !bytes.Equal(snap.DirectMetaSig, sig1) {
		t.Fatalf("unexpected initial snapshot direct meta: ok=%v snap=%+v", ok, snap)
	}

	// 并发读写直连元数据验证无数据竞争（在 -race 下检验切片与字节克隆隔离）。
	var readerWG sync.WaitGroup
	stopRead := make(chan struct{})
	readerWG.Add(1)
	go func() {
		defer readerWG.Done()
		for {
			select {
			case <-stopRead:
				return
			default:
				m := hub.ListOnlineNodesByUser("user-dm")
				if cur, exists := m["daemon-dm"]; exists {
					if len(cur.DirectEndpoints) > 0 {
						cur.DirectEndpoints[0].Addr = "mutated-by-caller"
					}
					if len(cur.DirectMetaSig) > 0 {
						cur.DirectMetaSig[0] ^= 0xff
					}
				}
			}
		}
	}()

	updRaw, _ := EncodeControlFrame(EndpointsUpdatedFrame{
		Type: FrameTypeEndpointsUpdated,
		DirectEndpoints: []DirectEndpointHint{
			{Kind: "tailscale", Addr: "100.64.10.2:54321"},
			{Kind: "custom", Addr: "10.1.2.3:54321"},
		},
		DirectCertSHA256: cert2,
		DirectMetaTsMs:   2002,
		DirectMetaSig:    base64.StdEncoding.EncodeToString(sig2),
	})
	if err := conn.Write(ctx, websocket.MessageText, updRaw); err != nil {
		t.Fatalf("write endpoints_updated failed: %v", err)
	}

	waitForCondition(t, 2*time.Second, func() bool {
		cur, exists := hub.GetOnlineNode("user-dm", "daemon-dm")
		return exists && cur.DirectMetaTsMs == 2002 && len(cur.DirectEndpoints) == 2 &&
			cur.DirectEndpoints[0].Kind == "tailscale" && cur.DirectCertSHA256 == cert2 &&
			bytes.Equal(cur.DirectMetaSig, sig2)
	})

	close(stopRead)
	readerWG.Wait()

	// 发送非法 endpoints_updated 帧必须以 StatusPolicyViolation 关闭连接并移除在线态。
	badUpdRaw, _ := EncodeControlFrame(EndpointsUpdatedFrame{
		Type:            FrameTypeEndpointsUpdated,
		DirectEndpoints: []DirectEndpointHint{{Kind: "bogus", Addr: "1.2.3.4:54321"}},
	})
	if err := conn.Write(ctx, websocket.MessageText, badUpdRaw); err != nil {
		t.Fatalf("write bad endpoints_updated failed: %v", err)
	}
	for {
		_, _, err := conn.Read(ctx)
		if err != nil {
			if status := websocket.CloseStatus(err); status != websocket.StatusPolicyViolation {
				t.Fatalf("expected StatusPolicyViolation on bad endpoints_updated, got %d (err=%v)", status, err)
			}
			break
		}
	}
	_ = conn.CloseNow()

	waitForCondition(t, 2*time.Second, func() bool {
		_, exists := hub.GetOnlineNode("user-dm", "daemon-dm")
		return !exists
	})
}

// ==============================
// 默认账号并发隧道配额（32）与覆盖测试
// ==============================

func TestDefaultMaxTunnelsPerAccountIs32AndOverridable(t *testing.T) {
	if DefaultMaxTunnelsPerAccount != 32 {
		t.Fatalf("expected DefaultMaxTunnelsPerAccount=32, got %d", DefaultMaxTunnelsPerAccount)
	}

	defaultBroker := NewTicketBroker(BrokerConfig{
		TicketTTL:     5 * time.Second,
		SweepInterval: time.Second,
	})
	defer defaultBroker.Close()

	sessions := make([]string, 0, DefaultMaxTunnelsPerAccount)
	for i := 0; i < DefaultMaxTunnelsPerAccount; i++ {
		ticket, err := defaultBroker.IssuePair("u-quota", "d1", "tok1")
		if err != nil {
			t.Fatalf("IssuePair #%d failed unexpectedly: %v", i+1, err)
		}
		sessions = append(sessions, ticket.SessionID)
	}
	if _, err := defaultBroker.IssuePair("u-quota", "d1", "tok1"); !errors.Is(err, contracts.ErrTunnelQuotaExceeded) {
		t.Fatalf("expected ErrTunnelQuotaExceeded on 33rd session, got %v", err)
	}
	for _, sid := range sessions {
		defaultBroker.CancelSession(sid)
	}

	customBroker := NewTicketBroker(BrokerConfig{
		TicketTTL:            5 * time.Second,
		MaxTunnelsPerAccount: 3,
		SweepInterval:        time.Second,
	})
	defer customBroker.Close()
	for i := 0; i < 3; i++ {
		if _, err := customBroker.IssuePair("u-custom", "d1", "tok1"); err != nil {
			t.Fatalf("custom IssuePair #%d failed: %v", i+1, err)
		}
	}
	if _, err := customBroker.IssuePair("u-custom", "d1", "tok1"); !errors.Is(err, contracts.ErrTunnelQuotaExceeded) {
		t.Fatalf("expected ErrTunnelQuotaExceeded on custom quota=3, got %v", err)
	}
}
