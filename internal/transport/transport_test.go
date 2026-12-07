package transport

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	hubv1 "github.com/VerdorAI/VerdorHub/gen/verdor/hub/v1"
	"github.com/VerdorAI/VerdorHub/gen/verdor/hub/v1/hubv1connect"
	"github.com/VerdorAI/VerdorHub/internal/auth"
	"github.com/VerdorAI/VerdorHub/internal/config"
	"github.com/VerdorAI/VerdorHub/internal/contracts"
	"github.com/VerdorAI/VerdorHub/internal/directory"
	"github.com/VerdorAI/VerdorHub/internal/relay"
	"github.com/VerdorAI/VerdorHub/internal/storage"
	"github.com/VerdorAI/VerdorHub/internal/token"
	"github.com/coder/websocket"
)

// ==============================
// 健康探针、Connect RPC 鉴权与跨账号隔离测试
// ==============================

func TestHealthzAndConnectRPCAuthAndIsolation(t *testing.T) {
	env := newTransportTestEnv(t, func(cfg *config.Config) {
		cfg.Auth.RegistrationMode = contracts.RegistrationModeOpen
		cfg.Auth.MfaRequired = false
	})
	defer env.close()

	// 1. GET /healthz 返回 200 {"status":"ok"}。
	resp, err := http.Get(env.httpSrv.URL + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 for /healthz, got %d body=%s", resp.StatusCode, string(body))
	}
	var health map[string]string
	if err := json.Unmarshal(body, &health); err != nil || health["status"] != "ok" {
		t.Fatalf("unexpected /healthz body: %s (err=%v)", string(body), err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	authClient := hubv1connect.NewAuthServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	tokenClient := hubv1connect.NewRelayTokenServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	nodeClient := hubv1connect.NewNodeDirectoryServiceClient(env.httpSrv.Client(), env.httpSrv.URL)

	// 2. GetServerPolicy 公开可访问。
	policyResp, err := authClient.GetServerPolicy(ctx, connect.NewRequest(&hubv1.GetServerPolicyRequest{}))
	if err != nil {
		t.Fatalf("GetServerPolicy failed: %v", err)
	}
	if policyResp.Msg.GetRegistrationMode() != hubv1.RegistrationMode_REGISTRATION_MODE_OPEN || policyResp.Msg.GetOwnerInitialized() {
		t.Fatalf("unexpected policy: %+v", policyResp.Msg)
	}

	// 3. 未携带 Bearer 调用受保护接口必须返回 CodeUnauthenticated。
	if _, err := tokenClient.ListRelayTokens(ctx, connect.NewRequest(&hubv1.ListRelayTokensRequest{})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected CodeUnauthenticated for unauthenticated ListRelayTokens, got %v", err)
	}
	if _, err := nodeClient.ListMyNodes(ctx, connect.NewRequest(&hubv1.ListMyNodesRequest{})); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected CodeUnauthenticated for unauthenticated ListMyNodes, got %v", err)
	}

	// 4. 开放模式下注册双用户并验证 Login。
	regA, err := authClient.Register(ctx, connect.NewRequest(&hubv1.RegisterRequest{
		Username: "alice",
		Password: "AlicePassword1!",
	}))
	if err != nil {
		t.Fatalf("register alice failed: %v", err)
	}
	regB, err := authClient.Register(ctx, connect.NewRequest(&hubv1.RegisterRequest{
		Username: "bob",
		Password: "BobPassword1!",
	}))
	if err != nil {
		t.Fatalf("register bob failed: %v", err)
	}

	loginA, err := authClient.Login(ctx, connect.NewRequest(&hubv1.LoginRequest{
		Username: "alice",
		Password: "AlicePassword1!",
	}))
	if err != nil {
		t.Fatalf("login alice failed: %v", err)
	}
	tokenA := loginA.Msg.GetTokens().GetAccessToken()
	tokenB := regB.Msg.GetTokens().GetAccessToken()
	if tokenA == "" || tokenB == "" || regA.Msg.GetTokens().GetUser().GetUserId() == regB.Msg.GetTokens().GetUser().GetUserId() {
		t.Fatalf("unexpected auth tokens/users for alice and bob")
	}

	// 5. 用户 B 通过 DaemonPairingService 临时配对链接兑换长期 vhub_ 令牌并让一个 Daemon 上线。
	daemonPairClient := hubv1connect.NewDaemonPairingServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	linkBReq := connect.NewRequest(&hubv1.CreateDaemonPairingLinkRequest{Label: "bob-workstation"})
	linkBReq.Header().Set("Authorization", "Bearer "+tokenB)
	linkBResp, err := daemonPairClient.CreateDaemonPairingLink(ctx, linkBReq)
	if err != nil {
		t.Fatalf("bob CreateDaemonPairingLink failed: %v", err)
	}
	exBResp, err := daemonPairClient.ExchangeDaemonPairingKey(ctx, connect.NewRequest(&hubv1.ExchangeDaemonPairingKeyRequest{
		PairingCode: linkBResp.Msg.GetPlaintextCode(),
		DaemonId:    "bob-daemon-01",
		Hostname:    "bob-mac",
		OsArch:      "darwin/arm64",
		Label:       "bob-workstation",
	}))
	if err != nil {
		t.Fatalf("bob ExchangeDaemonPairingKey failed: %v", err)
	}
	bobTokenID := exBResp.Msg.GetToken().GetTokenId()
	bobPlainToken := exBResp.Msg.GetRelayToken()

	wsURL := "ws" + strings.TrimPrefix(env.httpSrv.URL, "http") + contracts.RelayDaemonControlWSPath
	daemonConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + bobPlainToken}},
	})
	if err != nil {
		t.Fatalf("bob daemon control dial failed: %v", err)
	}
	defer func() { _ = daemonConn.CloseNow() }()

	pubB := bytes.Repeat([]byte{0x33}, contracts.Curve25519PubKeyLen)
	regFrame, _ := relay.EncodeControlFrame(relay.RegisterControlFrame{
		Type:               relay.FrameTypeRegisterControl,
		DaemonID:           "bob-daemon-01",
		Hostname:           "bob-mac",
		OSArch:             "darwin/arm64",
		DaemonStaticPubKey: base64.StdEncoding.EncodeToString(pubB),
	})
	if err := daemonConn.Write(ctx, websocket.MessageText, regFrame); err != nil {
		t.Fatalf("write register_control failed: %v", err)
	}
	if _, _, err := daemonConn.Read(ctx); err != nil {
		t.Fatalf("read register_ack failed: %v", err)
	}

	// 6. 跨账号隔离：用户 A 无法列出/吊销用户 B 的令牌，也无法列出/解绑/开启用户 B 的节点。
	listTokAReq := connect.NewRequest(&hubv1.ListRelayTokensRequest{})
	listTokAReq.Header().Set("Authorization", "Bearer "+tokenA)
	listTokA, err := tokenClient.ListRelayTokens(ctx, listTokAReq)
	if err != nil {
		t.Fatalf("alice ListRelayTokens failed: %v", err)
	}
	if len(listTokA.Msg.GetTokens()) != 0 {
		t.Fatalf("alice should see 0 tokens, got %d", len(listTokA.Msg.GetTokens()))
	}

	revokeBAsA := connect.NewRequest(&hubv1.RevokeRelayTokenRequest{TokenId: bobTokenID})
	revokeBAsA.Header().Set("Authorization", "Bearer "+tokenA)
	if _, err := tokenClient.RevokeRelayToken(ctx, revokeBAsA); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("expected CodeNotFound when alice revokes bob's token, got %v", err)
	}

	listNodesAReq := connect.NewRequest(&hubv1.ListMyNodesRequest{})
	listNodesAReq.Header().Set("Authorization", "Bearer "+tokenA)
	listNodesA, err := nodeClient.ListMyNodes(ctx, listNodesAReq)
	if err != nil {
		t.Fatalf("alice ListMyNodes failed: %v", err)
	}
	if len(listNodesA.Msg.GetNodes()) != 0 {
		t.Fatalf("alice should see 0 nodes, got %d", len(listNodesA.Msg.GetNodes()))
	}

	removeNodeAsA := connect.NewRequest(&hubv1.RemoveMyNodeRequest{DaemonId: "bob-daemon-01"})
	removeNodeAsA.Header().Set("Authorization", "Bearer "+tokenA)
	if _, err := nodeClient.RemoveMyNode(ctx, removeNodeAsA); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("expected CodeNotFound when alice removes bob's node, got %v", err)
	}

	openRelayAsA := connect.NewRequest(&hubv1.OpenRelaySessionRequest{DaemonId: "bob-daemon-01"})
	openRelayAsA.Header().Set("Authorization", "Bearer "+tokenA)
	if _, err := nodeClient.OpenRelaySession(ctx, openRelayAsA); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition (offline for alice) when alice opens bob's node, got %v", err)
	}

	// 用户 B 本人可以正常看到自己的节点。
	listNodesBReq := connect.NewRequest(&hubv1.ListMyNodesRequest{})
	listNodesBReq.Header().Set("Authorization", "Bearer "+tokenB)
	listNodesB, err := nodeClient.ListMyNodes(ctx, listNodesBReq)
	if err != nil {
		t.Fatalf("bob ListMyNodes failed: %v", err)
	}
	if len(listNodesB.Msg.GetNodes()) != 1 || !listNodesB.Msg.GetNodes()[0].GetOnline() {
		t.Fatalf("expected bob to see 1 online node, got %+v", listNodesB.Msg.GetNodes())
	}
}

// ==============================
// 中继 WebSocket Upgrade 前票据拦截测试
// ==============================

func TestClientRelayWSRejectsInvalidAndReplayedTicketBeforeUpgrade(t *testing.T) {
	env := newTransportTestEnv(t, nil)
	defer env.close()

	clientURL := env.httpSrv.URL + contracts.RelayClientWSPath

	// 1. 缺票据与无效票据均在 Upgrade 前直接返回 HTTP 401。
	for _, rawURL := range []string{clientURL, clientURL + "?ticket=nonexistent-ticket"} {
		resp, err := http.Get(rawURL)
		if err != nil {
			t.Fatalf("GET %s failed: %v", rawURL, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected HTTP 401 for %s, got %d", rawURL, resp.StatusCode)
		}
	}

	// 2. 合法一次性 client_ticket 被消费后，再次重放同样在 Upgrade 前返回 HTTP 401。
	ticket, err := env.broker.IssuePair("u-ws", "d-ws", "tok-ws")
	if err != nil {
		t.Fatalf("IssuePair failed: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	wsURL := "ws" + strings.TrimPrefix(env.httpSrv.URL, "http") + contracts.RelayClientWSPath + "?ticket=" + ticket.ClientTicket
	wsConn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("first valid client ticket dial failed: %v", err)
	}
	defer func() { _ = wsConn.CloseNow() }()

	// 重放同一票据尝试再次 Upgrade：必须在 Upgrade 前拦截并返回 HTTP 401。
	_, replayResp, replayErr := websocket.Dial(ctx, wsURL, nil)
	if replayErr == nil {
		t.Fatalf("expected replayed ticket dial to fail")
	}
	if replayResp == nil || replayResp.StatusCode != http.StatusUnauthorized {
		status := 0
		if replayResp != nil {
			status = replayResp.StatusCode
		}
		t.Fatalf("expected HTTP 401 before Upgrade on replayed ticket, got status=%d err=%v", status, replayErr)
	}

	// 清理半开会话释放资源。
	env.broker.CancelSession(ticket.SessionID)
}

// ==============================
// Login IP 限流与 ClientIPExtractor 信任边界测试
// ==============================

func TestLoginRateLimitAndClientIPExtractor(t *testing.T) {
	// 1. Login IP 限流：burst=2，第 3 次连续登录必须返回 CodeResourceExhausted。
	env := newTransportTestEnv(t, func(cfg *config.Config) {
		cfg.Security.LoginRatePerMinute = 1
		cfg.Security.LoginBurst = 2
	})
	defer env.close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	authClient := hubv1connect.NewAuthServiceClient(env.httpSrv.Client(), env.httpSrv.URL)

	for i := 0; i < 2; i++ {
		_, err := authClient.Login(ctx, connect.NewRequest(&hubv1.LoginRequest{
			Username: "nobody",
			Password: "WrongPassword1!",
		}))
		if connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("attempt #%d expected CodeUnauthenticated, got %v", i+1, err)
		}
	}

	_, limitedErr := authClient.Login(ctx, connect.NewRequest(&hubv1.LoginRequest{
		Username: "nobody",
		Password: "WrongPassword1!",
	}))
	if connect.CodeOf(limitedErr) != connect.CodeResourceExhausted {
		t.Fatalf("expected CodeResourceExhausted on 3rd login attempt, got %v", limitedErr)
	}

	// 2. ClientIPExtractor 默认忽略伪造 X-Forwarded-For，仅命中 trusted_proxies 才解析。
	defaultExtractor := NewClientIPExtractor(nil)
	reqForged := httptest.NewRequest(http.MethodPost, "/", nil)
	reqForged.RemoteAddr = "198.51.100.77:54321"
	reqForged.Header.Set("X-Forwarded-For", "1.2.3.4")
	if got := defaultExtractor.Extract(reqForged); got != "198.51.100.77" {
		t.Fatalf("default extractor must ignore X-Forwarded-For, got %q", got)
	}

	trustedExtractor := NewClientIPExtractor([]string{"10.0.0.0/8", "127.0.0.1"})

	// 非可信来源伪造 X-Forwarded-For 仍应被忽略。
	if got := trustedExtractor.Extract(reqForged); got != "198.51.100.77" {
		t.Fatalf("untrusted RemoteAddr must ignore X-Forwarded-For, got %q", got)
	}

	// 来自可信反代 10.0.0.5，应从右向左跳过可信代理取到真实客户端 IP 203.0.113.8。
	reqProxied := httptest.NewRequest(http.MethodPost, "/", nil)
	reqProxied.RemoteAddr = "10.0.0.5:44321"
	reqProxied.Header.Set("X-Forwarded-For", "192.0.2.99, 203.0.113.8, 10.0.0.9")
	if got := trustedExtractor.Extract(reqProxied); got != "203.0.113.8" {
		t.Fatalf("expected 203.0.113.8 from trusted proxy X-Forwarded-For, got %q", got)
	}

	// 来自可信反代但缺少 X-Forwarded-For 时回退到 RemoteAddr。
	reqNoXFF := httptest.NewRequest(http.MethodPost, "/", nil)
	reqNoXFF.RemoteAddr = "127.0.0.1:12345"
	if got := trustedExtractor.Extract(reqNoXFF); got != "127.0.0.1" {
		t.Fatalf("expected 127.0.0.1 fallback when X-Forwarded-For absent, got %q", got)
	}
}

// ==============================
// 传输层测试夹具装配
// ==============================

type transportTestEnv struct {
	store      *storage.DBStore
	broker     *relay.TicketBroker
	controlHub *relay.DaemonControlHub
	httpSrv    *httptest.Server
}

func newTransportTestEnv(t *testing.T, mutate func(*config.Config)) *transportTestEnv {
	t.Helper()

	cfg := config.DefaultConfig(t.TempDir())
	cfg.Storage.SQLitePath = ":memory:"
	cfg.Relay.HeartbeatIntervalSec = 10
	cfg.Relay.ControlReadTimeoutSec = 30
	cfg.Relay.PairTimeoutSec = 2
	if mutate != nil {
		mutate(cfg)
	}
	if err := cfg.NormalizeAndValidate(); err != nil {
		t.Fatalf("NormalizeAndValidate failed: %v", err)
	}

	store, err := storage.Open(cfg.Storage)
	if err != nil {
		t.Fatalf("storage.Open failed: %v", err)
	}
	secret := []byte(strings.Repeat("t", 32))
	signer, err := auth.NewJWTSigner(secret, cfg.AccessTokenTTL())
	if err != nil {
		_ = store.Close()
		t.Fatalf("NewJWTSigner failed: %v", err)
	}
	totpCipher, err := auth.NewTOTPCipher(secret)
	if err != nil {
		_ = store.Close()
		t.Fatalf("NewTOTPCipher failed: %v", err)
	}
	passkeyProvider, err := auth.NewPasskeyProvider(cfg.WebAuthn)
	if err != nil {
		_ = store.Close()
		t.Fatalf("NewPasskeyProvider failed: %v", err)
	}

	authSvc := auth.NewService(auth.ServiceConfig{
		Users:            store,
		RefreshTokens:    store,
		MFA:              store,
		DaemonPairing:    store,
		OAuth:            store,
		Signer:           signer,
		TOTPCipher:       totpCipher,
		Passkey:          passkeyProvider,
		RegistrationMode: cfg.Auth.RegistrationMode,
		MfaRequired:      cfg.Auth.MfaRequired,
		RefreshTokenTTL:  cfg.RefreshTokenTTL(),
		TOTPIssuer:       cfg.WebAuthn.RPName,
		HubVersion:       cfg.Server.Version,
	})
	broker := relay.NewTicketBroker(relay.BrokerConfig{
		TicketTTL:            cfg.TicketTTL(),
		PairTimeout:          cfg.PairTimeout(),
		MaxTunnelsPerAccount: cfg.Relay.MaxTunnelsPerAccount,
		MaxFrameBytes:        cfg.Relay.MaxFrameBytes,
		HeartbeatInterval:    cfg.HeartbeatInterval(),
	})
	controlHub := relay.NewDaemonControlHub(relay.ControlHubConfig{
		NodeRepo:          store,
		Broker:            broker,
		RegisterTimeout:   cfg.ControlRegisterTimeout(),
		HeartbeatInterval: cfg.HeartbeatInterval(),
		ReadTimeout:       cfg.ControlReadTimeout(),
	})
	tokenSvc := token.NewService(token.ServiceConfig{
		Repo:     store,
		Notifier: controlHub,
	})
	dirSvc := directory.NewService(store, controlHub, controlHub, controlHub)

	srv := NewServer(ServerConfig{
		Config:        cfg,
		Signer:        signer,
		Auth:          authSvc,
		MFA:           authSvc,
		Tokens:        tokenSvc,
		Directory:     dirSvc,
		DaemonPairing: authSvc,
		OAuth:         authSvc,
		Users:         store,
		ControlHub:    controlHub,
		Broker:        broker,
	})
	httpSrv := httptest.NewServer(srv.Handler())

	return &transportTestEnv{
		store:      store,
		broker:     broker,
		controlHub: controlHub,
		httpSrv:    httpSrv,
	}
}

func (e *transportTestEnv) close() {
	e.controlHub.Close()
	e.broker.Close()
	e.httpSrv.Close()
	_ = e.store.Close()
}
