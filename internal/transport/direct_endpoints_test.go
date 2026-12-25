package transport

import (
	"bytes"
	"context"
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	hubv1 "github.com/VerdorAI/VerdorHub/gen/verdor/hub/v1"
	"github.com/VerdorAI/VerdorHub/gen/verdor/hub/v1/hubv1connect"
	"github.com/VerdorAI/VerdorHub/internal/config"
	"github.com/VerdorAI/VerdorHub/internal/contracts"
	"github.com/VerdorAI/VerdorHub/internal/relay"
	"github.com/coder/websocket"
)

// ==============================
// ListMyNodes 直连元数据透传、实时更新与离线清空测试
// ==============================

func TestListMyNodesDirectMetadataLiveUpdateAndOfflineClear(t *testing.T) {
	env := newTransportTestEnv(t, func(cfg *config.Config) {
		cfg.Auth.RegistrationMode = contracts.RegistrationModeOpen
		cfg.Auth.MfaRequired = false
	})
	defer env.close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	authClient := hubv1connect.NewAuthServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	pairClient := hubv1connect.NewDaemonPairingServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	nodeClient := hubv1connect.NewNodeDirectoryServiceClient(env.httpSrv.Client(), env.httpSrv.URL)

	regResp, err := authClient.Register(ctx, connect.NewRequest(&hubv1.RegisterRequest{
		Username: "directuser",
		Password: "DirectPassword1!",
	}))
	if err != nil {
		t.Fatalf("register failed: %v", err)
	}
	accessToken := regResp.Msg.GetTokens().GetAccessToken()

	linkReq := connect.NewRequest(&hubv1.CreateDaemonPairingLinkRequest{Label: "mac-studio"})
	linkReq.Header().Set("Authorization", "Bearer "+accessToken)
	linkResp, err := pairClient.CreateDaemonPairingLink(ctx, linkReq)
	if err != nil {
		t.Fatalf("CreateDaemonPairingLink failed: %v", err)
	}
	exResp, err := pairClient.ExchangeDaemonPairingKey(ctx, connect.NewRequest(&hubv1.ExchangeDaemonPairingKeyRequest{
		PairingCode: linkResp.Msg.GetPlaintextCode(),
		DaemonId:    "daemon-direct-01",
		Hostname:    "mac-studio",
		OsArch:      "darwin/arm64",
		Label:       "mac-studio",
	}))
	if err != nil {
		t.Fatalf("ExchangeDaemonPairingKey failed: %v", err)
	}
	relayToken := exResp.Msg.GetRelayToken()

	wsURL := "ws" + strings.TrimPrefix(env.httpSrv.URL, "http") + contracts.RelayDaemonControlWSPath
	daemonConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + relayToken}},
	})
	if err != nil {
		t.Fatalf("dial control ws failed: %v", err)
	}

	pubKey := bytes.Repeat([]byte{0x55}, contracts.Curve25519PubKeyLen)
	certV1 := strings.Repeat("a1", 32)
	certV2 := strings.Repeat("b2", 32)
	sigV1 := []byte("opaque-p256-sig-v1")
	sigV2 := []byte("opaque-p256-sig-v2")

	// 1. 首包 register_control 携带候选直连元数据上线。
	regFrame, _ := relay.EncodeControlFrame(relay.RegisterControlFrame{
		Type:               relay.FrameTypeRegisterControl,
		DaemonID:           "daemon-direct-01",
		Hostname:           "mac-studio",
		OSArch:             "darwin/arm64",
		DaemonStaticPubKey: base64.StdEncoding.EncodeToString(pubKey),
		DirectEndpoints: []relay.DirectEndpointHint{
			{Kind: "lan", Addr: "192.168.10.20:54321"},
		},
		DirectCertSHA256: strings.ToUpper(certV1),
		DirectMetaTsMs:   1735000010000,
		DirectMetaSig:    base64.StdEncoding.EncodeToString(sigV1),
	})
	if err := daemonConn.Write(ctx, websocket.MessageText, regFrame); err != nil {
		t.Fatalf("write register_control failed: %v", err)
	}
	if _, _, err := daemonConn.Read(ctx); err != nil {
		t.Fatalf("read register_ack failed: %v", err)
	}

	listNodes := func() *hubv1.NodeInfo {
		t.Helper()
		req := connect.NewRequest(&hubv1.ListMyNodesRequest{})
		req.Header().Set("Authorization", "Bearer "+accessToken)
		resp, err := nodeClient.ListMyNodes(ctx, req)
		if err != nil {
			t.Fatalf("ListMyNodes failed: %v", err)
		}
		if len(resp.Msg.GetNodes()) != 1 {
			t.Fatalf("expected 1 node, got %d", len(resp.Msg.GetNodes()))
		}
		return resp.Msg.GetNodes()[0]
	}

	node := listNodes()
	if !node.GetOnline() || len(node.GetDirectEndpoints()) != 1 ||
		node.GetDirectEndpoints()[0].GetKind() != "lan" ||
		node.GetDirectEndpoints()[0].GetAddr() != "192.168.10.20:54321" ||
		node.GetDirectCertSha256() != certV1 ||
		node.GetDirectMetaTsMs() != 1735000010000 ||
		!bytes.Equal(node.GetDirectMetaSig(), sigV1) {
		t.Fatalf("unexpected online NodeInfo direct meta: %+v", node)
	}

	// 2. 在线推送 endpoints_updated 帧，验证 ListMyNodes 实时刷新字段 9..12。
	updFrame, _ := relay.EncodeControlFrame(relay.EndpointsUpdatedFrame{
		Type: relay.FrameTypeEndpointsUpdated,
		DirectEndpoints: []relay.DirectEndpointHint{
			{Kind: "tailscale", Addr: "100.64.2.9:54321"},
			{Kind: "custom", Addr: "[fd7a:115c:a1e0::9]:54321"},
		},
		DirectCertSHA256: certV2,
		DirectMetaTsMs:   1735000020000,
		DirectMetaSig:    base64.StdEncoding.EncodeToString(sigV2),
	})
	if err := daemonConn.Write(ctx, websocket.MessageText, updFrame); err != nil {
		t.Fatalf("write endpoints_updated failed: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		node = listNodes()
		if node.GetDirectMetaTsMs() == 1735000020000 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for endpoints_updated in ListMyNodes, got %+v", node)
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(node.GetDirectEndpoints()) != 2 ||
		node.GetDirectEndpoints()[0].GetKind() != "tailscale" ||
		node.GetDirectEndpoints()[0].GetAddr() != "100.64.2.9:54321" ||
		node.GetDirectEndpoints()[1].GetKind() != "custom" ||
		node.GetDirectEndpoints()[1].GetAddr() != "[fd7a:115c:a1e0::9]:54321" ||
		node.GetDirectCertSha256() != certV2 ||
		!bytes.Equal(node.GetDirectMetaSig(), sigV2) {
		t.Fatalf("unexpected updated NodeInfo direct meta: %+v", node)
	}

	// 3. 节点断开下线后，ListMyNodes 返回离线持久化记录且直连元数据完全清空（绝不入库）。
	_ = daemonConn.Close(websocket.StatusNormalClosure, "bye")
	_ = daemonConn.CloseNow()

	deadline = time.Now().Add(2 * time.Second)
	for {
		node = listNodes()
		if !node.GetOnline() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for node offline")
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(node.GetDirectEndpoints()) != 0 ||
		node.GetDirectCertSha256() != "" ||
		node.GetDirectMetaTsMs() != 0 ||
		len(node.GetDirectMetaSig()) != 0 {
		t.Fatalf("offline node must have empty direct metadata, got %+v", node)
	}
}

// ==============================
// 默认隧道配额 32 与配置覆盖验证
// ==============================

func TestConfigDefaultMaxTunnels32AndOverrides(t *testing.T) {
	if config.DefaultMaxTunnelsPerAccount != 32 {
		t.Fatalf("expected config.DefaultMaxTunnelsPerAccount=32, got %d", config.DefaultMaxTunnelsPerAccount)
	}

	defaultCfg, err := config.Load(config.LoadOptions{DataDir: filepath.Join(t.TempDir(), "def")})
	if err != nil {
		t.Fatalf("Load defaults failed: %v", err)
	}
	if defaultCfg.Relay.MaxTunnelsPerAccount != 32 {
		t.Fatalf("expected default MaxTunnelsPerAccount=32, got %d", defaultCfg.Relay.MaxTunnelsPerAccount)
	}

	cfgPath := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(cfgPath, []byte(`{"relay":{"max_tunnels_per_account":48}}`), config.FilePerm); err != nil {
		t.Fatalf("write config file failed: %v", err)
	}
	fileCfg, err := config.Load(config.LoadOptions{DataDir: filepath.Join(t.TempDir(), "file"), ConfigPath: cfgPath})
	if err != nil {
		t.Fatalf("Load file override failed: %v", err)
	}
	if fileCfg.Relay.MaxTunnelsPerAccount != 48 {
		t.Fatalf("expected file override MaxTunnelsPerAccount=48, got %d", fileCfg.Relay.MaxTunnelsPerAccount)
	}

	t.Setenv("VERDOR_HUB_MAX_TUNNELS_PER_ACCOUNT", "12")
	envCfg, err := config.Load(config.LoadOptions{DataDir: filepath.Join(t.TempDir(), "env"), ConfigPath: cfgPath})
	if err != nil {
		t.Fatalf("Load env override failed: %v", err)
	}
	if envCfg.Relay.MaxTunnelsPerAccount != 12 {
		t.Fatalf("expected env override MaxTunnelsPerAccount=12, got %d", envCfg.Relay.MaxTunnelsPerAccount)
	}
}
