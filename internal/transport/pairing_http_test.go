package transport

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"
	hubv1 "github.com/VerdorAI/VerdorHub/gen/verdor/hub/v1"
	"github.com/VerdorAI/VerdorHub/gen/verdor/hub/v1/hubv1connect"
	"github.com/VerdorAI/VerdorHub/internal/auth"
	"github.com/VerdorAI/VerdorHub/internal/config"
	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

func TestClientPairingHTTPScopeIsolationAndImmediateRevocation(t *testing.T) {
	env := newTransportTestEnv(t, func(cfg *config.Config) {
		cfg.Auth.RegistrationMode = contracts.RegistrationModeClosedSingleOwner
		cfg.Auth.MfaRequired = false
		cfg.Security.LoginRatePerMinute = 120
		cfg.Security.LoginBurst = 60
	})
	defer env.close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pwHash, err := auth.HashPassword("OwnerPass!9876")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	nowMs := time.Now().UTC().UnixMilli()
	if err := env.store.CreateUser(ctx, contracts.User{
		ID:           "owner-pair-1",
		Username:     "admin",
		PasswordHash: pwHash,
		Role:         contracts.UserRoleOwner,
		CreatedAtMs:  nowMs,
		UpdatedAtMs:  nowMs,
	}); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	authClient := hubv1connect.NewAuthServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	pairingClient := hubv1connect.NewClientPairingServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	nodeClient := hubv1connect.NewNodeDirectoryServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	tokenClient := hubv1connect.NewRelayTokenServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	mfaClient := hubv1connect.NewMfaServiceClient(env.httpSrv.Client(), env.httpSrv.URL)

	loginResp, err := authClient.Login(ctx, connect.NewRequest(&hubv1.LoginRequest{
		Username: "admin",
		Password: "OwnerPass!9876",
	}))
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	fullToken := loginResp.Msg.GetTokens().GetAccessToken()

	createLinkReq := connect.NewRequest(&hubv1.CreatePairingLinkRequest{
		Label:  "Work MacBook",
		TtlSec: 300,
	})
	createLinkReq.Header().Set("Authorization", "Bearer "+fullToken)
	created, err := pairingClient.CreatePairingLink(ctx, createLinkReq)
	if err != nil {
		t.Fatalf("CreatePairingLink failed: %v", err)
	}

	// 客户端无需预先登录，直接用配对码兑换 scope=client 凭据。
	exResp, err := pairingClient.ExchangePairingKey(ctx, connect.NewRequest(&hubv1.ExchangePairingKeyRequest{
		PairingCode: created.Msg.GetPlaintextCode(),
		ClientName:  "Work MacBook",
		Platform:    "darwin/arm64",
	}))
	if err != nil {
		t.Fatalf("ExchangePairingKey failed: %v", err)
	}
	clientAccess := exResp.Msg.GetTokens().GetAccessToken()
	clientRefresh := exResp.Msg.GetTokens().GetRefreshToken()
	grantID := exResp.Msg.GetGrant().GetGrantId()
	if clientAccess == "" || clientRefresh == "" || grantID == "" {
		t.Fatalf("expected non-empty client tokens & grant id: %+v", exResp.Msg)
	}

	// 1. 允许访问 ListMyNodes。
	nodesReq := connect.NewRequest(&hubv1.ListMyNodesRequest{})
	nodesReq.Header().Set("Authorization", "Bearer "+clientAccess)
	if _, err := nodeClient.ListMyNodes(ctx, nodesReq); err != nil {
		t.Fatalf("client token calling ListMyNodes failed: %v", err)
	}

	// 2. 硬隔离：禁止调用管理与敏感 RPC。
	createTokenReq := connect.NewRequest(&hubv1.CreateRelayTokenRequest{Label: "illegal"})
	createTokenReq.Header().Set("Authorization", "Bearer "+clientAccess)
	if _, err := tokenClient.CreateRelayToken(ctx, createTokenReq); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("client token calling CreateRelayToken expected PermissionDenied, got %v", err)
	}

	removeNodeReq := connect.NewRequest(&hubv1.RemoveMyNodeRequest{DaemonId: "d-1"})
	removeNodeReq.Header().Set("Authorization", "Bearer "+clientAccess)
	if _, err := nodeClient.RemoveMyNode(ctx, removeNodeReq); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("client token calling RemoveMyNode expected PermissionDenied, got %v", err)
	}

	mfaStatusReq := connect.NewRequest(&hubv1.GetMfaStatusRequest{})
	mfaStatusReq.Header().Set("Authorization", "Bearer "+clientAccess)
	if _, err := mfaClient.GetMfaStatus(ctx, mfaStatusReq); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("client token calling GetMfaStatus expected PermissionDenied, got %v", err)
	}

	pairAgainReq := connect.NewRequest(&hubv1.CreatePairingLinkRequest{Label: "illegal"})
	pairAgainReq.Header().Set("Authorization", "Bearer "+clientAccess)
	if _, err := pairingClient.CreatePairingLink(ctx, pairAgainReq); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("client token calling CreatePairingLink expected PermissionDenied, got %v", err)
	}

	// 3. client 令牌允许走 RefreshToken 轮换并保持 client 隔离。
	refReq := connect.NewRequest(&hubv1.RefreshTokenRequest{RefreshToken: clientRefresh})
	refReq.Header().Set("Authorization", "Bearer "+clientAccess)
	refResp, err := authClient.RefreshToken(ctx, refReq)
	if err != nil {
		t.Fatalf("client RefreshToken failed: %v", err)
	}
	newClientAccess := refResp.Msg.GetTokens().GetAccessToken()

	// 4. 在 Hub 吊销 grant 后，未过期的 client AccessToken 也被立即阻断！
	revReq := connect.NewRequest(&hubv1.RevokeClientGrantRequest{GrantId: grantID})
	revReq.Header().Set("Authorization", "Bearer "+fullToken)
	if _, err := pairingClient.RevokeClientGrant(ctx, revReq); err != nil {
		t.Fatalf("RevokeClientGrant failed: %v", err)
	}

	blockedReq := connect.NewRequest(&hubv1.ListMyNodesRequest{})
	blockedReq.Header().Set("Authorization", "Bearer "+newClientAccess)
	if _, err := nodeClient.ListMyNodes(ctx, blockedReq); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected CodeUnauthenticated immediately after RevokeClientGrant, got %v", err)
	}
}
