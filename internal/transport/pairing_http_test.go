package transport

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	hubv1 "github.com/VerdorAI/VerdorHub/gen/verdor/hub/v1"
	"github.com/VerdorAI/VerdorHub/gen/verdor/hub/v1/hubv1connect"
	"github.com/VerdorAI/VerdorHub/internal/auth"
	"github.com/VerdorAI/VerdorHub/internal/config"
	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

func seedTransportOwner(t *testing.T, env *transportTestEnv, id, username string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	pwHash, err := auth.HashPassword("OwnerPass!9876")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	nowMs := time.Now().UTC().UnixMilli()
	if err := env.store.CreateUser(ctx, contracts.User{
		ID:           id,
		Username:     username,
		PasswordHash: pwHash,
		Role:         contracts.UserRoleOwner,
		CreatedAtMs:  nowMs,
		UpdatedAtMs:  nowMs,
	}); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	authClient := hubv1connect.NewAuthServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	loginResp, err := authClient.Login(ctx, connect.NewRequest(&hubv1.LoginRequest{
		Username: username,
		Password: "OwnerPass!9876",
	}))
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	return loginResp.Msg.GetTokens().GetAccessToken()
}

func TestDaemonPairingExchangeSingleTokenRelayAuthAndRevocation(t *testing.T) {
	env := newTransportTestEnv(t, func(cfg *config.Config) {
		cfg.Auth.RegistrationMode = contracts.RegistrationModeClosedSingleOwner
		cfg.Auth.MfaRequired = false
		cfg.Security.LoginRatePerMinute = 120
		cfg.Security.LoginBurst = 60
	})
	defer env.close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	fullToken := seedTransportOwner(t, env, "owner-daemon-pair-1", "admin")

	authClient := hubv1connect.NewAuthServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	daemonPairClient := hubv1connect.NewDaemonPairingServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	oauthClient := hubv1connect.NewOAuthServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	nodeClient := hubv1connect.NewNodeDirectoryServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	tokenClient := hubv1connect.NewRelayTokenServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	mfaClient := hubv1connect.NewMfaServiceClient(env.httpSrv.Client(), env.httpSrv.URL)

	createLinkReq := connect.NewRequest(&hubv1.CreateDaemonPairingLinkRequest{
		Label:  "Mac Studio Node",
		TtlSec: 300,
	})
	createLinkReq.Header().Set("Authorization", "Bearer "+fullToken)
	created, err := daemonPairClient.CreateDaemonPairingLink(ctx, createLinkReq)
	if err != nil {
		t.Fatalf("CreateDaemonPairingLink failed: %v", err)
	}

	// 1. 宿主机无需预先登录，凭临时配对码直接原子兑换长期 vhub_ 节点令牌。
	exResp, err := daemonPairClient.ExchangeDaemonPairingKey(ctx, connect.NewRequest(&hubv1.ExchangeDaemonPairingKeyRequest{
		PairingCode: created.Msg.GetPlaintextCode(),
		DaemonId:    "daemon-studio-1",
		Hostname:    "mac-studio",
		OsArch:      "darwin/arm64",
		Label:       "Mac Studio Node",
	}))
	if err != nil {
		t.Fatalf("ExchangeDaemonPairingKey failed: %v", err)
	}
	vhubToken := exResp.Msg.GetRelayToken()
	tokenID := exResp.Msg.GetToken().GetTokenId()
	if !strings.HasPrefix(vhubToken, contracts.RelayTokenPrefix) || tokenID == "" {
		t.Fatalf("expected long-term vhub_ token + token_id, got %+v", exResp.Msg)
	}

	// 2. 同一把长期 vhub_ 令牌直接供同机 Desktop 浏览节点目录及申请中继会话（到达 directory 层因节点离线返回 FailedPrecondition 而非鉴权失败）。
	listReq := connect.NewRequest(&hubv1.ListMyNodesRequest{})
	listReq.Header().Set("Authorization", "Bearer "+vhubToken)
	if _, err := nodeClient.ListMyNodes(ctx, listReq); err != nil {
		t.Fatalf("Bearer vhub_ calling ListMyNodes failed: %v", err)
	}
	openReq := connect.NewRequest(&hubv1.OpenRelaySessionRequest{DaemonId: "nonexistent-online-node"})
	openReq.Header().Set("Authorization", "Bearer "+vhubToken)
	if _, err := nodeClient.OpenRelaySession(ctx, openReq); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("Bearer vhub_ OpenRelaySession expected CodeFailedPrecondition (reached business layer), got %v", err)
	}

	// 3. 硬隔离：Bearer vhub_ 禁止调用任何管理、删除、MFA 或配对签发 RPC。
	revokeTokenReq := connect.NewRequest(&hubv1.RevokeRelayTokenRequest{TokenId: tokenID})
	revokeTokenReq.Header().Set("Authorization", "Bearer "+vhubToken)
	if _, err := tokenClient.RevokeRelayToken(ctx, revokeTokenReq); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("Bearer vhub_ calling RevokeRelayToken expected PermissionDenied, got %v", err)
	}

	removeNodeReq := connect.NewRequest(&hubv1.RemoveMyNodeRequest{DaemonId: "d-1"})
	removeNodeReq.Header().Set("Authorization", "Bearer "+vhubToken)
	if _, err := nodeClient.RemoveMyNode(ctx, removeNodeReq); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("Bearer vhub_ calling RemoveMyNode expected PermissionDenied, got %v", err)
	}

	mfaStatusReq := connect.NewRequest(&hubv1.GetMfaStatusRequest{})
	mfaStatusReq.Header().Set("Authorization", "Bearer "+vhubToken)
	if _, err := mfaClient.GetMfaStatus(ctx, mfaStatusReq); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("Bearer vhub_ calling GetMfaStatus expected PermissionDenied, got %v", err)
	}

	pairAgainReq := connect.NewRequest(&hubv1.CreateDaemonPairingLinkRequest{Label: "illegal"})
	pairAgainReq.Header().Set("Authorization", "Bearer "+vhubToken)
	if _, err := daemonPairClient.CreateDaemonPairingLink(ctx, pairAgainReq); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("Bearer vhub_ calling CreateDaemonPairingLink expected PermissionDenied, got %v", err)
	}

	grantsReq := connect.NewRequest(&hubv1.ListOAuthGrantsRequest{})
	grantsReq.Header().Set("Authorization", "Bearer "+vhubToken)
	if _, err := oauthClient.ListOAuthGrants(ctx, grantsReq); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("Bearer vhub_ calling ListOAuthGrants expected PermissionDenied, got %v", err)
	}

	refreshReq := connect.NewRequest(&hubv1.RefreshTokenRequest{RefreshToken: "vhr_fake"})
	refreshReq.Header().Set("Authorization", "Bearer "+vhubToken)
	if _, err := authClient.RefreshToken(ctx, refreshReq); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("Bearer vhub_ calling RefreshToken expected PermissionDenied, got %v", err)
	}

	// 4. 在 Hub 吊销该 vhub_ 节点令牌后，同机 Desktop 远程鉴权立即被拒绝。
	revReq := connect.NewRequest(&hubv1.RevokeRelayTokenRequest{TokenId: tokenID})
	revReq.Header().Set("Authorization", "Bearer "+fullToken)
	if _, err := tokenClient.RevokeRelayToken(ctx, revReq); err != nil {
		t.Fatalf("RevokeRelayToken failed: %v", err)
	}

	blockedReq := connect.NewRequest(&hubv1.ListMyNodesRequest{})
	blockedReq.Header().Set("Authorization", "Bearer "+vhubToken)
	if _, err := nodeClient.ListMyNodes(ctx, blockedReq); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected CodeUnauthenticated immediately after RevokeRelayToken, got %v", err)
	}
}

func TestOAuth2PKCEHTTPFlowScopeIsolationAndImmediateRevocation(t *testing.T) {
	env := newTransportTestEnv(t, func(cfg *config.Config) {
		cfg.Auth.RegistrationMode = contracts.RegistrationModeClosedSingleOwner
		cfg.Auth.MfaRequired = false
		cfg.Security.LoginRatePerMinute = 120
		cfg.Security.LoginBurst = 60
	})
	defer env.close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	fullToken := seedTransportOwner(t, env, "owner-oauth-1", "admin")

	oauthClient := hubv1connect.NewOAuthServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	nodeClient := hubv1connect.NewNodeDirectoryServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	tokenClient := hubv1connect.NewRelayTokenServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	mfaClient := hubv1connect.NewMfaServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	daemonPairClient := hubv1connect.NewDaemonPairingServiceClient(env.httpSrv.Client(), env.httpSrv.URL)

	verifier := "verdor_http_oauth_pkce_verifier_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	digest := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(digest[:])
	redirectURI := "http://127.0.0.1:43999/oauth/callback"

	// 1. Hub Web（full JWT）签发一次性 OAuth2 授权码；未认证调用者禁止签发授权码。
	unauthCodeReq := connect.NewRequest(&hubv1.CreateOAuthAuthorizationCodeRequest{
		ClientId:            "verdor-desktop",
		RedirectUri:         redirectURI,
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		State:               "state-1",
	})
	if _, err := oauthClient.CreateOAuthAuthorizationCode(ctx, unauthCodeReq); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected Unauthenticated calling CreateOAuthAuthorizationCode without Bearer, got %v", err)
	}

	codeReq := connect.NewRequest(&hubv1.CreateOAuthAuthorizationCodeRequest{
		ClientId:            "verdor-desktop",
		RedirectUri:         redirectURI,
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		State:               "state-1",
		Scope:               "relay",
		DeviceName:          "Travel Air",
	})
	codeReq.Header().Set("Authorization", "Bearer "+fullToken)
	codeResp, err := oauthClient.CreateOAuthAuthorizationCode(ctx, codeReq)
	if err != nil {
		t.Fatalf("CreateOAuthAuthorizationCode failed: %v", err)
	}

	// 2. 通过标准 POST /oauth/token（application/x-www-form-urlencoded）验证错误 PKCE 拦截 + 正确兑换。
	badForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"verdor-desktop"},
		"code":          {codeResp.Msg.GetCode()},
		"redirect_uri":  {redirectURI},
		"code_verifier": {"wrong_verifier_0123456789_ABCDEFGHIJKLMNOPQRSTUVWXYZ_012345"},
	}
	badHTTPResp, err := env.httpSrv.Client().PostForm(env.httpSrv.URL+"/oauth/token", badForm)
	if err != nil {
		t.Fatalf("POST /oauth/token (bad verifier) failed: %v", err)
	}
	_ = badHTTPResp.Body.Close()
	if badHTTPResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid_grant for wrong verifier, got %d", badHTTPResp.StatusCode)
	}

	goodForm := url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"verdor-desktop"},
		"code":          {codeResp.Msg.GetCode()},
		"redirect_uri":  {redirectURI},
		"code_verifier": {verifier},
		"platform":      {"darwin/arm64"},
	}
	tokenHTTPResp, err := env.httpSrv.Client().PostForm(env.httpSrv.URL+"/oauth/token", goodForm)
	if err != nil {
		t.Fatalf("POST /oauth/token failed: %v", err)
	}
	bodyBytes, _ := io.ReadAll(tokenHTTPResp.Body)
	_ = tokenHTTPResp.Body.Close()
	if tokenHTTPResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from /oauth/token, got %d: %s", tokenHTTPResp.StatusCode, string(bodyBytes))
	}

	var tokenPayload oauthTokenSuccessResponse
	if err := json.Unmarshal(bodyBytes, &tokenPayload); err != nil {
		t.Fatalf("unmarshal oauth token response failed: %v", err)
	}
	if tokenPayload.AccessToken == "" || tokenPayload.RefreshToken == "" || tokenPayload.GrantID == "" || tokenPayload.TokenType != "Bearer" {
		t.Fatalf("unexpected oauth token payload: %+v", tokenPayload)
	}

	// 3. scope=oauth 控制端令牌仅可调用 ListMyNodes / OpenRelaySession，禁止任何后台或管理 RPC。
	nodesReq := connect.NewRequest(&hubv1.ListMyNodesRequest{})
	nodesReq.Header().Set("Authorization", "Bearer "+tokenPayload.AccessToken)
	if _, err := nodeClient.ListMyNodes(ctx, nodesReq); err != nil {
		t.Fatalf("oauth token calling ListMyNodes failed: %v", err)
	}

	forbiddenCalls := []struct {
		name string
		call func() error
	}{
		{
			name: "RevokeRelayToken",
			call: func() error {
				r := connect.NewRequest(&hubv1.RevokeRelayTokenRequest{TokenId: "tok-x"})
				r.Header().Set("Authorization", "Bearer "+tokenPayload.AccessToken)
				_, err := tokenClient.RevokeRelayToken(ctx, r)
				return err
			},
		},
		{
			name: "RemoveMyNode",
			call: func() error {
				r := connect.NewRequest(&hubv1.RemoveMyNodeRequest{DaemonId: "d-1"})
				r.Header().Set("Authorization", "Bearer "+tokenPayload.AccessToken)
				_, err := nodeClient.RemoveMyNode(ctx, r)
				return err
			},
		},
		{
			name: "GetMfaStatus",
			call: func() error {
				r := connect.NewRequest(&hubv1.GetMfaStatusRequest{})
				r.Header().Set("Authorization", "Bearer "+tokenPayload.AccessToken)
				_, err := mfaClient.GetMfaStatus(ctx, r)
				return err
			},
		},
		{
			name: "CreateDaemonPairingLink",
			call: func() error {
				r := connect.NewRequest(&hubv1.CreateDaemonPairingLinkRequest{Label: "x"})
				r.Header().Set("Authorization", "Bearer "+tokenPayload.AccessToken)
				_, err := daemonPairClient.CreateDaemonPairingLink(ctx, r)
				return err
			},
		},
		{
			name: "CreateOAuthAuthorizationCode",
			call: func() error {
				r := connect.NewRequest(&hubv1.CreateOAuthAuthorizationCodeRequest{
					ClientId:            "verdor-desktop",
					RedirectUri:         redirectURI,
					CodeChallenge:       challenge,
					CodeChallengeMethod: "S256",
				})
				r.Header().Set("Authorization", "Bearer "+tokenPayload.AccessToken)
				_, err := oauthClient.CreateOAuthAuthorizationCode(ctx, r)
				return err
			},
		},
	}
	for _, tc := range forbiddenCalls {
		if err := tc.call(); connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("oauth token calling %s expected PermissionDenied, got %v", tc.name, err)
		}
	}

	// 4. 通过 POST /oauth/token grant_type=refresh_token 轮换令牌后，再在 Hub 吊销 grant：未过期 AccessToken 立马失效！
	refreshForm := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tokenPayload.RefreshToken},
	}
	refreshHTTPResp, err := env.httpSrv.Client().PostForm(env.httpSrv.URL+"/oauth/token", refreshForm)
	if err != nil {
		t.Fatalf("POST /oauth/token refresh failed: %v", err)
	}
	refBytes, _ := io.ReadAll(refreshHTTPResp.Body)
	_ = refreshHTTPResp.Body.Close()
	if refreshHTTPResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on oauth refresh, got %d: %s", refreshHTTPResp.StatusCode, string(refBytes))
	}
	var refreshedPayload oauthTokenSuccessResponse
	if err := json.Unmarshal(refBytes, &refreshedPayload); err != nil {
		t.Fatalf("unmarshal refreshed oauth payload failed: %v", err)
	}

	revReq := connect.NewRequest(&hubv1.RevokeOAuthGrantRequest{GrantId: tokenPayload.GrantID})
	revReq.Header().Set("Authorization", "Bearer "+fullToken)
	if _, err := oauthClient.RevokeOAuthGrant(ctx, revReq); err != nil {
		t.Fatalf("RevokeOAuthGrant failed: %v", err)
	}

	blockedReq := connect.NewRequest(&hubv1.ListMyNodesRequest{})
	blockedReq.Header().Set("Authorization", "Bearer "+refreshedPayload.AccessToken)
	if _, err := nodeClient.ListMyNodes(ctx, blockedReq); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected CodeUnauthenticated immediately after RevokeOAuthGrant, got %v", err)
	}

	// 5. 测试 /oauth/revoke RFC 7009：对另一份活跃 OAuth 授权调用 /oauth/revoke 后，刷新令牌立即失效。
	code2Req := connect.NewRequest(&hubv1.CreateOAuthAuthorizationCodeRequest{
		ClientId:            "verdor-cli",
		RedirectUri:         "http://localhost:44001/oauth/callback",
		CodeChallenge:       challenge,
		CodeChallengeMethod: "S256",
		DeviceName:          "SSH Laptop",
	})
	code2Req.Header().Set("Authorization", "Bearer "+fullToken)
	code2Resp, err := oauthClient.CreateOAuthAuthorizationCode(ctx, code2Req)
	if err != nil {
		t.Fatalf("CreateOAuthAuthorizationCode(#2) failed: %v", err)
	}
	tok2Resp, err := env.httpSrv.Client().PostForm(env.httpSrv.URL+"/oauth/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {"verdor-cli"},
		"code":          {code2Resp.Msg.GetCode()},
		"redirect_uri":  {"http://localhost:44001/oauth/callback"},
		"code_verifier": {verifier},
	})
	if err != nil || tok2Resp.StatusCode != http.StatusOK {
		t.Fatalf("exchange #2 failed: status=%v err=%v", tok2Resp, err)
	}
	var tok2 oauthTokenSuccessResponse
	_ = json.NewDecoder(tok2Resp.Body).Decode(&tok2)
	_ = tok2Resp.Body.Close()

	revHTTPResp, err := env.httpSrv.Client().PostForm(env.httpSrv.URL+"/oauth/revoke", url.Values{
		"token": {tok2.RefreshToken},
	})
	if err != nil || revHTTPResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /oauth/revoke failed: status=%v err=%v", revHTTPResp, err)
	}
	_ = revHTTPResp.Body.Close()

	refAfterRev, err := env.httpSrv.Client().PostForm(env.httpSrv.URL+"/oauth/token", url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tok2.RefreshToken},
	})
	if err != nil {
		t.Fatalf("POST /oauth/token after revoke failed: %v", err)
	}
	_ = refAfterRev.Body.Close()
	if refAfterRev.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 invalid_grant after /oauth/revoke, got %d", refAfterRev.StatusCode)
	}
}
