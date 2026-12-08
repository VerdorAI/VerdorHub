package transport

import (
	"bytes"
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
	"github.com/VerdorAI/VerdorHub/internal/relay"
	"github.com/coder/websocket"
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

// ==============================
// BUG 0030 闭环集成测试：解绑防复活 + 在线无缝轮换自动吊销旧令牌
// ==============================

func TestRemoveNodeRevokesTokenAndBlocksResurrectionOnReconnect(t *testing.T) {
	env := newTransportTestEnv(t, func(cfg *config.Config) {
		cfg.Auth.RegistrationMode = contracts.RegistrationModeClosedSingleOwner
		cfg.Auth.MfaRequired = false
		cfg.Security.LoginRatePerMinute = 120
		cfg.Security.LoginBurst = 60
	})
	defer env.close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	fullToken := seedTransportOwner(t, env, "owner-unbind-1", "admin")

	daemonPairClient := hubv1connect.NewDaemonPairingServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	nodeClient := hubv1connect.NewNodeDirectoryServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	tokenClient := hubv1connect.NewRelayTokenServiceClient(env.httpSrv.Client(), env.httpSrv.URL)

	createReq := connect.NewRequest(&hubv1.CreateDaemonPairingLinkRequest{Label: "Unbind Box", TtlSec: 300})
	createReq.Header().Set("Authorization", "Bearer "+fullToken)
	created, err := daemonPairClient.CreateDaemonPairingLink(ctx, createReq)
	if err != nil {
		t.Fatalf("CreateDaemonPairingLink failed: %v", err)
	}

	exResp, err := daemonPairClient.ExchangeDaemonPairingKey(ctx, connect.NewRequest(&hubv1.ExchangeDaemonPairingKeyRequest{
		PairingCode: created.Msg.GetPlaintextCode(),
		DaemonId:    "daemon-unbind-1",
		Hostname:    "unbind-box",
		OsArch:      "linux/amd64",
		Label:       "Unbind Box",
	}))
	if err != nil {
		t.Fatalf("ExchangeDaemonPairingKey failed: %v", err)
	}
	vhubToken := exResp.Msg.GetRelayToken()
	tokenID := exResp.Msg.GetToken().GetTokenId()

	wsURL := "ws" + strings.TrimPrefix(env.httpSrv.URL, "http") + contracts.RelayDaemonControlWSPath
	daemonConn, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + vhubToken}},
	})
	if err != nil {
		t.Fatalf("daemon control dial failed: %v", err)
	}
	defer func() { _ = daemonConn.CloseNow() }()

	pubKey := bytes.Repeat([]byte{0x44}, contracts.Curve25519PubKeyLen)
	regFrame, _ := relay.EncodeControlFrame(relay.RegisterControlFrame{
		Type:               relay.FrameTypeRegisterControl,
		DaemonID:           "daemon-unbind-1",
		Hostname:           "unbind-box",
		OSArch:             "linux/amd64",
		DaemonStaticPubKey: base64.StdEncoding.EncodeToString(pubKey),
	})
	if err := daemonConn.Write(ctx, websocket.MessageText, regFrame); err != nil {
		t.Fatalf("write register_control failed: %v", err)
	}
	if _, _, err := daemonConn.Read(ctx); err != nil {
		t.Fatalf("read register_ack failed: %v", err)
	}

	// 解绑节点：同步删除节点并原子吊销其独占令牌，并踢下线原控制连接。
	rmReq := connect.NewRequest(&hubv1.RemoveMyNodeRequest{DaemonId: "daemon-unbind-1"})
	rmReq.Header().Set("Authorization", "Bearer "+fullToken)
	if _, err := nodeClient.RemoveMyNode(ctx, rmReq); err != nil {
		t.Fatalf("RemoveMyNode failed: %v", err)
	}

	// 原控制连接应收到 revoke_notice(node_removed)。
	_, noticeRaw, err := daemonConn.Read(ctx)
	if err != nil {
		t.Fatalf("expected revoke_notice before close, got err=%v", err)
	}
	var notice relay.RevokeNoticeFrame
	if err := json.Unmarshal(noticeRaw, &notice); err != nil || notice.Reason != contracts.RevokeReasonNodeRemoved {
		t.Fatalf("expected node_removed notice, got %q err=%v", string(noticeRaw), err)
	}

	// 验证令牌已被同步吊销，不再滞留为未绑定活跃令牌。
	listTokReq := connect.NewRequest(&hubv1.ListRelayTokensRequest{})
	listTokReq.Header().Set("Authorization", "Bearer "+fullToken)
	tokList, err := tokenClient.ListRelayTokens(ctx, listTokReq)
	if err != nil {
		t.Fatalf("ListRelayTokens failed: %v", err)
	}
	if len(tokList.Msg.GetTokens()) != 1 || tokList.Msg.GetTokens()[0].GetTokenId() != tokenID || tokList.Msg.GetTokens()[0].GetRevokedAtMs() == 0 {
		t.Fatalf("expected token %q revoked after node removal, got %+v", tokenID, tokList.Msg.GetTokens())
	}

	// 被解绑宿主机拿着原 vhub_ 再次尝试连接控制面 WS：必须在 Upgrade 前被 401 拦截，且节点绝不复活写回 nodes 表。
	_, wsResp, wsErr := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + vhubToken}},
	})
	if wsErr == nil || wsResp == nil || wsResp.StatusCode != http.StatusUnauthorized {
		status := 0
		if wsResp != nil {
			status = wsResp.StatusCode
		}
		t.Fatalf("expected HTTP 401 when reconnecting with unbound node token, got status=%d err=%v", status, wsErr)
	}

	// 同机原 vhub_ 调 RPC 也必须立即返回 CodeUnauthenticated。
	blockedRPC := connect.NewRequest(&hubv1.ListMyNodesRequest{})
	blockedRPC.Header().Set("Authorization", "Bearer "+vhubToken)
	if _, err := nodeClient.ListMyNodes(ctx, blockedRPC); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected CodeUnauthenticated for removed node token RPC, got %v", err)
	}

	// 确认 nodes 表中无节点复活。
	listNodesReq := connect.NewRequest(&hubv1.ListMyNodesRequest{})
	listNodesReq.Header().Set("Authorization", "Bearer "+fullToken)
	nodesResp, err := nodeClient.ListMyNodes(ctx, listNodesReq)
	if err != nil || len(nodesResp.Msg.GetNodes()) != 0 {
		t.Fatalf("expected 0 nodes (no resurrection), got %+v err=%v", nodesResp.Msg.GetNodes(), err)
	}
}

func TestOnlineNodeTokenRotationRevokesOldTokenAndStaysOnline(t *testing.T) {
	env := newTransportTestEnv(t, func(cfg *config.Config) {
		cfg.Auth.RegistrationMode = contracts.RegistrationModeClosedSingleOwner
		cfg.Auth.MfaRequired = false
		cfg.Security.LoginRatePerMinute = 120
		cfg.Security.LoginBurst = 60
	})
	defer env.close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	fullToken := seedTransportOwner(t, env, "owner-rotate-1", "admin")

	daemonPairClient := hubv1connect.NewDaemonPairingServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	nodeClient := hubv1connect.NewNodeDirectoryServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	tokenClient := hubv1connect.NewRelayTokenServiceClient(env.httpSrv.Client(), env.httpSrv.URL)

	// 1. 首次配对上线获得 vhub_old。
	createReq1 := connect.NewRequest(&hubv1.CreateDaemonPairingLinkRequest{Label: "Rotate Studio", TtlSec: 300})
	createReq1.Header().Set("Authorization", "Bearer "+fullToken)
	created1, err := daemonPairClient.CreateDaemonPairingLink(ctx, createReq1)
	if err != nil {
		t.Fatalf("CreateDaemonPairingLink(#1) failed: %v", err)
	}
	ex1, err := daemonPairClient.ExchangeDaemonPairingKey(ctx, connect.NewRequest(&hubv1.ExchangeDaemonPairingKeyRequest{
		PairingCode: created1.Msg.GetPlaintextCode(),
		DaemonId:    "daemon-rotate-1",
		Hostname:    "rotate-studio",
		OsArch:      "darwin/arm64",
		Label:       "Rotate Studio",
	}))
	if err != nil {
		t.Fatalf("ExchangeDaemonPairingKey(#1) failed: %v", err)
	}
	vhubOld := ex1.Msg.GetRelayToken()
	oldTokenID := ex1.Msg.GetToken().GetTokenId()

	wsURL := "ws" + strings.TrimPrefix(env.httpSrv.URL, "http") + contracts.RelayDaemonControlWSPath
	connOld, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + vhubOld}},
	})
	if err != nil {
		t.Fatalf("dial with vhub_old failed: %v", err)
	}
	defer func() { _ = connOld.CloseNow() }()

	pubKey := bytes.Repeat([]byte{0x55}, contracts.Curve25519PubKeyLen)
	regFrame, _ := relay.EncodeControlFrame(relay.RegisterControlFrame{
		Type:               relay.FrameTypeRegisterControl,
		DaemonID:           "daemon-rotate-1",
		Hostname:           "rotate-studio",
		OSArch:             "darwin/arm64",
		DaemonStaticPubKey: base64.StdEncoding.EncodeToString(pubKey),
	})
	if err := connOld.Write(ctx, websocket.MessageText, regFrame); err != nil {
		t.Fatalf("write register_control(#1) failed: %v", err)
	}
	if _, _, err := connOld.Read(ctx); err != nil {
		t.Fatalf("read register_ack(#1) failed: %v", err)
	}

	// 2. 为在线节点重新签发轮换配对链接并兑换出 vhub_new（此时旧连接仍保持在线）。
	createReq2 := connect.NewRequest(&hubv1.CreateDaemonPairingLinkRequest{Label: "Rotate Studio", TtlSec: 300})
	createReq2.Header().Set("Authorization", "Bearer "+fullToken)
	created2, err := daemonPairClient.CreateDaemonPairingLink(ctx, createReq2)
	if err != nil {
		t.Fatalf("CreateDaemonPairingLink(#2) failed: %v", err)
	}
	ex2, err := daemonPairClient.ExchangeDaemonPairingKey(ctx, connect.NewRequest(&hubv1.ExchangeDaemonPairingKeyRequest{
		PairingCode: created2.Msg.GetPlaintextCode(),
		DaemonId:    "daemon-rotate-1",
		Hostname:    "rotate-studio",
		OsArch:      "darwin/arm64",
		Label:       "Rotate Studio",
	}))
	if err != nil {
		t.Fatalf("ExchangeDaemonPairingKey(#2) failed: %v", err)
	}
	vhubNew := ex2.Msg.GetRelayToken()
	newTokenID := ex2.Msg.GetToken().GetTokenId()
	if newTokenID == oldTokenID {
		t.Fatalf("expected distinct new token ID")
	}

	// 新令牌尚未连接前，节点应依然以旧令牌维持在线。
	checkReq := connect.NewRequest(&hubv1.ListMyNodesRequest{})
	checkReq.Header().Set("Authorization", "Bearer "+fullToken)
	midNodes, err := nodeClient.ListMyNodes(ctx, checkReq)
	if err != nil || len(midNodes.Msg.GetNodes()) != 1 || !midNodes.Msg.GetNodes()[0].GetOnline() || midNodes.Msg.GetNodes()[0].GetRelayTokenId() != oldTokenID {
		t.Fatalf("expected node online on oldTokenID before new connect, got %+v err=%v", midNodes.Msg.GetNodes(), err)
	}

	// 3. 宿主机凭 vhub_new 连接控制面 WS 并注册同一 daemon-rotate-1。
	connNew, _, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + vhubNew}},
	})
	if err != nil {
		t.Fatalf("dial with vhub_new failed: %v", err)
	}
	defer func() { _ = connNew.CloseNow() }()

	if err := connNew.Write(ctx, websocket.MessageText, regFrame); err != nil {
		t.Fatalf("write register_control(#2) failed: %v", err)
	}
	_, ackNewRaw, err := connNew.Read(ctx)
	if err != nil {
		t.Fatalf("read register_ack(#2) failed: %v", err)
	}
	var ackNew relay.RegisterAckFrame
	if err := json.Unmarshal(ackNewRaw, &ackNew); err != nil || ackNew.Type != relay.FrameTypeRegisterAck || ackNew.ConnGen < 2 {
		t.Fatalf("unexpected register_ack(#2): %q err=%v", string(ackNewRaw), err)
	}

	// 旧控制连接应收到替换通知并关闭。
	_, oldCloseFrame, err := connOld.Read(ctx)
	if err != nil {
		t.Fatalf("expected revoke_notice on connOld, got err=%v", err)
	}
	var oldNotice relay.RevokeNoticeFrame
	if err := json.Unmarshal(oldCloseFrame, &oldNotice); err != nil || oldNotice.Reason != contracts.RevokeReasonReplacedByNewConnection {
		t.Fatalf("expected replaced_by_new_connection on connOld, got %q err=%v", string(oldCloseFrame), err)
	}

	// 4. 校验节点保持在线、已切换至 newTokenID，且旧令牌已被自动吊销、无孤立活跃令牌残留。
	afterNodes, err := nodeClient.ListMyNodes(ctx, checkReq)
	if err != nil || len(afterNodes.Msg.GetNodes()) != 1 {
		t.Fatalf("expected 1 node after rotation, got %+v err=%v", afterNodes.Msg.GetNodes(), err)
	}
	gotNode := afterNodes.Msg.GetNodes()[0]
	if !gotNode.GetOnline() || gotNode.GetRelayTokenId() != newTokenID {
		t.Fatalf("expected node online with relayTokenId=%q, got %+v", newTokenID, gotNode)
	}

	listTokReq := connect.NewRequest(&hubv1.ListRelayTokensRequest{})
	listTokReq.Header().Set("Authorization", "Bearer "+fullToken)
	tokList, err := tokenClient.ListRelayTokens(ctx, listTokReq)
	if err != nil {
		t.Fatalf("ListRelayTokens failed: %v", err)
	}
	var sawOldRevoked, sawNewActive bool
	for _, tok := range tokList.Msg.GetTokens() {
		switch tok.GetTokenId() {
		case oldTokenID:
			if tok.GetRevokedAtMs() == 0 {
				t.Fatalf("expected oldTokenID %q automatically revoked, got %+v", oldTokenID, tok)
			}
			sawOldRevoked = true
		case newTokenID:
			if tok.GetRevokedAtMs() != 0 {
				t.Fatalf("expected newTokenID %q active, got %+v", newTokenID, tok)
			}
			sawNewActive = true
		}
	}
	if !sawOldRevoked || !sawNewActive {
		t.Fatalf("missing expected token states: sawOldRevoked=%v sawNewActive=%v tokens=%+v", sawOldRevoked, sawNewActive, tokList.Msg.GetTokens())
	}

	// 5. vhub_old 鉴权（WS 与 RPC）立即失败，而 vhub_new 正常可用。
	_, oldWSResp, oldWSErr := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPHeader: http.Header{"Authorization": []string{"Bearer " + vhubOld}},
	})
	if oldWSErr == nil || oldWSResp == nil || oldWSResp.StatusCode != http.StatusUnauthorized {
		status := 0
		if oldWSResp != nil {
			status = oldWSResp.StatusCode
		}
		t.Fatalf("expected HTTP 401 when dialing WS with superseded vhub_old, got status=%d err=%v", status, oldWSErr)
	}

	oldRPC := connect.NewRequest(&hubv1.ListMyNodesRequest{})
	oldRPC.Header().Set("Authorization", "Bearer "+vhubOld)
	if _, err := nodeClient.ListMyNodes(ctx, oldRPC); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected CodeUnauthenticated for superseded vhub_old RPC, got %v", err)
	}

	newRPC := connect.NewRequest(&hubv1.ListMyNodesRequest{})
	newRPC.Header().Set("Authorization", "Bearer "+vhubNew)
	if _, err := nodeClient.ListMyNodes(ctx, newRPC); err != nil {
		t.Fatalf("expected vhub_new RPC to succeed, got %v", err)
	}
}
