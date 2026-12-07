package transport

import (
	"context"
	"encoding/base32"
	"net/http"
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

// ==============================
// JWT Scope 硬隔离、MFA 全流程与防爆破测试
// ==============================

func TestJWTScopeHardIsolationAndMFAEndToEnd(t *testing.T) {
	env := newTransportTestEnv(t, func(cfg *config.Config) {
		cfg.Auth.RegistrationMode = contracts.RegistrationModeClosedSingleOwner
		cfg.Auth.MfaRequired = true
		cfg.Security.LoginRatePerMinute = 120
		cfg.Security.LoginBurst = 60
	})
	defer env.close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// 预先初始化唯一主账号（走底层 store+hash 或直接经 authService）。
	seedHash, err := auth.HashPassword("OwnerScopeSecret1!")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	nowMs := time.Now().UTC().UnixMilli()
	if err := env.store.CreateUser(ctx, contracts.User{
		ID:           "owner-scope-1",
		Username:     "admin",
		PasswordHash: seedHash,
		Role:         contracts.UserRoleOwner,
		CreatedAtMs:  nowMs,
		UpdatedAtMs:  nowMs,
	}); err != nil {
		t.Fatalf("CreateUser failed: %v", err)
	}

	authClient := hubv1connect.NewAuthServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	mfaClient := hubv1connect.NewMfaServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	tokenClient := hubv1connect.NewRelayTokenServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	nodeClient := hubv1connect.NewNodeDirectoryServiceClient(env.httpSrv.Client(), env.httpSrv.URL)

	// 1. GetServerPolicy 暴露 MFA_POLICY_REQUIRED。
	policyResp, err := authClient.GetServerPolicy(ctx, connect.NewRequest(&hubv1.GetServerPolicyRequest{}))
	if err != nil {
		t.Fatalf("GetServerPolicy failed: %v", err)
	}
	if policyResp.Msg.GetMfaPolicy() != hubv1.MfaPolicy_MFA_POLICY_REQUIRED || policyResp.Msg.GetPasskeyEnabled() {
		t.Fatalf("unexpected server policy: %+v", policyResp.Msg)
	}

	// 2. 首次登录必须签发 mfa_enroll 受限票据，tokens 必须为 nil。
	login1, err := authClient.Login(ctx, connect.NewRequest(&hubv1.LoginRequest{
		Username: "admin",
		Password: "OwnerScopeSecret1!",
	}))
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	if login1.Msg.GetTokens() != nil || !login1.Msg.GetMfaSetupRequired() || login1.Msg.GetMfaToken() == "" {
		t.Fatalf("expected mfa_setup_required with nil tokens, got %+v", login1.Msg)
	}
	enrollToken := login1.Msg.GetMfaToken()

	// 3. 硬隔离校验：mfa_enroll 票据越权调用非白名单 RPC 一律返回 CodePermissionDenied。
	assertEnrollDenied := func(name string, err error) {
		t.Helper()
		if connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("mfa_enroll calling %s: expected CodePermissionDenied, got %v", name, err)
		}
	}
	listNodesReq := connect.NewRequest(&hubv1.ListMyNodesRequest{})
	listNodesReq.Header().Set("Authorization", "Bearer "+enrollToken)
	_, err = nodeClient.ListMyNodes(ctx, listNodesReq)
	assertEnrollDenied("ListMyNodes", err)

	openRelayReq := connect.NewRequest(&hubv1.OpenRelaySessionRequest{DaemonId: "d-1"})
	openRelayReq.Header().Set("Authorization", "Bearer "+enrollToken)
	_, err = nodeClient.OpenRelaySession(ctx, openRelayReq)
	assertEnrollDenied("OpenRelaySession", err)

	createTokReq := connect.NewRequest(&hubv1.CreateRelayTokenRequest{Label: "hack"})
	createTokReq.Header().Set("Authorization", "Bearer "+enrollToken)
	_, err = tokenClient.CreateRelayToken(ctx, createTokReq)
	assertEnrollDenied("CreateRelayToken", err)

	changePassReq := connect.NewRequest(&hubv1.ChangePasswordRequest{CurrentPassword: "OwnerScopeSecret1!", NewPassword: "NewPassword123!"})
	changePassReq.Header().Set("Authorization", "Bearer "+enrollToken)
	_, err = authClient.ChangePassword(ctx, changePassReq)
	assertEnrollDenied("ChangePassword", err)

	refreshReq := connect.NewRequest(&hubv1.RefreshTokenRequest{RefreshToken: "vhr_fake"})
	refreshReq.Header().Set("Authorization", "Bearer "+enrollToken)
	_, err = authClient.RefreshToken(ctx, refreshReq)
	assertEnrollDenied("RefreshToken", err)

	verifyTotpWithEnroll := connect.NewRequest(&hubv1.VerifyTotpRequest{Code: "123456"})
	verifyTotpWithEnroll.Header().Set("Authorization", "Bearer "+enrollToken)
	_, err = mfaClient.VerifyTotp(ctx, verifyTotpWithEnroll)
	assertEnrollDenied("VerifyTotp", err)

	// 4. mfa_enroll 票据允许调用 GetMfaStatus -> BeginTotpEnroll -> ConfirmTotpEnroll。
	statusReq := connect.NewRequest(&hubv1.GetMfaStatusRequest{})
	statusReq.Header().Set("Authorization", "Bearer "+enrollToken)
	statusResp, err := mfaClient.GetMfaStatus(ctx, statusReq)
	if err != nil || statusResp.Msg.GetTotpEnabled() {
		t.Fatalf("GetMfaStatus with mfa_enroll failed: resp=%+v err=%v", statusResp, err)
	}

	beginReq := connect.NewRequest(&hubv1.BeginTotpEnrollRequest{})
	beginReq.Header().Set("Authorization", "Bearer "+enrollToken)
	beginResp, err := mfaClient.BeginTotpEnroll(ctx, beginReq)
	if err != nil || beginResp.Msg.GetSecretBase32() == "" {
		t.Fatalf("BeginTotpEnroll failed: resp=%+v err=%v", beginResp, err)
	}

	rawSecret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(beginResp.Msg.GetSecretBase32())
	code, _ := auth.GenerateTOTPCode(rawSecret, time.Now().UTC())

	confirmReq := connect.NewRequest(&hubv1.ConfirmTotpEnrollRequest{Code: code})
	confirmReq.Header().Set("Authorization", "Bearer "+enrollToken)
	confirmResp, err := mfaClient.ConfirmTotpEnroll(ctx, confirmReq)
	if err != nil {
		t.Fatalf("ConfirmTotpEnroll failed: %v", err)
	}
	if confirmResp.Msg.GetTokens().GetAccessToken() == "" || len(confirmResp.Msg.GetRecoveryCodes()) != auth.RecoveryCodeCount {
		t.Fatalf("unexpected ConfirmTotpEnroll response: %+v", confirmResp.Msg)
	}
	fullToken := confirmResp.Msg.GetTokens().GetAccessToken()
	recoveryCodes := confirmResp.Msg.GetRecoveryCodes()

	// 正式 full 令牌可正常访问 NodeDirectoryService，且强制模式下禁止关闭最后一个 TOTP。
	listNodesFull := connect.NewRequest(&hubv1.ListMyNodesRequest{})
	listNodesFull.Header().Set("Authorization", "Bearer "+fullToken)
	if _, err := nodeClient.ListMyNodes(ctx, listNodesFull); err != nil {
		t.Fatalf("full token ListMyNodes failed: %v", err)
	}

	disableReq := connect.NewRequest(&hubv1.DisableTotpRequest{CurrentPassword: "OwnerScopeSecret1!"})
	disableReq.Header().Set("Authorization", "Bearer "+fullToken)
	if _, err := mfaClient.DisableTotp(ctx, disableReq); connect.CodeOf(err) != connect.CodeFailedPrecondition {
		t.Fatalf("expected CodeFailedPrecondition when disabling last factor, got %v", err)
	}

	// 5. 再次登录进入 mfa_verify：同样硬隔离非白名单 RPC，测试 5 次失败作废，再用新票据走恢复码登录成功。
	login2, err := authClient.Login(ctx, connect.NewRequest(&hubv1.LoginRequest{
		Username: "admin",
		Password: "OwnerScopeSecret1!",
	}))
	if err != nil || login2.Msg.GetTokens() != nil || !login2.Msg.GetMfaRequired() {
		t.Fatalf("expected mfa_required login, got %+v err=%v", login2, err)
	}
	verifyToken := login2.Msg.GetMfaToken()

	assertVerifyDenied := func(name string, err error) {
		t.Helper()
		if connect.CodeOf(err) != connect.CodePermissionDenied {
			t.Fatalf("mfa_verify calling %s: expected CodePermissionDenied, got %v", name, err)
		}
	}
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"ListMyNodes", func() error {
			req := connect.NewRequest(&hubv1.ListMyNodesRequest{})
			req.Header().Set("Authorization", "Bearer "+verifyToken)
			_, err := nodeClient.ListMyNodes(ctx, req)
			return err
		}},
		{"CreateRelayToken", func() error {
			req := connect.NewRequest(&hubv1.CreateRelayTokenRequest{Label: "x"})
			req.Header().Set("Authorization", "Bearer "+verifyToken)
			_, err := tokenClient.CreateRelayToken(ctx, req)
			return err
		}},
		{"ChangePassword", func() error {
			req := connect.NewRequest(&hubv1.ChangePasswordRequest{CurrentPassword: "a", NewPassword: "NewPassword123!"})
			req.Header().Set("Authorization", "Bearer "+verifyToken)
			_, err := authClient.ChangePassword(ctx, req)
			return err
		}},
		{"RefreshToken", func() error {
			req := connect.NewRequest(&hubv1.RefreshTokenRequest{RefreshToken: "vhr_fake"})
			req.Header().Set("Authorization", "Bearer "+verifyToken)
			_, err := authClient.RefreshToken(ctx, req)
			return err
		}},
		{"BeginTotpEnroll", func() error {
			req := connect.NewRequest(&hubv1.BeginTotpEnrollRequest{})
			req.Header().Set("Authorization", "Bearer "+verifyToken)
			_, err := mfaClient.BeginTotpEnroll(ctx, req)
			return err
		}},
	} {
		assertVerifyDenied(tc.name, tc.call())
	}

	// 连续 5 次输错验证码作废 mfa_verify 票据。
	for i := 1; i <= 5; i++ {
		badReq := connect.NewRequest(&hubv1.VerifyTotpRequest{Code: "999999"})
		badReq.Header().Set("Authorization", "Bearer "+verifyToken)
		if _, err := mfaClient.VerifyTotp(ctx, badReq); connect.CodeOf(err) != connect.CodeUnauthenticated {
			t.Fatalf("bad totp attempt #%d expected CodeUnauthenticated, got %v", i, err)
		}
	}
	// 票据作废后，哪怕提交合法恢复码也必须返回 CodeUnauthenticated。
	afterInvalidReq := connect.NewRequest(&hubv1.VerifyRecoveryCodeRequest{Code: recoveryCodes[0]})
	afterInvalidReq.Header().Set("Authorization", "Bearer "+verifyToken)
	if _, err := mfaClient.VerifyRecoveryCode(ctx, afterInvalidReq); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("expected invalidated mfa_token rejected with CodeUnauthenticated, got %v", err)
	}

	// 重新登录获取新的 mfa_verify 票据，凭恢复码成功换取正式令牌。
	login3, err := authClient.Login(ctx, connect.NewRequest(&hubv1.LoginRequest{
		Username: "admin",
		Password: "OwnerScopeSecret1!",
	}))
	if err != nil {
		t.Fatalf("login3 failed: %v", err)
	}
	rcReq := connect.NewRequest(&hubv1.VerifyRecoveryCodeRequest{Code: recoveryCodes[0]})
	rcReq.Header().Set("Authorization", "Bearer "+login3.Msg.GetMfaToken())
	rcResp, err := mfaClient.VerifyRecoveryCode(ctx, rcReq)
	if err != nil || rcResp.Msg.GetTokens().GetAccessToken() == "" {
		t.Fatalf("VerifyRecoveryCode with fresh mfa_token failed: resp=%+v err=%v", rcResp, err)
	}
}

func TestOpenRegistrationMfaRequiredAndDualEnrollTicketDeniedRPC(t *testing.T) {
	env := newTransportTestEnv(t, func(cfg *config.Config) {
		cfg.Auth.RegistrationMode = contracts.RegistrationModeOpen
		cfg.Auth.MfaRequired = true
		cfg.Security.LoginRatePerMinute = 120
		cfg.Security.LoginBurst = 60
	})
	defer env.close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	authClient := hubv1connect.NewAuthServiceClient(env.httpSrv.Client(), env.httpSrv.URL)
	mfaClient := hubv1connect.NewMfaServiceClient(env.httpSrv.Client(), env.httpSrv.URL)

	// 1. P0.1：open + mfa_required=true 下 Register 严禁签发 AuthTokens 且 refresh_tokens 表 0 条记录。
	regResp, err := authClient.Register(ctx, connect.NewRequest(&hubv1.RegisterRequest{
		Username: "openmfauser",
		Password: "OpenMfaUserPass1!",
	}))
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	if regResp.Msg.GetTokens() != nil {
		t.Fatalf("expected nil Tokens from Register when mfa_required=true, got %+v", regResp.Msg.GetTokens())
	}
	rtCount, err := env.store.CountRefreshTokensByUser(ctx, "")
	if err != nil || rtCount != 0 {
		t.Fatalf("expected 0 refresh_tokens rows after Register, got count=%d err=%v", rtCount, err)
	}

	// 2. 连续两次 Login 获取两张 mfa_enroll 票，均必须返回 mfa_setup_required=true。
	login1, err := authClient.Login(ctx, connect.NewRequest(&hubv1.LoginRequest{
		Username: "openmfauser",
		Password: "OpenMfaUserPass1!",
	}))
	if err != nil || login1.Msg.GetTokens() != nil || !login1.Msg.GetMfaSetupRequired() || login1.Msg.GetMfaToken() == "" {
		t.Fatalf("login1 expected mfa_setup_required=true, got resp=%+v err=%v", login1, err)
	}
	login2, err := authClient.Login(ctx, connect.NewRequest(&hubv1.LoginRequest{
		Username: "openmfauser",
		Password: "OpenMfaUserPass1!",
	}))
	if err != nil || login2.Msg.GetTokens() != nil || !login2.Msg.GetMfaSetupRequired() || login2.Msg.GetMfaToken() == "" {
		t.Fatalf("login2 expected mfa_setup_required=true, got resp=%+v err=%v", login2, err)
	}
	enroll1 := login1.Msg.GetMfaToken()
	enroll2 := login2.Msg.GetMfaToken()

	// 3. P0.2：票 1 完成首个 TOTP 绑定后，票 2 尝试 ConfirmTotpEnroll 必返回 CodePermissionDenied。
	beginReq := connect.NewRequest(&hubv1.BeginTotpEnrollRequest{})
	beginReq.Header().Set("Authorization", "Bearer "+enroll1)
	beginResp, err := mfaClient.BeginTotpEnroll(ctx, beginReq)
	if err != nil {
		t.Fatalf("BeginTotpEnroll failed: %v", err)
	}
	rawSecret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(beginResp.Msg.GetSecretBase32())
	code, _ := auth.GenerateTOTPCode(rawSecret, time.Now().UTC())

	confirm1 := connect.NewRequest(&hubv1.ConfirmTotpEnrollRequest{Code: code})
	confirm1.Header().Set("Authorization", "Bearer "+enroll1)
	confirmResp1, err := mfaClient.ConfirmTotpEnroll(ctx, confirm1)
	if err != nil || confirmResp1.Msg.GetTokens().GetAccessToken() == "" {
		t.Fatalf("enroll1 ConfirmTotpEnroll failed: resp=%+v err=%v", confirmResp1, err)
	}

	confirm2 := connect.NewRequest(&hubv1.ConfirmTotpEnrollRequest{Code: code})
	confirm2.Header().Set("Authorization", "Bearer "+enroll2)
	if _, err := mfaClient.ConfirmTotpEnroll(ctx, confirm2); connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("enroll2 ConfirmTotpEnroll expected CodePermissionDenied, got %v", err)
	}
}

// ==============================
// CORS 精准放行与预检拦截测试
// ==============================

func TestCORSPreflightAllowAndDeny(t *testing.T) {
	// 1. 配置精确白名单：命中放行并回显关键 Connect 头，未命中返回 403 且零放行头。
	env := newTransportTestEnv(t, func(cfg *config.Config) {
		cfg.Security.CORSAllowedOrigins = []string{"https://app.example.com"}
	})
	defer env.close()

	reqAllow, _ := http.NewRequest(http.MethodOptions, env.httpSrv.URL+hubv1connect.AuthServiceGetServerPolicyProcedure, nil)
	reqAllow.Header.Set("Origin", "https://app.example.com")
	reqAllow.Header.Set("Access-Control-Request-Method", "POST")
	reqAllow.Header.Set("Access-Control-Request-Headers", "Authorization, Content-Type, Connect-Protocol-Version, Connect-Timeout-Ms")

	respAllow, err := env.httpSrv.Client().Do(reqAllow)
	if err != nil {
		t.Fatalf("allowed CORS OPTIONS failed: %v", err)
	}
	_ = respAllow.Body.Close()

	if respAllow.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 for allowed CORS preflight, got %d", respAllow.StatusCode)
	}
	if got := respAllow.Header.Get("Access-Control-Allow-Origin"); got != "https://app.example.com" {
		t.Fatalf("expected exact origin echo, got %q", got)
	}
	allowHeaders := respAllow.Header.Get("Access-Control-Allow-Headers")
	for _, h := range []string{"Authorization", "Content-Type", "Connect-Protocol-Version", "Connect-Timeout-Ms"} {
		if !strings.Contains(allowHeaders, h) {
			t.Fatalf("Access-Control-Allow-Headers missing %q: %q", h, allowHeaders)
		}
	}

	// 实际 POST 跨域请求也应带 Access-Control-Allow-Origin 与 Vary: Origin。
	reqPost, _ := http.NewRequest(http.MethodPost, env.httpSrv.URL+hubv1connect.AuthServiceGetServerPolicyProcedure, strings.NewReader("{}"))
	reqPost.Header.Set("Origin", "https://app.example.com")
	reqPost.Header.Set("Content-Type", "application/json")
	reqPost.Header.Set("Connect-Protocol-Version", "1")
	respPost, err := env.httpSrv.Client().Do(reqPost)
	if err != nil {
		t.Fatalf("allowed CORS POST failed: %v", err)
	}
	_ = respPost.Body.Close()
	if respPost.StatusCode != http.StatusOK || respPost.Header.Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Fatalf("expected 200 with CORS header on POST, got status=%d acao=%q", respPost.StatusCode, respPost.Header.Get("Access-Control-Allow-Origin"))
	}

	// 未在白名单内的 Origin 发送 OPTIONS 必须返回 403 且不含 Access-Control-Allow-Origin。
	reqDeny, _ := http.NewRequest(http.MethodOptions, env.httpSrv.URL+hubv1connect.AuthServiceGetServerPolicyProcedure, nil)
	reqDeny.Header.Set("Origin", "https://evil.example.com")
	reqDeny.Header.Set("Access-Control-Request-Method", "POST")
	respDeny, err := env.httpSrv.Client().Do(reqDeny)
	if err != nil {
		t.Fatalf("denied CORS OPTIONS failed: %v", err)
	}
	_ = respDeny.Body.Close()
	if respDeny.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed CORS preflight, got %d", respDeny.StatusCode)
	}
	if got := respDeny.Header.Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("disallowed origin must not receive Access-Control-Allow-Origin, got %q", got)
	}

	// 2. 默认空白名单拦截一切跨域预检。
	emptyEnv := newTransportTestEnv(t, nil)
	defer emptyEnv.close()

	reqEmpty, _ := http.NewRequest(http.MethodOptions, emptyEnv.httpSrv.URL+hubv1connect.AuthServiceGetServerPolicyProcedure, nil)
	reqEmpty.Header.Set("Origin", "https://app.example.com")
	respEmpty, err := emptyEnv.httpSrv.Client().Do(reqEmpty)
	if err != nil {
		t.Fatalf("empty CORS OPTIONS failed: %v", err)
	}
	_ = respEmpty.Body.Close()
	if respEmpty.StatusCode != http.StatusForbidden || respEmpty.Header.Get("Access-Control-Allow-Origin") != "" {
		t.Fatalf("expected 403 and no ACAO when cors_allowed_origins is empty, got status=%d acao=%q",
			respEmpty.StatusCode, respEmpty.Header.Get("Access-Control-Allow-Origin"))
	}
}
