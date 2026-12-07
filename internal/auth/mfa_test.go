package auth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/VerdorAI/VerdorHub/internal/config"
	"github.com/VerdorAI/VerdorHub/internal/contracts"
	"github.com/VerdorAI/VerdorHub/internal/storage"
)

// ==============================
// TOTP RFC 6238 标准向量、时钟容错与 AES-GCM 密文落盘测试
// ==============================

func TestTOTPRFC6238VectorsAndSkewAndAESGCMCipher(t *testing.T) {
	// RFC 6238 Appendix B SHA-1 标准测试种子（20 字节 ASCII "12345678901234567890"）。
	rfcSecret := []byte("12345678901234567890")
	vectors := []struct {
		unix int64
		want string
	}{
		{unix: 59, want: "287082"},
		{unix: 1111111109, want: "081804"},
		{unix: 1111111111, want: "050471"},
		{unix: 1234567890, want: "005924"},
		{unix: 2000000000, want: "279037"},
	}
	for _, tc := range vectors {
		got, _ := GenerateTOTPCode(rfcSecret, time.Unix(tc.unix, 0).UTC())
		if got != tc.want {
			t.Fatalf("RFC 6238 T=%d: got %s, want %s", tc.unix, got, tc.want)
		}
	}

	// ±1 步长时钟漂移容错，超过 ±1 步长必须拒绝。
	baseTime := time.Unix(1_700_000_010, 0).UTC()
	codePrev, stepPrev := GenerateTOTPCode(rfcSecret, baseTime.Add(-30*time.Second))
	codeNext, stepNext := GenerateTOTPCode(rfcSecret, baseTime.Add(30*time.Second))
	codeTooOld, _ := GenerateTOTPCode(rfcSecret, baseTime.Add(-60*time.Second))

	if matched, ok := VerifyTOTPCode(rfcSecret, codePrev, baseTime, TOTPSkewSteps); !ok || matched != stepPrev {
		t.Fatalf("expected -1 step tolerance to succeed: matched=%d ok=%v", matched, ok)
	}
	if matched, ok := VerifyTOTPCode(rfcSecret, codeNext, baseTime, TOTPSkewSteps); !ok || matched != stepNext {
		t.Fatalf("expected +1 step tolerance to succeed: matched=%d ok=%v", matched, ok)
	}
	if _, ok := VerifyTOTPCode(rfcSecret, codeTooOld, baseTime, TOTPSkewSteps); ok {
		t.Fatalf("expected -2 step code to be rejected")
	}

	// HKDF-SHA256 + AES-256-GCM 加解密与 AAD 账号绑定校验。
	cipher, err := NewTOTPCipher([]byte(strings.Repeat("m", 32)))
	if err != nil {
		t.Fatalf("NewTOTPCipher failed: %v", err)
	}
	ct, nonce, err := cipher.EncryptSecret("user-a", rfcSecret)
	if err != nil {
		t.Fatalf("EncryptSecret failed: %v", err)
	}
	if bytes.Contains(ct, rfcSecret) {
		t.Fatalf("ciphertext must not contain plaintext totp secret")
	}
	decrypted, err := cipher.DecryptSecret("user-a", ct, nonce)
	if err != nil || !bytes.Equal(decrypted, rfcSecret) {
		t.Fatalf("DecryptSecret failed: got=%x err=%v", decrypted, err)
	}
	// 跨账号移植（AAD 不匹配）必须解密失败。
	if _, err := cipher.DecryptSecret("user-b", ct, nonce); err == nil {
		t.Fatalf("expected DecryptSecret to fail when AAD userID mismatches")
	}
	// 篡改密文必须解密失败。
	tampered := append([]byte(nil), ct...)
	tampered[0] ^= 0xff
	if _, err := cipher.DecryptSecret("user-a", tampered, nonce); err == nil {
		t.Fatalf("expected DecryptSecret to fail on tampered ciphertext")
	}
}

// ==============================
// 强制 MFA 状态机、防重放、5 次作废与恢复码全流程测试
// ==============================

func TestMandatoryMFAEnrollReplayInvalidationAndRecoveryCodes(t *testing.T) {
	now := time.Date(2026, 12, 7, 10, 0, 5, 0, time.UTC)
	env := newMFATestEnv(t, true, config.WebAuthnConfig{}, func() time.Time { return now })
	defer env.close()

	ctx := context.Background()
	owner, err := env.svc.InitOwner(ctx, "admin", "StrongOwnerPass1!")
	if err != nil {
		t.Fatalf("InitOwner failed: %v", err)
	}

	// 1. GetServerPolicy 应反映 MFA_POLICY_REQUIRED 且 Passkey 未启用。
	policy, err := env.svc.GetServerPolicy(ctx)
	if err != nil {
		t.Fatalf("GetServerPolicy failed: %v", err)
	}
	if policy.MfaPolicy != contracts.MfaPolicyRequired || policy.PasskeyEnabled || policy.WebAuthnRPID != "" {
		t.Fatalf("unexpected server policy: %+v", policy)
	}

	// 2. 未绑定 MFA 登录必须进入 mfa_enroll 强制绑定态，绝不返回正式 tokens。
	loginRes, err := env.svc.Login(ctx, "admin", "StrongOwnerPass1!")
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	if loginRes.Tokens != nil || loginRes.MfaRequired || !loginRes.MfaSetupRequired || loginRes.MfaToken == "" {
		t.Fatalf("expected mfa_setup_required with nil tokens, got %+v", loginRes)
	}
	enrollClaims, err := env.signer.VerifyAccessToken(loginRes.MfaToken)
	if err != nil || enrollClaims.Scope != contracts.TokenScopeMfaEnroll {
		t.Fatalf("expected mfa_enroll scope token, claims=%+v err=%v", enrollClaims, err)
	}

	// 3. 启动 TOTP 绑定并核验数据库内仅存加密密文（不含明文种子/Base32）。
	enroll, err := env.svc.BeginTotpEnroll(ctx, owner.ID)
	if err != nil {
		t.Fatalf("BeginTotpEnroll failed: %v", err)
	}
	if enroll.SecretBase32 == "" || !strings.HasPrefix(enroll.OtpauthURI, "otpauth://totp/") {
		t.Fatalf("unexpected totp enrollment: %+v", enroll)
	}
	rawSecret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enroll.SecretBase32)
	if err != nil {
		t.Fatalf("decode base32 secret failed: %v", err)
	}

	storedFactor, err := env.store.GetTotpFactor(ctx, owner.ID)
	if err != nil {
		t.Fatalf("GetTotpFactor failed: %v", err)
	}
	if storedFactor.Enabled || bytes.Contains(storedFactor.SecretCiphertext, rawSecret) || bytes.Contains(storedFactor.SecretCiphertext, []byte(enroll.SecretBase32)) {
		t.Fatalf("stored TOTP factor must be disabled and encrypted at rest")
	}

	// 4. 提交正确 6 位码确认绑定：返回正式 tokens 与 10 组 XXXX-XXXX 恢复码（避开 0/O/1/I），同时原 mfa_enroll 票据立即作废。
	enrollCode, _ := GenerateTOTPCode(rawSecret, now)
	confirmRes, err := env.svc.ConfirmTotpEnroll(ctx, *enrollClaims, enrollCode)
	if err != nil {
		t.Fatalf("ConfirmTotpEnroll failed: %v", err)
	}
	if confirmRes.Tokens == nil || confirmRes.Tokens.AccessToken == "" || len(confirmRes.RecoveryCodes) != RecoveryCodeCount {
		t.Fatalf("unexpected ConfirmTotpEnroll result: %+v", confirmRes)
	}
	for _, rc := range confirmRes.RecoveryCodes {
		if len(rc) != 9 || rc[4] != '-' || strings.ContainsAny(rc, "0O1I") {
			t.Fatalf("invalid recovery code format: %q", rc)
		}
	}
	// 原 mfa_enroll 令牌已被一次性消费作废。
	if _, err := env.signer.VerifyAccessToken(loginRes.MfaToken); !errors.Is(err, contracts.ErrMfaTokenInvalidated) {
		t.Fatalf("expected mfa_enroll token invalidated after confirm, got %v", err)
	}

	// 5. 同 30s 周期内再次登录并重放刚才用过的动态码：必须被防重放机制拒绝！
	login2, err := env.svc.Login(ctx, "admin", "StrongOwnerPass1!")
	if err != nil || login2.Tokens != nil || !login2.MfaRequired || login2.MfaSetupRequired {
		t.Fatalf("expected mfa_verify login after enroll, got %+v err=%v", login2, err)
	}
	verifyClaims2, err := env.signer.VerifyAccessToken(login2.MfaToken)
	if err != nil || verifyClaims2.Scope != contracts.TokenScopeMfaVerify {
		t.Fatalf("expected mfa_verify scope, claims=%+v err=%v", verifyClaims2, err)
	}
	if _, err := env.svc.VerifyTotp(ctx, *verifyClaims2, enrollCode); !errors.Is(err, contracts.ErrMfaCodeInvalid) {
		t.Fatalf("expected same 30s TOTP replay rejected with ErrMfaCodeInvalid, got %v", err)
	}

	// 推进 30 秒进入下一时间步长，验证通过并获取正式令牌；再尝试二次消费同一 mfa_verify 票据必拒。
	now = now.Add(30 * time.Second)
	nextCode, _ := GenerateTOTPCode(rawSecret, now)
	pair2, err := env.svc.VerifyTotp(ctx, *verifyClaims2, nextCode)
	if err != nil || pair2.AccessToken == "" {
		t.Fatalf("VerifyTotp in next 30s window failed: %v", err)
	}
	if _, err := env.signer.VerifyAccessToken(login2.MfaToken); !errors.Is(err, contracts.ErrMfaTokenInvalidated) {
		t.Fatalf("expected mfa_verify token invalidated after single use, got %v", err)
	}

	// 6. 连续失败 5 次自动作废 mfa_token（防爆破）。
	login3, err := env.svc.Login(ctx, "admin", "StrongOwnerPass1!")
	if err != nil {
		t.Fatalf("login3 failed: %v", err)
	}
	verifyClaims3, err := env.signer.VerifyAccessToken(login3.MfaToken)
	if err != nil {
		t.Fatalf("verify login3 token failed: %v", err)
	}
	for i := 1; i <= 4; i++ {
		if _, err := env.svc.VerifyTotp(ctx, *verifyClaims3, "000000"); !errors.Is(err, contracts.ErrMfaCodeInvalid) {
			t.Fatalf("attempt #%d expected ErrMfaCodeInvalid, got %v", i, err)
		}
	}
	// 第 5 次失败自动作废。
	if _, err := env.svc.VerifyTotp(ctx, *verifyClaims3, "000000"); !errors.Is(err, contracts.ErrMfaTokenInvalidated) {
		t.Fatalf("5th failure expected ErrMfaTokenInvalidated, got %v", err)
	}
	// 此时票据已被作废，验签必须返回 ErrMfaTokenInvalidated。
	if _, err := env.signer.VerifyAccessToken(login3.MfaToken); !errors.Is(err, contracts.ErrMfaTokenInvalidated) {
		t.Fatalf("expected invalidated token rejected by VerifyAccessToken, got %v", err)
	}

	// 7. 恢复码一次性消费（兼容小写/无横线）与二次重放拒绝。
	login4, err := env.svc.Login(ctx, "admin", "StrongOwnerPass1!")
	if err != nil {
		t.Fatalf("login4 failed: %v", err)
	}
	verifyClaims4, _ := env.signer.VerifyAccessToken(login4.MfaToken)
	firstRecovery := confirmRes.RecoveryCodes[0]
	pair4, err := env.svc.VerifyRecoveryCode(ctx, *verifyClaims4, strings.ToLower(strings.ReplaceAll(firstRecovery, "-", "")))
	if err != nil || pair4.AccessToken == "" {
		t.Fatalf("VerifyRecoveryCode failed: %v", err)
	}

	login5, _ := env.svc.Login(ctx, "admin", "StrongOwnerPass1!")
	verifyClaims5, _ := env.signer.VerifyAccessToken(login5.MfaToken)
	if _, err := env.svc.VerifyRecoveryCode(ctx, *verifyClaims5, firstRecovery); !errors.Is(err, contracts.ErrMfaCodeInvalid) {
		t.Fatalf("expected replayed recovery code rejected, got %v", err)
	}
	statusAfterUse, _ := env.svc.GetMfaStatus(ctx, owner.ID)
	if statusAfterUse.RecoveryCodesRemaining != RecoveryCodeCount-1 {
		t.Fatalf("expected %d remaining recovery codes, got %d", RecoveryCodeCount-1, statusAfterUse.RecoveryCodesRemaining)
	}

	// 重新生成恢复码覆盖所有旧码。
	newCodes, err := env.svc.RegenerateRecoveryCodes(ctx, owner.ID, "StrongOwnerPass1!", "")
	if err != nil || len(newCodes) != RecoveryCodeCount {
		t.Fatalf("RegenerateRecoveryCodes failed: len=%d err=%v", len(newCodes), err)
	}
	// 旧的第 2 组恢复码必须立即失效。
	if _, err := env.svc.VerifyRecoveryCode(ctx, *verifyClaims5, confirmRes.RecoveryCodes[1]); !errors.Is(err, contracts.ErrMfaCodeInvalid) {
		t.Fatalf("expected old recovery code invalidated after regenerate, got %v", err)
	}

	// 8. mfa_required=true 时禁止关闭最后一个活跃因子（TOTP）。
	if err := env.svc.DisableTotp(ctx, owner.ID, "StrongOwnerPass1!", ""); !errors.Is(err, contracts.ErrLastMfaFactor) {
		t.Fatalf("expected ErrLastMfaFactor when disabling last factor under mfa_required=true, got %v", err)
	}
}

// ==============================
// 非强制 MFA 模式放行与解绑最后一个因子测试
// ==============================

func TestOptionalMFAModeDirectLoginAndUnbindLastFactor(t *testing.T) {
	now := time.Date(2026, 12, 7, 11, 0, 0, 0, time.UTC)
	env := newMFATestEnv(t, false, config.WebAuthnConfig{}, func() time.Time { return now })
	defer env.close()

	ctx := context.Background()
	owner, err := env.svc.InitOwner(ctx, "optuser", "OptionalPass123!")
	if err != nil {
		t.Fatalf("InitOwner failed: %v", err)
	}

	// 1. mfa_required=false 且未绑定 MFA：纯密码直接放行拿正式令牌。
	loginRes, err := env.svc.Login(ctx, "optuser", "OptionalPass123!")
	if err != nil || loginRes.Tokens == nil || loginRes.MfaRequired || loginRes.MfaSetupRequired {
		t.Fatalf("expected direct password login in optional MFA mode, got %+v err=%v", loginRes, err)
	}
	fullClaims, _ := env.signer.VerifyAccessToken(loginRes.Tokens.AccessToken)

	// 2. 用户自愿绑定 TOTP 后，下次登录仍需走 mfa_verify。
	enroll, err := env.svc.BeginTotpEnroll(ctx, owner.ID)
	if err != nil {
		t.Fatalf("BeginTotpEnroll failed: %v", err)
	}
	rawSecret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enroll.SecretBase32)
	code, _ := GenerateTOTPCode(rawSecret, now)
	confirmRes, err := env.svc.ConfirmTotpEnroll(ctx, *fullClaims, code)
	if err != nil || confirmRes.Tokens != nil || len(confirmRes.RecoveryCodes) != RecoveryCodeCount {
		t.Fatalf("expected full-session ConfirmTotpEnroll to return recovery codes without re-issuing tokens, got %+v err=%v", confirmRes, err)
	}

	loginWithMFA, err := env.svc.Login(ctx, "optuser", "OptionalPass123!")
	if err != nil || loginWithMFA.Tokens != nil || !loginWithMFA.MfaRequired {
		t.Fatalf("expected mfa_verify required once user voluntarily binds TOTP, got %+v err=%v", loginWithMFA, err)
	}

	// 3. mfa_required=false 时允许解绑最后一个因子，退回纯密码模式。
	if err := env.svc.DisableTotp(ctx, owner.ID, "OptionalPass123!", ""); err != nil {
		t.Fatalf("expected DisableTotp allowed in optional MFA mode, got %v", err)
	}
	loginBack, err := env.svc.Login(ctx, "optuser", "OptionalPass123!")
	if err != nil || loginBack.Tokens == nil || loginBack.MfaRequired || loginBack.MfaSetupRequired {
		t.Fatalf("expected direct password login after unbinding TOTP, got %+v err=%v", loginBack, err)
	}
}

// ==============================
// WebAuthn Passkey 配置开关、完整注册/登录验签与克隆检测测试
// ==============================

func TestPasskeyDisabledAndFullWebAuthnCeremony(t *testing.T) {
	ctx := context.Background()

	// 1. 未配置 rp_id 时 Passkey 明确不可用。
	disabledEnv := newMFATestEnv(t, true, config.WebAuthnConfig{}, time.Now)
	defer disabledEnv.close()
	ownerDisabled, _ := disabledEnv.svc.InitOwner(ctx, "nopk", "NoPasskeyPass1!")
	if _, err := disabledEnv.svc.BeginPasskeyRegister(ctx, ownerDisabled.ID, "Mac"); !errors.Is(err, contracts.ErrPasskeyUnavailable) {
		t.Fatalf("expected ErrPasskeyUnavailable when rp_id is empty, got %v", err)
	}

	// 2. 配置有效 RP ID 与 Origins，使用真实 ECDSA P-256 虚拟认证器走通全流程。
	const (
		rpID   = "hub.example.com"
		origin = "https://hub.example.com"
	)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	env := newMFATestEnv(t, true, config.WebAuthnConfig{
		RPID:      rpID,
		RPName:    "VerdorHub",
		RPOrigins: []string{origin},
	}, func() time.Time { return now })
	defer env.close()

	policy, _ := env.svc.GetServerPolicy(ctx)
	if !policy.PasskeyEnabled || policy.WebAuthnRPID != rpID {
		t.Fatalf("expected passkey enabled with rp_id=%s, got %+v", rpID, policy)
	}

	owner, err := env.svc.InitOwner(ctx, "pkowner", "PasskeyOwner123!")
	if err != nil {
		t.Fatalf("InitOwner failed: %v", err)
	}

	// 首次强制绑定流程使用 Passkey 完成注册并换取正式令牌 + 恢复码。
	login1, err := env.svc.Login(ctx, "pkowner", "PasskeyOwner123!")
	if err != nil || !login1.MfaSetupRequired {
		t.Fatalf("expected mfa_setup_required, got %+v err=%v", login1, err)
	}
	enrollClaims, _ := env.signer.VerifyAccessToken(login1.MfaToken)

	regChallenge, err := env.svc.BeginPasskeyRegister(ctx, owner.ID, "MacBook Touch ID")
	if err != nil {
		t.Fatalf("BeginPasskeyRegister failed: %v", err)
	}

	challengeB64 := extractWebAuthnChallenge(t, regChallenge.OptionsJSON)
	authKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key failed: %v", err)
	}
	credID := []byte("verdor-test-cred-01")
	attestationJSON := buildVirtualAttestationJSON(t, rpID, origin, challengeB64, credID, &authKey.PublicKey, 1)

	regRes, err := env.svc.FinishPasskeyRegister(ctx, *enrollClaims, regChallenge.ChallengeID, "MacBook Touch ID", attestationJSON)
	if err != nil {
		t.Fatalf("FinishPasskeyRegister failed: %v", err)
	}
	if regRes.Passkey.ID == "" || regRes.Passkey.Label != "MacBook Touch ID" || regRes.Tokens == nil || len(regRes.RecoveryCodes) != RecoveryCodeCount {
		t.Fatalf("unexpected FinishPasskeyRegister result: %+v", regRes)
	}

	// 重放同一 challenge_id 必须返回 ErrMfaChallengeExpired（一次性消费）。
	fullClaims, _ := env.signer.VerifyAccessToken(regRes.Tokens.AccessToken)
	if _, err := env.svc.FinishPasskeyRegister(ctx, *fullClaims, regChallenge.ChallengeID, "Replay", attestationJSON); !errors.Is(err, contracts.ErrMfaChallengeExpired) {
		t.Fatalf("expected ErrMfaChallengeExpired on replayed challenge_id, got %v", err)
	}

	// 强制 MFA 模式下仅剩 1 把 Passkey 且无 TOTP，禁止删除。
	if err := env.svc.DeletePasskey(ctx, owner.ID, regRes.Passkey.ID); !errors.Is(err, contracts.ErrLastMfaFactor) {
		t.Fatalf("expected ErrLastMfaFactor when deleting only passkey, got %v", err)
	}

	// 3. 登录二步验证使用 Passkey（Origin 篡改拒绝 + 合法递增 SignCount 放行 + SignCount 倒退克隆检测拒绝）。
	login2, err := env.svc.Login(ctx, "pkowner", "PasskeyOwner123!")
	if err != nil || !login2.MfaRequired {
		t.Fatalf("expected mfa_verify login after passkey enroll, got %+v err=%v", login2, err)
	}
	verifyClaims2, _ := env.signer.VerifyAccessToken(login2.MfaToken)

	// Origin 篡改必须拒绝。
	badCh, err := env.svc.BeginPasskeyLogin(ctx, *verifyClaims2)
	if err != nil {
		t.Fatalf("BeginPasskeyLogin (bad origin) failed: %v", err)
	}
	badAssertion := buildVirtualAssertionJSON(t, rpID, "https://evil.example.com", extractWebAuthnChallenge(t, badCh.OptionsJSON), credID, authKey, 2)
	if _, err := env.svc.FinishPasskeyLogin(ctx, *verifyClaims2, badCh.ChallengeID, badAssertion); !errors.Is(err, contracts.ErrMfaCodeInvalid) {
		t.Fatalf("expected ErrMfaCodeInvalid for mismatched origin, got %v", err)
	}

	// 合法 Origin + SignCount 递增（1 -> 2）验证通过并持久化 SignCount=2。
	okCh, err := env.svc.BeginPasskeyLogin(ctx, *verifyClaims2)
	if err != nil {
		t.Fatalf("BeginPasskeyLogin failed: %v", err)
	}
	okAssertion := buildVirtualAssertionJSON(t, rpID, origin, extractWebAuthnChallenge(t, okCh.OptionsJSON), credID, authKey, 2)
	pair, err := env.svc.FinishPasskeyLogin(ctx, *verifyClaims2, okCh.ChallengeID, okAssertion)
	if err != nil || pair.AccessToken == "" {
		t.Fatalf("FinishPasskeyLogin failed: %v", err)
	}

	storedPKs, _ := env.store.ListPasskeysByUser(ctx, owner.ID)
	if len(storedPKs) != 1 || storedPKs[0].SignCount != 2 || storedPKs[0].LastUsedAtMs == 0 {
		t.Fatalf("expected persisted sign_count=2 and last_used_at>0, got %+v", storedPKs)
	}

	// SignCount 倒退/停滞（2 -> 1）触发克隆检测拒绝。
	login3, _ := env.svc.Login(ctx, "pkowner", "PasskeyOwner123!")
	verifyClaims3, _ := env.signer.VerifyAccessToken(login3.MfaToken)
	cloneCh, _ := env.svc.BeginPasskeyLogin(ctx, *verifyClaims3)
	cloneAssertion := buildVirtualAssertionJSON(t, rpID, origin, extractWebAuthnChallenge(t, cloneCh.OptionsJSON), credID, authKey, 1)
	if _, err := env.svc.FinishPasskeyLogin(ctx, *verifyClaims3, cloneCh.ChallengeID, cloneAssertion); !errors.Is(err, contracts.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on sign_count clone warning, got %v", err)
	}
}

// ==============================
// 对抗审查回归测试：P0.2 / P1.1 / P1.2 / P1.3 / P1.4
// ==============================

func TestP02DualMfaEnrollTicketsCannotAddSecondFactorOrMintSession(t *testing.T) {
	const (
		rpID   = "hub.example.com"
		origin = "https://hub.example.com"
	)
	now := time.Date(2026, 12, 7, 13, 0, 0, 0, time.UTC)
	waCfg := config.WebAuthnConfig{
		RPID:      rpID,
		RPName:    "VerdorHub",
		RPOrigins: []string{origin},
	}

	t.Run("first_totp_blocks_second_enroll_totp_and_passkey", func(t *testing.T) {
		env := newMFATestEnv(t, true, waCfg, func() time.Time { return now })
		defer env.close()

		ctx := context.Background()
		owner, err := env.svc.InitOwner(ctx, "dual1", "DualTicketPass1!")
		if err != nil {
			t.Fatalf("InitOwner failed: %v", err)
		}

		// 获取两张 mfa_enroll 票。
		l1, err := env.svc.Login(ctx, "dual1", "DualTicketPass1!")
		if err != nil || !l1.MfaSetupRequired {
			t.Fatalf("login1 failed: res=%+v err=%v", l1, err)
		}
		l2, err := env.svc.Login(ctx, "dual1", "DualTicketPass1!")
		if err != nil || !l2.MfaSetupRequired {
			t.Fatalf("login2 failed: res=%+v err=%v", l2, err)
		}
		claims1, _ := env.signer.VerifyAccessToken(l1.MfaToken)
		claims2, _ := env.signer.VerifyAccessToken(l2.MfaToken)

		// 票 1 完成 TOTP 绑定。
		enroll, err := env.svc.BeginTotpEnroll(ctx, owner.ID)
		if err != nil {
			t.Fatalf("BeginTotpEnroll failed: %v", err)
		}
		rawSecret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enroll.SecretBase32)
		code, _ := GenerateTOTPCode(rawSecret, now)
		res1, err := env.svc.ConfirmTotpEnroll(ctx, *claims1, code)
		if err != nil || res1.Tokens == nil {
			t.Fatalf("ticket1 ConfirmTotpEnroll failed: res=%+v err=%v", res1, err)
		}

		// 票 2 尝试再次 ConfirmTotpEnroll：必返回 ErrForbidden（PERMISSION_DENIED）且不签发令牌。
		res2Totp, err := env.svc.ConfirmTotpEnroll(ctx, *claims2, code)
		if !errors.Is(err, contracts.ErrForbidden) || res2Totp.Tokens != nil {
			t.Fatalf("ticket2 ConfirmTotpEnroll expected ErrForbidden & nil tokens, got res=%+v err=%v", res2Totp, err)
		}

		// 票 2 尝试追加 Passkey：必返回 ErrForbidden 且库内 Passkey 数量保持 0。
		pkCh, err := env.svc.BeginPasskeyRegister(ctx, owner.ID, "Sneaky Passkey")
		if err != nil {
			t.Fatalf("BeginPasskeyRegister failed: %v", err)
		}
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		att := buildVirtualAttestationJSON(t, rpID, origin, extractWebAuthnChallenge(t, pkCh.OptionsJSON), []byte("sneaky-cred-1"), &key.PublicKey, 1)
		res2PK, err := env.svc.FinishPasskeyRegister(ctx, *claims2, pkCh.ChallengeID, "Sneaky Passkey", att)
		if !errors.Is(err, contracts.ErrForbidden) || res2PK.Tokens != nil {
			t.Fatalf("ticket2 FinishPasskeyRegister expected ErrForbidden & nil tokens, got res=%+v err=%v", res2PK, err)
		}
		pks, err := env.store.ListPasskeysByUser(ctx, owner.ID)
		if err != nil || len(pks) != 0 {
			t.Fatalf("expected 0 passkeys after rejected enroll ticket2, got %d err=%v", len(pks), err)
		}
	})

	t.Run("first_passkey_blocks_second_enroll_passkey_and_totp", func(t *testing.T) {
		env := newMFATestEnv(t, true, waCfg, func() time.Time { return now })
		defer env.close()

		ctx := context.Background()
		owner, err := env.svc.InitOwner(ctx, "dual2", "DualTicketPass2!")
		if err != nil {
			t.Fatalf("InitOwner failed: %v", err)
		}

		l1, _ := env.svc.Login(ctx, "dual2", "DualTicketPass2!")
		l2, _ := env.svc.Login(ctx, "dual2", "DualTicketPass2!")
		claims1, _ := env.signer.VerifyAccessToken(l1.MfaToken)
		claims2, _ := env.signer.VerifyAccessToken(l2.MfaToken)

		// 票 1 完成首个 Passkey 绑定。
		ch1, _ := env.svc.BeginPasskeyRegister(ctx, owner.ID, "Primary Key")
		key1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		att1 := buildVirtualAttestationJSON(t, rpID, origin, extractWebAuthnChallenge(t, ch1.OptionsJSON), []byte("primary-cred-1"), &key1.PublicKey, 1)
		res1, err := env.svc.FinishPasskeyRegister(ctx, *claims1, ch1.ChallengeID, "Primary Key", att1)
		if err != nil || res1.Tokens == nil {
			t.Fatalf("ticket1 FinishPasskeyRegister failed: res=%+v err=%v", res1, err)
		}

		// 票 2 尝试追加第二把 Passkey：必返回 ErrForbidden 且 Passkey 数量保持 1。
		ch2, _ := env.svc.BeginPasskeyRegister(ctx, owner.ID, "Second Key")
		key2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		att2 := buildVirtualAttestationJSON(t, rpID, origin, extractWebAuthnChallenge(t, ch2.OptionsJSON), []byte("second-cred-2"), &key2.PublicKey, 1)
		res2PK, err := env.svc.FinishPasskeyRegister(ctx, *claims2, ch2.ChallengeID, "Second Key", att2)
		if !errors.Is(err, contracts.ErrForbidden) || res2PK.Tokens != nil {
			t.Fatalf("ticket2 FinishPasskeyRegister expected ErrForbidden & nil tokens, got res=%+v err=%v", res2PK, err)
		}

		// 票 2 尝试追加 TOTP：必返回 ErrForbidden 且 TOTP 保持未启用。
		enroll, _ := env.svc.BeginTotpEnroll(ctx, owner.ID)
		rawSecret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enroll.SecretBase32)
		code, _ := GenerateTOTPCode(rawSecret, now)
		res2Totp, err := env.svc.ConfirmTotpEnroll(ctx, *claims2, code)
		if !errors.Is(err, contracts.ErrForbidden) || res2Totp.Tokens != nil {
			t.Fatalf("ticket2 ConfirmTotpEnroll expected ErrForbidden & nil tokens, got res=%+v err=%v", res2Totp, err)
		}

		pks, _ := env.store.ListPasskeysByUser(ctx, owner.ID)
		totpFactor, _ := env.store.GetTotpFactor(ctx, owner.ID)
		if len(pks) != 1 || (totpFactor != nil && totpFactor.Enabled) {
			t.Fatalf("expected exactly 1 passkey and disabled totp, got pks=%d totp=%+v", len(pks), totpFactor)
		}
	})

	t.Run("concurrent_dual_enroll_tickets_totp_vs_passkey_only_one_wins", func(t *testing.T) {
		env := newMFATestEnv(t, true, waCfg, func() time.Time { return now })
		defer env.close()

		ctx := context.Background()
		owner, err := env.svc.InitOwner(ctx, "dualrace", "DualRacePass123!")
		if err != nil {
			t.Fatalf("InitOwner failed: %v", err)
		}

		l1, _ := env.svc.Login(ctx, "dualrace", "DualRacePass123!")
		l2, _ := env.svc.Login(ctx, "dualrace", "DualRacePass123!")
		claims1, _ := env.signer.VerifyAccessToken(l1.MfaToken)
		claims2, _ := env.signer.VerifyAccessToken(l2.MfaToken)

		// 预先各自完成 Begin 阶段。
		enroll, err := env.svc.BeginTotpEnroll(ctx, owner.ID)
		if err != nil {
			t.Fatalf("BeginTotpEnroll failed: %v", err)
		}
		rawSecret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enroll.SecretBase32)
		code, _ := GenerateTOTPCode(rawSecret, now)

		pkCh, err := env.svc.BeginPasskeyRegister(ctx, owner.ID, "Race Key")
		if err != nil {
			t.Fatalf("BeginPasskeyRegister failed: %v", err)
		}
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		att := buildVirtualAttestationJSON(t, rpID, origin, extractWebAuthnChallenge(t, pkCh.OptionsJSON), []byte("race-cred-1"), &key.PublicKey, 1)

		startCh := make(chan struct{})
		var (
			wg        sync.WaitGroup
			wins      atomic.Int32
			forbidden atomic.Int32
			errCh     = make(chan error, 2)
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-startCh
			res, err := env.svc.ConfirmTotpEnroll(ctx, *claims1, code)
			switch {
			case err == nil && res.Tokens != nil:
				wins.Add(1)
			case errors.Is(err, contracts.ErrForbidden):
				forbidden.Add(1)
			default:
				errCh <- fmt.Errorf("totp goroutine unexpected result: res=%+v err=%v", res, err)
			}
		}()
		go func() {
			defer wg.Done()
			<-startCh
			res, err := env.svc.FinishPasskeyRegister(ctx, *claims2, pkCh.ChallengeID, "Race Key", att)
			switch {
			case err == nil && res.Tokens != nil:
				wins.Add(1)
			case errors.Is(err, contracts.ErrForbidden):
				forbidden.Add(1)
			default:
				errCh <- fmt.Errorf("passkey goroutine unexpected result: res=%+v err=%v", res, err)
			}
		}()
		close(startCh)
		wg.Wait()
		close(errCh)

		for err := range errCh {
			t.Fatal(err)
		}
		if wins.Load() != 1 || forbidden.Load() != 1 {
			t.Fatalf("expected 1 winner and 1 forbidden, got wins=%d forbidden=%d", wins.Load(), forbidden.Load())
		}

		status, err := env.svc.GetMfaStatus(ctx, owner.ID)
		if err != nil {
			t.Fatalf("GetMfaStatus failed: %v", err)
		}
		activeCount := len(status.Passkeys)
		if status.TotpEnabled {
			activeCount++
		}
		if activeCount != 1 {
			t.Fatalf("expected exactly 1 active MFA factor after concurrent dual enroll, got %d (status=%+v)", activeCount, status)
		}
	})
}

func TestP11MfaTokenConcurrentSingleConsumeAndRetentionUntilExpiry(t *testing.T) {
	now := time.Date(2026, 12, 7, 14, 0, 0, 0, time.UTC)
	var nowMu sync.RWMutex
	nowFn := func() time.Time {
		nowMu.RLock()
		defer nowMu.RUnlock()
		return now
	}
	env := newMFATestEnv(t, true, config.WebAuthnConfig{}, nowFn)
	defer env.close()

	ctx := context.Background()
	owner, err := env.svc.InitOwner(ctx, "raceuser", "RaceUserPass123!")
	if err != nil {
		t.Fatalf("InitOwner failed: %v", err)
	}

	// 完成首次 TOTP 绑定并获取 10 组恢复码。
	l0, _ := env.svc.Login(ctx, "raceuser", "RaceUserPass123!")
	enrollClaims, _ := env.signer.VerifyAccessToken(l0.MfaToken)
	enroll, _ := env.svc.BeginTotpEnroll(ctx, owner.ID)
	rawSecret, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enroll.SecretBase32)
	code0, _ := GenerateTOTPCode(rawSecret, nowFn())
	confirmRes, err := env.svc.ConfirmTotpEnroll(ctx, *enrollClaims, code0)
	if err != nil || len(confirmRes.RecoveryCodes) < 8 {
		t.Fatalf("ConfirmTotpEnroll failed: err=%v codes=%d", err, len(confirmRes.RecoveryCodes))
	}

	// 1. 同一张 mfa_verify 票并发 8 协程各持不同合法恢复码竞态调用 VerifyRecoveryCode：至多（且恰好）仅 1 次成功签发！
	loginVerify, err := env.svc.Login(ctx, "raceuser", "RaceUserPass123!")
	if err != nil || !loginVerify.MfaRequired {
		t.Fatalf("Login failed: res=%+v err=%v", loginVerify, err)
	}
	verifyClaims, err := env.signer.VerifyAccessToken(loginVerify.MfaToken)
	if err != nil {
		t.Fatalf("VerifyAccessToken failed: %v", err)
	}

	const contenders = 8
	startCh := make(chan struct{})
	var (
		wg          sync.WaitGroup
		succeeded   atomic.Int32
		invalidated atomic.Int32
		errCh       = make(chan error, contenders)
	)
	for i := 0; i < contenders; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-startCh
			pair, err := env.svc.VerifyRecoveryCode(ctx, *verifyClaims, confirmRes.RecoveryCodes[idx])
			switch {
			case err == nil && pair.AccessToken != "":
				succeeded.Add(1)
			case errors.Is(err, contracts.ErrMfaTokenInvalidated):
				invalidated.Add(1)
			default:
				errCh <- fmt.Errorf("contender #%d unexpected error: %v", idx, err)
			}
		}(i)
	}
	close(startCh)
	wg.Wait()
	close(errCh)

	for err := range errCh {
		t.Fatal(err)
	}
	if succeeded.Load() != 1 || invalidated.Load() != contenders-1 {
		t.Fatalf("expected exactly 1 success and %d invalidated, got success=%d invalidated=%d",
			contenders-1, succeeded.Load(), invalidated.Load())
	}

	// 2. 容量压力下绝不提前驱逐未过期的作废/已消费 JTI，仅在 now > expiresAt 后才清理。
	expMs := nowFn().Add(5 * time.Minute).UnixMilli()
	victimTok, victimExpMs, err := env.signer.SignScopedToken(owner, contracts.TokenScopeMfaVerify, 5*time.Minute)
	if err != nil {
		t.Fatalf("SignScopedToken failed: %v", err)
	}
	victimClaims, err := env.signer.VerifyAccessToken(victimTok)
	if err != nil {
		t.Fatalf("VerifyAccessToken victim failed: %v", err)
	}
	if !env.signer.TryConsumeMfaToken(victimClaims.TokenID, victimExpMs) {
		t.Fatalf("first TryConsumeMfaToken on victim should succeed")
	}
	if env.signer.TryConsumeMfaToken(victimClaims.TokenID, victimExpMs) {
		t.Fatalf("second TryConsumeMfaToken on victim must fail")
	}

	// 灌入超过 maxTrackedTokenStates（16384）个未过期噪声 JTI 触发 GC。
	for i := 0; i < maxTrackedTokenStates+64; i++ {
		env.signer.RecordMfaFailure(fmt.Sprintf("noise-jti-%d", i), expMs)
	}
	// 未过期前 victim 必须仍保持作废状态，绝不被驱逐复活。
	if _, err := env.signer.VerifyAccessToken(victimTok); !errors.Is(err, contracts.ErrMfaTokenInvalidated) {
		t.Fatalf("expected victim JTI retained as invalidated before expiry under GC load, got %v", err)
	}
	if env.signer.TryConsumeMfaToken(victimClaims.TokenID, victimExpMs) {
		t.Fatalf("victim JTI must not become consumable again before expiry")
	}

	// 推进时钟 6 分钟（超过 5 分钟 TTL 的 victim 与 noise-jti，但未超过 10 分钟 TTL 的 enrollClaims）：
	// 已过期的 5 分钟条目应全部回收，未过期的 10 分钟 enrollClaims 仍须保留。
	nowMu.Lock()
	now = now.Add(6 * time.Minute)
	nowMu.Unlock()
	env.signer.RecordMfaFailure("trigger-gc-after-5m", nowFn().Add(5*time.Minute).UnixMilli())

	env.signer.mu.Lock()
	_, victimStillPresent := env.signer.states[victimClaims.TokenID]
	_, enrollStillPresent := env.signer.states[enrollClaims.TokenID]
	remainingAfter6m := len(env.signer.states)
	env.signer.mu.Unlock()
	if victimStillPresent {
		t.Fatalf("expected expired victim JTI evicted after now > expiresAt")
	}
	if !enrollStillPresent {
		t.Fatalf("expected unexpired 10m enrollClaims JTI retained at +6m")
	}
	if remainingAfter6m != 2 {
		t.Fatalf("expected 2 entries remaining at +6m (enrollClaims + trigger), got %d", remainingAfter6m)
	}

	// 再推进 6 分钟（累计 +12 分钟 > 10 分钟 TTL），所有历史条目均应被回收。
	nowMu.Lock()
	now = now.Add(6 * time.Minute)
	nowMu.Unlock()
	env.signer.RecordMfaFailure("trigger-gc-after-12m", nowFn().Add(5*time.Minute).UnixMilli())

	env.signer.mu.Lock()
	remainingAfter12m := len(env.signer.states)
	env.signer.mu.Unlock()
	if remainingAfter12m != 1 {
		t.Fatalf("expected only fresh trigger entry remaining after all prior JTIs expired, got %d", remainingAfter12m)
	}
}

func TestP12TotpConfirmRejectsStalePendingSecretAfterRebegin(t *testing.T) {
	now := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)
	env := newMFATestEnv(t, true, config.WebAuthnConfig{}, func() time.Time { return now })
	defer env.close()

	ctx := context.Background()
	owner, err := env.svc.InitOwner(ctx, "totprace", "TotpRacePass123!")
	if err != nil {
		t.Fatalf("InitOwner failed: %v", err)
	}
	loginRes, _ := env.svc.Login(ctx, "totprace", "TotpRacePass123!")
	enrollClaims, _ := env.signer.VerifyAccessToken(loginRes.MfaToken)

	// 第一次 BeginTotpEnroll 生成旧 pending 种子 A。
	enrollA, err := env.svc.BeginTotpEnroll(ctx, owner.ID)
	if err != nil {
		t.Fatalf("first BeginTotpEnroll failed: %v", err)
	}
	factorA, err := env.store.GetTotpFactor(ctx, owner.ID)
	if err != nil {
		t.Fatalf("GetTotpFactor(A) failed: %v", err)
	}
	secretA, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enrollA.SecretBase32)
	codeA, stepA := GenerateTOTPCode(secretA, now)

	// 第二次 BeginTotpEnroll 覆盖为新 pending 种子 B（带新随机 secret_nonce）。
	enrollB, err := env.svc.BeginTotpEnroll(ctx, owner.ID)
	if err != nil {
		t.Fatalf("second BeginTotpEnroll failed: %v", err)
	}
	factorB, err := env.store.GetTotpFactor(ctx, owner.ID)
	if err != nil {
		t.Fatalf("GetTotpFactor(B) failed: %v", err)
	}
	if bytes.Equal(factorA.SecretNonce, factorB.SecretNonce) {
		t.Fatalf("expected distinct secret_nonce after re-begin")
	}

	// 1. 直接用旧验证码 codeA 调用 ConfirmTotpEnroll 必须失败且不启用 TOTP。
	if _, err := env.svc.ConfirmTotpEnroll(ctx, *enrollClaims, codeA); !errors.Is(err, contracts.ErrMfaCodeInvalid) {
		t.Fatalf("expected ErrMfaCodeInvalid when confirming stale codeA against replaced pending secret, got %v", err)
	}
	// 2. 模拟并发竞态（验证前读到了旧 pending A，验证通过写库时已被 B 替换）：旧 secret_nonce 启用必被原子 SQL 拒绝！
	if err := env.store.EnableTotpFactor(ctx, owner.ID, factorA.SecretNonce, now.UnixMilli(), stepA, true); !errors.Is(err, contracts.ErrFailedPrecondition) {
		t.Fatalf("expected ErrFailedPrecondition when enabling with stale secret_nonce, got %v", err)
	}
	afterCheck, err := env.store.GetTotpFactor(ctx, owner.ID)
	if err != nil || afterCheck.Enabled {
		t.Fatalf("expected TOTP to remain pending/disabled, got %+v err=%v", afterCheck, err)
	}

	// 3. 使用新种子 B 的验证码确认可正常成功。
	secretB, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enrollB.SecretBase32)
	codeB, _ := GenerateTOTPCode(secretB, now)
	confirmRes, err := env.svc.ConfirmTotpEnroll(ctx, *enrollClaims, codeB)
	if err != nil || confirmRes.Tokens == nil {
		t.Fatalf("ConfirmTotpEnroll with new secretB failed: res=%+v err=%v", confirmRes, err)
	}
}

func TestP13OptionalMfaUnbindLastFactorClearsRecoveryCodesAndConcurrentDeleteGuard(t *testing.T) {
	const (
		rpID   = "hub.example.com"
		origin = "https://hub.example.com"
	)
	now := time.Date(2026, 12, 7, 16, 0, 0, 0, time.UTC)
	waCfg := config.WebAuthnConfig{
		RPID:      rpID,
		RPName:    "VerdorHub",
		RPOrigins: []string{origin},
	}

	t.Run("optional_mode_clears_recovery_codes_on_last_factor_and_reissues_10_on_reenroll", func(t *testing.T) {
		env := newMFATestEnv(t, false, waCfg, func() time.Time { return now })
		defer env.close()

		ctx := context.Background()
		owner, err := env.svc.InitOwner(ctx, "optclean", "OptCleanPass123!")
		if err != nil {
			t.Fatalf("InitOwner failed: %v", err)
		}
		loginRes, _ := env.svc.Login(ctx, "optclean", "OptCleanPass123!")
		fullClaims, _ := env.signer.VerifyAccessToken(loginRes.Tokens.AccessToken)

		// 1. 首次绑定 TOTP -> 签发首批 10 组恢复码。
		enroll1, _ := env.svc.BeginTotpEnroll(ctx, owner.ID)
		sec1, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enroll1.SecretBase32)
		code1, _ := GenerateTOTPCode(sec1, now)
		confirm1, err := env.svc.ConfirmTotpEnroll(ctx, *fullClaims, code1)
		if err != nil || len(confirm1.RecoveryCodes) != RecoveryCodeCount {
			t.Fatalf("first ConfirmTotpEnroll failed: codes=%d err=%v", len(confirm1.RecoveryCodes), err)
		}
		firstBatch := make(map[string]struct{}, len(confirm1.RecoveryCodes))
		for _, c := range confirm1.RecoveryCodes {
			firstBatch[c] = struct{}{}
		}

		// 2. 可选模式下解绑最后一个因子（TOTP）：历史恢复码必须在同一事务内清空归 0！
		if err := env.svc.DisableTotp(ctx, owner.ID, "OptCleanPass123!", ""); err != nil {
			t.Fatalf("DisableTotp failed: %v", err)
		}
		remaining, err := env.store.CountUnusedRecoveryCodes(ctx, owner.ID)
		if err != nil || remaining != 0 {
			t.Fatalf("expected 0 recovery codes after unbinding last factor, got %d err=%v", remaining, err)
		}
		status, err := env.svc.GetMfaStatus(ctx, owner.ID)
		if err != nil || status.RecoveryCodesRemaining != 0 || status.TotpEnabled {
			t.Fatalf("unexpected MFA status after unbinding last factor: %+v err=%v", status, err)
		}

		// 3. 重新绑定 TOTP：必须重新签发全新 10 组恢复码！
		enroll2, _ := env.svc.BeginTotpEnroll(ctx, owner.ID)
		sec2, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enroll2.SecretBase32)
		code2, _ := GenerateTOTPCode(sec2, now.Add(30*time.Second))
		confirm2, err := env.svc.ConfirmTotpEnroll(ctx, *fullClaims, code2)
		if err != nil || len(confirm2.RecoveryCodes) != RecoveryCodeCount {
			t.Fatalf("re-enroll ConfirmTotpEnroll expected 10 new recovery codes, got len=%d err=%v", len(confirm2.RecoveryCodes), err)
		}
		sameCount := 0
		for _, c := range confirm2.RecoveryCodes {
			if _, dup := firstBatch[c]; dup {
				sameCount++
			}
		}
		if sameCount == RecoveryCodeCount {
			t.Fatalf("re-issued recovery codes should be freshly generated")
		}

		// 4. 同样验证可选模式下仅剩 1 把 Passkey 被 DeletePasskey 删除时清空恢复码。
		pkCh, _ := env.svc.BeginPasskeyRegister(ctx, owner.ID, "Opt Key")
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		att := buildVirtualAttestationJSON(t, rpID, origin, extractWebAuthnChallenge(t, pkCh.OptionsJSON), []byte("opt-pk-cred"), &key.PublicKey, 1)
		pkRes, err := env.svc.FinishPasskeyRegister(ctx, *fullClaims, pkCh.ChallengeID, "Opt Key", att)
		if err != nil {
			t.Fatalf("FinishPasskeyRegister failed: %v", err)
		}
		// 删除 TOTP 时因还有 Passkey，恢复码不应被清空。
		if err := env.svc.DisableTotp(ctx, owner.ID, "OptCleanPass123!", ""); err != nil {
			t.Fatalf("DisableTotp with remaining passkey failed: %v", err)
		}
		if cnt, _ := env.store.CountUnusedRecoveryCodes(ctx, owner.ID); cnt != RecoveryCodeCount {
			t.Fatalf("recovery codes should remain while passkey is still active, got %d", cnt)
		}
		// 删除最后一把 Passkey 后恢复码必须归 0。
		if err := env.svc.DeletePasskey(ctx, owner.ID, pkRes.Passkey.ID); err != nil {
			t.Fatalf("DeletePasskey(last) failed: %v", err)
		}
		if cnt, _ := env.store.CountUnusedRecoveryCodes(ctx, owner.ID); cnt != 0 {
			t.Fatalf("expected 0 recovery codes after deleting last passkey, got %d", cnt)
		}
	})

	t.Run("mandatory_mode_concurrent_disable_totp_and_delete_passkey_keeps_last_factor", func(t *testing.T) {
		env := newMFATestEnv(t, true, waCfg, func() time.Time { return now })
		defer env.close()

		ctx := context.Background()
		owner, err := env.svc.InitOwner(ctx, "delrace", "DelRacePass123!")
		if err != nil {
			t.Fatalf("InitOwner failed: %v", err)
		}
		l1, _ := env.svc.Login(ctx, "delrace", "DelRacePass123!")
		enrollClaims, _ := env.signer.VerifyAccessToken(l1.MfaToken)

		// 绑定 TOTP（拿到 full 令牌），再追加 1 把 Passkey。
		enroll, _ := env.svc.BeginTotpEnroll(ctx, owner.ID)
		sec, _ := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(enroll.SecretBase32)
		code, _ := GenerateTOTPCode(sec, now)
		confirmRes, err := env.svc.ConfirmTotpEnroll(ctx, *enrollClaims, code)
		if err != nil || confirmRes.Tokens == nil {
			t.Fatalf("ConfirmTotpEnroll failed: err=%v", err)
		}
		fullClaims, _ := env.signer.VerifyAccessToken(confirmRes.Tokens.AccessToken)

		pkCh, _ := env.svc.BeginPasskeyRegister(ctx, owner.ID, "Backup Key")
		key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		att := buildVirtualAttestationJSON(t, rpID, origin, extractWebAuthnChallenge(t, pkCh.OptionsJSON), []byte("delrace-cred"), &key.PublicKey, 1)
		pkRes, err := env.svc.FinishPasskeyRegister(ctx, *fullClaims, pkCh.ChallengeID, "Backup Key", att)
		if err != nil {
			t.Fatalf("FinishPasskeyRegister failed: %v", err)
		}

		// 并发同时删除 TOTP 与 Passkey：有且仅有 1 个成功，另 1 个必返回 ErrLastMfaFactor！
		startCh := make(chan struct{})
		var (
			wg        sync.WaitGroup
			succeeded atomic.Int32
			lastErr   atomic.Int32
			otherErr  = make(chan error, 2)
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-startCh
			err := env.svc.DisableTotp(ctx, owner.ID, "DelRacePass123!", "")
			switch {
			case err == nil:
				succeeded.Add(1)
			case errors.Is(err, contracts.ErrLastMfaFactor):
				lastErr.Add(1)
			default:
				otherErr <- fmt.Errorf("DisableTotp unexpected err: %v", err)
			}
		}()
		go func() {
			defer wg.Done()
			<-startCh
			err := env.svc.DeletePasskey(ctx, owner.ID, pkRes.Passkey.ID)
			switch {
			case err == nil:
				succeeded.Add(1)
			case errors.Is(err, contracts.ErrLastMfaFactor):
				lastErr.Add(1)
			default:
				otherErr <- fmt.Errorf("DeletePasskey unexpected err: %v", err)
			}
		}()
		close(startCh)
		wg.Wait()
		close(otherErr)

		for err := range otherErr {
			t.Fatal(err)
		}
		if succeeded.Load() != 1 || lastErr.Load() != 1 {
			t.Fatalf("expected 1 delete success and 1 ErrLastMfaFactor, got success=%d lastErr=%d",
				succeeded.Load(), lastErr.Load())
		}

		status, err := env.svc.GetMfaStatus(ctx, owner.ID)
		if err != nil {
			t.Fatalf("GetMfaStatus failed: %v", err)
		}
		active := len(status.Passkeys)
		if status.TotpEnabled {
			active++
		}
		if active != 1 {
			t.Fatalf("expected exactly 1 remaining active factor under mandatory MFA, got %d (status=%+v)", active, status)
		}
	})
}

// ==============================
// 私有 MFA 测试夹具与虚拟 WebAuthn 认证器
// ==============================

type mfaTestEnv struct {
	store  *storage.DBStore
	signer *JWTSigner
	svc    *Service
}

func newMFATestEnv(t *testing.T, mfaRequired bool, waCfg config.WebAuthnConfig, nowFn func() time.Time) *mfaTestEnv {
	t.Helper()
	store, err := storage.Open(config.StorageConfig{
		Driver:     storage.DriverSQLite,
		SQLitePath: ":memory:",
	})
	if err != nil {
		t.Fatalf("open memory sqlite failed: %v", err)
	}
	secret := []byte(strings.Repeat("k", 32))
	signer, err := NewJWTSigner(secret, 15*time.Minute)
	if err != nil {
		_ = store.Close()
		t.Fatalf("NewJWTSigner failed: %v", err)
	}
	signer.now = nowFn

	totpCipher, err := NewTOTPCipher(secret)
	if err != nil {
		_ = store.Close()
		t.Fatalf("NewTOTPCipher failed: %v", err)
	}
	passkeyProvider, err := NewPasskeyProvider(waCfg)
	if err != nil {
		_ = store.Close()
		t.Fatalf("NewPasskeyProvider failed: %v", err)
	}
	passkeyProvider.now = nowFn

	svc := NewService(ServiceConfig{
		Users:            store,
		RefreshTokens:    store,
		MFA:              store,
		Signer:           signer,
		TOTPCipher:       totpCipher,
		Passkey:          passkeyProvider,
		RegistrationMode: contracts.RegistrationModeClosedSingleOwner,
		MfaRequired:      mfaRequired,
		RefreshTokenTTL:  24 * time.Hour,
		HubVersion:       "0.2.0-test",
		Now:              nowFn,
	})
	return &mfaTestEnv{store: store, signer: signer, svc: svc}
}

func (e *mfaTestEnv) close() {
	_ = e.store.Close()
}

func extractWebAuthnChallenge(t *testing.T, optionsJSON string) string {
	t.Helper()
	var parsed struct {
		PublicKey struct {
			Challenge string `json:"challenge"`
		} `json:"publicKey"`
	}
	if err := json.Unmarshal([]byte(optionsJSON), &parsed); err != nil || parsed.PublicKey.Challenge == "" {
		t.Fatalf("failed to parse challenge from options JSON: %s (err=%v)", optionsJSON, err)
	}
	return parsed.PublicKey.Challenge
}

func buildVirtualAttestationJSON(
	t *testing.T,
	rpID string,
	origin string,
	challengeB64 string,
	credID []byte,
	pub *ecdsa.PublicKey,
	signCount uint32,
) string {
	t.Helper()
	clientData, _ := json.Marshal(map[string]any{
		"type":      "webauthn.create",
		"challenge": challengeB64,
		"origin":    origin,
	})

	rpIDHash := sha256.Sum256([]byte(rpID))
	cosePub := encodeCOSEES256PublicKey(pub)

	var authData bytes.Buffer
	authData.Write(rpIDHash[:])
	// Flags: UP (0x01) | UV (0x04) | AT (0x40) = 0x45
	authData.WriteByte(0x45)
	_ = binary.Write(&authData, binary.BigEndian, signCount)
	authData.Write(make([]byte, 16)) // AAGUID
	_ = binary.Write(&authData, binary.BigEndian, uint16(len(credID)))
	authData.Write(credID)
	authData.Write(cosePub)

	attObj := encodeNoneAttestationObjectCBOR(authData.Bytes())

	credIDB64 := base64.RawURLEncoding.EncodeToString(credID)
	payload, _ := json.Marshal(map[string]any{
		"id":    credIDB64,
		"rawId": credIDB64,
		"type":  "public-key",
		"response": map[string]any{
			"attestationObject": base64.RawURLEncoding.EncodeToString(attObj),
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"transports":        []string{"internal"},
		},
	})
	return string(payload)
}

func buildVirtualAssertionJSON(
	t *testing.T,
	rpID string,
	origin string,
	challengeB64 string,
	credID []byte,
	priv *ecdsa.PrivateKey,
	signCount uint32,
) string {
	t.Helper()
	clientData, _ := json.Marshal(map[string]any{
		"type":      "webauthn.get",
		"challenge": challengeB64,
		"origin":    origin,
	})
	clientDataHash := sha256.Sum256(clientData)

	rpIDHash := sha256.Sum256([]byte(rpID))
	var authData bytes.Buffer
	authData.Write(rpIDHash[:])
	// Flags: UP (0x01) | UV (0x04) = 0x05
	authData.WriteByte(0x05)
	_ = binary.Write(&authData, binary.BigEndian, signCount)

	signedPayload := append(append([]byte(nil), authData.Bytes()...), clientDataHash[:]...)
	digest := sha256.Sum256(signedPayload)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		t.Fatalf("sign assertion failed: %v", err)
	}

	credIDB64 := base64.RawURLEncoding.EncodeToString(credID)
	payload, _ := json.Marshal(map[string]any{
		"id":    credIDB64,
		"rawId": credIDB64,
		"type":  "public-key",
		"response": map[string]any{
			"authenticatorData": base64.RawURLEncoding.EncodeToString(authData.Bytes()),
			"clientDataJSON":    base64.RawURLEncoding.EncodeToString(clientData),
			"signature":         base64.RawURLEncoding.EncodeToString(sig),
		},
	})
	return string(payload)
}

func encodeCOSEES256PublicKey(pub *ecdsa.PublicKey) []byte {
	xBytes := make([]byte, 32)
	yBytes := make([]byte, 32)
	pub.X.FillBytes(xBytes)
	pub.Y.FillBytes(yBytes)

	var b bytes.Buffer
	b.WriteByte(0xa5)                   // map(5)
	b.Write([]byte{0x01, 0x02})         // 1 (kty): 2 (EC2)
	b.Write([]byte{0x03, 0x26})         // 3 (alg): -7 (ES256)
	b.Write([]byte{0x20, 0x01})         // -1 (crv): 1 (P-256)
	b.Write([]byte{0x21, 0x58, 0x20})   // -2 (x): bstr(32)
	b.Write(xBytes)
	b.Write([]byte{0x22, 0x58, 0x20})   // -3 (y): bstr(32)
	b.Write(yBytes)
	return b.Bytes()
}

func encodeNoneAttestationObjectCBOR(authData []byte) []byte {
	var b bytes.Buffer
	b.WriteByte(0xa3) // map(3)
	// "fmt": "none"
	b.WriteByte(0x63)
	b.WriteString("fmt")
	b.WriteByte(0x64)
	b.WriteString("none")
	// "attStmt": {}
	b.WriteByte(0x67)
	b.WriteString("attStmt")
	b.WriteByte(0xa0)
	// "authData": bstr
	b.WriteByte(0x68)
	b.WriteString("authData")
	if len(authData) < 256 {
		b.WriteByte(0x58)
		b.WriteByte(byte(len(authData)))
	} else {
		b.WriteByte(0x59)
		_ = binary.Write(&b, binary.BigEndian, uint16(len(authData)))
	}
	b.Write(authData)
	return b.Bytes()
}
