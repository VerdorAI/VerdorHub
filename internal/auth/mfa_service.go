package auth

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出 MfaService 业务方法实现
// ==============================

// GetMfaStatus 查询当前账号的 MFA 绑定状态、已注册 Passkey 列表、剩余恢复码数与可用方式
// （依据 design/0033 与 runbook/0001 §2.4）。
//
// 该方法支持 full / mfa_verify / mfa_enroll 三态令牌调用。
func (s *Service) GetMfaStatus(ctx context.Context, userID string) (contracts.MfaStatus, error) {
	if strings.TrimSpace(userID) == "" {
		return contracts.MfaStatus{}, fmt.Errorf("%w: user_id is required", contracts.ErrInvalidArgument)
	}
	state, err := s.loadUserMfaSummary(ctx, userID)
	if err != nil {
		return contracts.MfaStatus{}, err
	}

	summaries := make([]contracts.PasskeySummary, 0, len(state.passkeys))
	for _, pk := range state.passkeys {
		summaries = append(summaries, toPasskeySummary(pk))
	}

	var methods []contracts.MfaMethod
	if state.hasActiveFactor() {
		methods = s.availableVerifyMethods(state)
	} else {
		methods = s.availableEnrollMethods()
	}

	return contracts.MfaStatus{
		MfaPolicy:              s.mfaPolicy(),
		TotpEnabled:            state.totpEnabled,
		PasskeyEnabled:         s.passkeyEnabled(),
		Passkeys:               summaries,
		RecoveryCodesRemaining: state.unusedRecoveryCodes,
		AvailableMethods:       methods,
	}, nil
}

// BeginTotpEnroll 为账号生成新的加密 TOTP 种子并持久化为未启用态，返回一次性 Base32 密钥与 otpauth URI。
func (s *Service) BeginTotpEnroll(ctx context.Context, userID string) (contracts.TotpEnrollment, error) {
	if s.mfa == nil || s.totpCipher == nil {
		return contracts.TotpEnrollment{}, fmt.Errorf("%w: mfa storage or totp cipher unavailable", contracts.ErrConfigInvalid)
	}
	user, err := s.requireActiveUser(ctx, userID)
	if err != nil {
		return contracts.TotpEnrollment{}, err
	}

	if existing, err := s.mfa.GetTotpFactor(ctx, user.ID); err == nil && existing.Enabled {
		return contracts.TotpEnrollment{}, fmt.Errorf("%w: totp is already enabled", contracts.ErrConflict)
	} else if err != nil && !errors.Is(err, contracts.ErrNotFound) {
		return contracts.TotpEnrollment{}, err
	}

	rawSecret, secretBase32, err := GenerateTOTPSecret()
	if err != nil {
		return contracts.TotpEnrollment{}, err
	}
	ciphertext, nonce, err := s.totpCipher.EncryptSecret(user.ID, rawSecret)
	if err != nil {
		return contracts.TotpEnrollment{}, err
	}

	nowMs := s.now().UTC().UnixMilli()
	if err := s.mfa.UpsertTotpFactor(ctx, contracts.UserTotpFactor{
		UserID:           user.ID,
		SecretCiphertext: ciphertext,
		SecretNonce:      nonce,
		Enabled:          false,
		LastUsedStep:     0,
		CreatedAtMs:      nowMs,
	}); err != nil {
		return contracts.TotpEnrollment{}, err
	}

	return contracts.TotpEnrollment{
		SecretBase32: secretBase32,
		OtpauthURI:   BuildOTPAuthURI(s.totpIssuer, user.Username, secretBase32),
		Issuer:       s.totpIssuer,
		AccountName:  user.Username,
	}, nil
}

// ConfirmTotpEnroll 校验 6 位动态码完成 TOTP 绑定，记录已消费步长防重放；
// 首次完成 MFA 绑定时签发 10 组一次性恢复码，由 mfa_enroll 触发时在单事务校验零活跃因子前提、
// 原子独占消费原票据后再签发正式会话令牌。
func (s *Service) ConfirmTotpEnroll(ctx context.Context, claims contracts.AuthClaims, code string) (contracts.ConfirmTotpResult, error) {
	if claims.Scope != contracts.TokenScopeMfaEnroll && claims.Scope != contracts.TokenScopeFull {
		return contracts.ConfirmTotpResult{}, contracts.ErrPermissionDenied
	}
	if s.mfa == nil || s.totpCipher == nil {
		return contracts.ConfirmTotpResult{}, fmt.Errorf("%w: mfa storage or totp cipher unavailable", contracts.ErrConfigInvalid)
	}
	user, err := s.requireActiveUser(ctx, claims.UserID)
	if err != nil {
		return contracts.ConfirmTotpResult{}, err
	}

	isInitialEnroll := claims.Scope == contracts.TokenScopeMfaEnroll
	if isInitialEnroll {
		state, err := s.loadUserMfaSummary(ctx, user.ID)
		if err != nil {
			return contracts.ConfirmTotpResult{}, err
		}
		if state.hasActiveFactor() {
			return contracts.ConfirmTotpResult{}, contracts.ErrForbidden
		}
	}

	factor, err := s.mfa.GetTotpFactor(ctx, user.ID)
	if err != nil {
		if errors.Is(err, contracts.ErrNotFound) {
			return contracts.ConfirmTotpResult{}, fmt.Errorf("%w: totp enrollment has not been started", contracts.ErrFailedPrecondition)
		}
		return contracts.ConfirmTotpResult{}, err
	}
	if factor.Enabled {
		if isInitialEnroll {
			return contracts.ConfirmTotpResult{}, contracts.ErrForbidden
		}
		return contracts.ConfirmTotpResult{}, fmt.Errorf("%w: totp is already enabled", contracts.ErrConflict)
	}

	secret, err := s.totpCipher.DecryptSecret(user.ID, factor.SecretCiphertext, factor.SecretNonce)
	if err != nil {
		return contracts.ConfirmTotpResult{}, err
	}

	now := s.now().UTC()
	matchedStep, ok := VerifyTOTPCode(secret, code, now, TOTPSkewSteps)
	if !ok {
		return contracts.ConfirmTotpResult{}, s.handleMfaFailure(claims, contracts.ErrMfaCodeInvalid)
	}

	nowMs := now.UnixMilli()
	if err := s.mfa.EnableTotpFactor(ctx, user.ID, factor.SecretNonce, nowMs, matchedStep, isInitialEnroll); err != nil {
		return contracts.ConfirmTotpResult{}, err
	}

	if isInitialEnroll && !s.signer.TryConsumeMfaToken(claims.TokenID, claims.ExpiresAtMs) {
		return contracts.ConfirmTotpResult{}, contracts.ErrMfaTokenInvalidated
	}

	recoveryCodes, err := s.issueInitialRecoveryCodesIfNeeded(ctx, user.ID, nowMs)
	if err != nil {
		return contracts.ConfirmTotpResult{}, err
	}

	var tokens *contracts.AuthTokenPair
	if isInitialEnroll {
		pair, err := s.issueTokenPair(ctx, *user, uuid.NewString())
		if err != nil {
			return contracts.ConfirmTotpResult{}, err
		}
		tokens = &pair
	}

	return contracts.ConfirmTotpResult{
		Tokens:        tokens,
		RecoveryCodes: recoveryCodes,
	}, nil
}

// DisableTotp 关闭当前账号的 TOTP 因子。
// 当实例处于强制 MFA 模式且账号名下无任何 Passkey 时返回 [contracts.ErrLastMfaFactor]；
// 当实例处于可选 MFA 模式且移除后不再持有任何活跃因子时，在同一事务内清空历史恢复码。
func (s *Service) DisableTotp(ctx context.Context, userID, currentPassword, totpCode string) error {
	if s.mfa == nil {
		return fmt.Errorf("%w: mfa storage unavailable", contracts.ErrConfigInvalid)
	}
	user, err := s.requireActiveUser(ctx, userID)
	if err != nil {
		return err
	}

	factor, err := s.mfa.GetTotpFactor(ctx, user.ID)
	if err != nil {
		if errors.Is(err, contracts.ErrNotFound) {
			return fmt.Errorf("%w: totp is not enabled", contracts.ErrFailedPrecondition)
		}
		return err
	}
	if !factor.Enabled {
		return fmt.Errorf("%w: totp is not enabled", contracts.ErrFailedPrecondition)
	}

	if s.mfaRequired {
		passkeys, err := s.mfa.ListPasskeysByUser(ctx, user.ID)
		if err != nil {
			return err
		}
		if len(passkeys) == 0 {
			return contracts.ErrLastMfaFactor
		}
	}

	if err := s.verifyStepUpCredentials(ctx, user, factor, currentPassword, totpCode); err != nil {
		return err
	}
	return s.mfa.DisableTotpFactor(ctx, user.ID, s.mfaRequired)
}

// VerifyTotp 核验登录二步验证提交的 6 位动态码（含原子步长推进防重放），
// 原子独占消费本次 mfa_verify 临时票据后再签发正式会话令牌。
func (s *Service) VerifyTotp(ctx context.Context, claims contracts.AuthClaims, code string) (contracts.AuthTokenPair, error) {
	if claims.Scope != contracts.TokenScopeMfaVerify {
		return contracts.AuthTokenPair{}, contracts.ErrPermissionDenied
	}
	if s.mfa == nil || s.totpCipher == nil {
		return contracts.AuthTokenPair{}, fmt.Errorf("%w: mfa storage or totp cipher unavailable", contracts.ErrConfigInvalid)
	}
	user, err := s.requireActiveUser(ctx, claims.UserID)
	if err != nil {
		return contracts.AuthTokenPair{}, err
	}

	factor, err := s.mfa.GetTotpFactor(ctx, user.ID)
	if err != nil {
		if errors.Is(err, contracts.ErrNotFound) {
			return contracts.AuthTokenPair{}, fmt.Errorf("%w: totp is not enabled", contracts.ErrFailedPrecondition)
		}
		return contracts.AuthTokenPair{}, err
	}
	if !factor.Enabled {
		return contracts.AuthTokenPair{}, fmt.Errorf("%w: totp is not enabled", contracts.ErrFailedPrecondition)
	}

	secret, err := s.totpCipher.DecryptSecret(user.ID, factor.SecretCiphertext, factor.SecretNonce)
	if err != nil {
		return contracts.AuthTokenPair{}, err
	}

	now := s.now().UTC()
	matchedStep, ok := VerifyTOTPCode(secret, code, now, TOTPSkewSteps)
	if !ok {
		return contracts.AuthTokenPair{}, s.handleMfaFailure(claims, contracts.ErrMfaCodeInvalid)
	}

	if err := s.mfa.AdvanceTotpLastUsedStep(ctx, user.ID, matchedStep); err != nil {
		if errors.Is(err, contracts.ErrMfaCodeInvalid) {
			return contracts.AuthTokenPair{}, s.handleMfaFailure(claims, contracts.ErrMfaCodeInvalid)
		}
		return contracts.AuthTokenPair{}, err
	}

	if !s.signer.TryConsumeMfaToken(claims.TokenID, claims.ExpiresAtMs) {
		return contracts.AuthTokenPair{}, contracts.ErrMfaTokenInvalidated
	}

	return s.issueTokenPair(ctx, *user, uuid.NewString())
}

// VerifyRecoveryCode 原子消费一次性恢复码，独占消费本次 mfa_verify 临时票据后再签发正式会话令牌。
func (s *Service) VerifyRecoveryCode(ctx context.Context, claims contracts.AuthClaims, code string) (contracts.AuthTokenPair, error) {
	if claims.Scope != contracts.TokenScopeMfaVerify {
		return contracts.AuthTokenPair{}, contracts.ErrPermissionDenied
	}
	if s.mfa == nil {
		return contracts.AuthTokenPair{}, fmt.Errorf("%w: mfa storage unavailable", contracts.ErrConfigInvalid)
	}
	user, err := s.requireActiveUser(ctx, claims.UserID)
	if err != nil {
		return contracts.AuthTokenPair{}, err
	}

	codeHash, err := HashRecoveryCode(code)
	if err != nil {
		return contracts.AuthTokenPair{}, s.handleMfaFailure(claims, contracts.ErrMfaCodeInvalid)
	}

	nowMs := s.now().UTC().UnixMilli()
	if err := s.mfa.ConsumeRecoveryCode(ctx, user.ID, codeHash, nowMs); err != nil {
		if errors.Is(err, contracts.ErrMfaCodeInvalid) {
			return contracts.AuthTokenPair{}, s.handleMfaFailure(claims, contracts.ErrMfaCodeInvalid)
		}
		return contracts.AuthTokenPair{}, err
	}

	if !s.signer.TryConsumeMfaToken(claims.TokenID, claims.ExpiresAtMs) {
		return contracts.AuthTokenPair{}, contracts.ErrMfaTokenInvalidated
	}

	return s.issueTokenPair(ctx, *user, uuid.NewString())
}

// BeginPasskeyRegister 启动 WebAuthn Passkey 注册，返回一次性挑战 ID 与标准 CreationOptions JSON。
func (s *Service) BeginPasskeyRegister(ctx context.Context, userID, _ string) (contracts.PasskeyChallenge, error) {
	if !s.passkeyEnabled() {
		return contracts.PasskeyChallenge{}, contracts.ErrPasskeyUnavailable
	}
	if s.mfa == nil {
		return contracts.PasskeyChallenge{}, fmt.Errorf("%w: mfa storage unavailable", contracts.ErrConfigInvalid)
	}
	user, err := s.requireActiveUser(ctx, userID)
	if err != nil {
		return contracts.PasskeyChallenge{}, err
	}
	existing, err := s.mfa.ListPasskeysByUser(ctx, user.ID)
	if err != nil {
		return contracts.PasskeyChallenge{}, err
	}
	return s.passkey.BeginRegister(*user, existing)
}

// FinishPasskeyRegister 核验 WebAuthn 注册响应并持久化新 Passkey；
// 首次启用 MFA 时自动签发 10 组恢复码；由 mfa_enroll 触发时在单事务内校验零活跃因子前提、
// 原子独占消费原票据后再签发正式会话令牌。
func (s *Service) FinishPasskeyRegister(
	ctx context.Context,
	claims contracts.AuthClaims,
	challengeID string,
	label string,
	credentialJSON string,
) (contracts.FinishPasskeyRegisterResult, error) {
	if claims.Scope != contracts.TokenScopeMfaEnroll && claims.Scope != contracts.TokenScopeFull {
		return contracts.FinishPasskeyRegisterResult{}, contracts.ErrPermissionDenied
	}
	if !s.passkeyEnabled() {
		return contracts.FinishPasskeyRegisterResult{}, contracts.ErrPasskeyUnavailable
	}
	if s.mfa == nil {
		return contracts.FinishPasskeyRegisterResult{}, fmt.Errorf("%w: mfa storage unavailable", contracts.ErrConfigInvalid)
	}
	user, err := s.requireActiveUser(ctx, claims.UserID)
	if err != nil {
		return contracts.FinishPasskeyRegisterResult{}, err
	}

	isInitialEnroll := claims.Scope == contracts.TokenScopeMfaEnroll
	if isInitialEnroll {
		state, err := s.loadUserMfaSummary(ctx, user.ID)
		if err != nil {
			return contracts.FinishPasskeyRegisterResult{}, err
		}
		if state.hasActiveFactor() {
			return contracts.FinishPasskeyRegisterResult{}, contracts.ErrForbidden
		}
	}

	existing, err := s.mfa.ListPasskeysByUser(ctx, user.ID)
	if err != nil {
		return contracts.FinishPasskeyRegisterResult{}, err
	}

	pk, err := s.passkey.FinishRegister(*user, existing, challengeID, credentialJSON)
	if err != nil {
		if errors.Is(err, contracts.ErrMfaCodeInvalid) || errors.Is(err, contracts.ErrMfaChallengeExpired) {
			return contracts.FinishPasskeyRegisterResult{}, s.handleMfaFailure(claims, err)
		}
		return contracts.FinishPasskeyRegisterResult{}, err
	}

	nowMs := s.now().UTC().UnixMilli()
	trimmedLabel := strings.TrimSpace(label)
	if trimmedLabel == "" {
		trimmedLabel = "Passkey"
	}
	if len(trimmedLabel) > 64 {
		trimmedLabel = trimmedLabel[:64]
	}

	pk.ID = uuid.NewString()
	pk.UserID = user.ID
	pk.Label = trimmedLabel
	pk.CreatedAtMs = nowMs

	if isInitialEnroll {
		if err := s.mfa.CreatePasskeyIfNoActiveMfa(ctx, pk); err != nil {
			return contracts.FinishPasskeyRegisterResult{}, err
		}
		if !s.signer.TryConsumeMfaToken(claims.TokenID, claims.ExpiresAtMs) {
			return contracts.FinishPasskeyRegisterResult{}, contracts.ErrMfaTokenInvalidated
		}
	} else {
		if err := s.mfa.CreatePasskey(ctx, pk); err != nil {
			return contracts.FinishPasskeyRegisterResult{}, err
		}
	}

	recoveryCodes, err := s.issueInitialRecoveryCodesIfNeeded(ctx, user.ID, nowMs)
	if err != nil {
		return contracts.FinishPasskeyRegisterResult{}, err
	}

	var tokens *contracts.AuthTokenPair
	if isInitialEnroll {
		pair, err := s.issueTokenPair(ctx, *user, uuid.NewString())
		if err != nil {
			return contracts.FinishPasskeyRegisterResult{}, err
		}
		tokens = &pair
	}

	return contracts.FinishPasskeyRegisterResult{
		Passkey:       toPasskeySummary(pk),
		Tokens:        tokens,
		RecoveryCodes: recoveryCodes,
	}, nil
}

// BeginPasskeyLogin 启动 WebAuthn Passkey 登录验证，返回一次性挑战 ID 与标准 RequestOptions JSON。
func (s *Service) BeginPasskeyLogin(ctx context.Context, claims contracts.AuthClaims) (contracts.PasskeyChallenge, error) {
	if claims.Scope != contracts.TokenScopeMfaVerify {
		return contracts.PasskeyChallenge{}, contracts.ErrPermissionDenied
	}
	if !s.passkeyEnabled() {
		return contracts.PasskeyChallenge{}, contracts.ErrPasskeyUnavailable
	}
	if s.mfa == nil {
		return contracts.PasskeyChallenge{}, fmt.Errorf("%w: mfa storage unavailable", contracts.ErrConfigInvalid)
	}
	user, err := s.requireActiveUser(ctx, claims.UserID)
	if err != nil {
		return contracts.PasskeyChallenge{}, err
	}
	existing, err := s.mfa.ListPasskeysByUser(ctx, user.ID)
	if err != nil {
		return contracts.PasskeyChallenge{}, err
	}
	return s.passkey.BeginLogin(*user, existing)
}

// FinishPasskeyLogin 核验 WebAuthn 断言、单调更新 Passkey SignCount 与最近使用时间，
// 原子独占消费本次 mfa_verify 临时票据后再签发正式会话令牌。
func (s *Service) FinishPasskeyLogin(
	ctx context.Context,
	claims contracts.AuthClaims,
	challengeID string,
	credentialJSON string,
) (contracts.AuthTokenPair, error) {
	if claims.Scope != contracts.TokenScopeMfaVerify {
		return contracts.AuthTokenPair{}, contracts.ErrPermissionDenied
	}
	if !s.passkeyEnabled() {
		return contracts.AuthTokenPair{}, contracts.ErrPasskeyUnavailable
	}
	if s.mfa == nil {
		return contracts.AuthTokenPair{}, fmt.Errorf("%w: mfa storage unavailable", contracts.ErrConfigInvalid)
	}
	user, err := s.requireActiveUser(ctx, claims.UserID)
	if err != nil {
		return contracts.AuthTokenPair{}, err
	}
	existing, err := s.mfa.ListPasskeysByUser(ctx, user.ID)
	if err != nil {
		return contracts.AuthTokenPair{}, err
	}

	verified, err := s.passkey.FinishLogin(*user, existing, challengeID, credentialJSON)
	if err != nil {
		if errors.Is(err, contracts.ErrMfaCodeInvalid) ||
			errors.Is(err, contracts.ErrMfaChallengeExpired) ||
			errors.Is(err, contracts.ErrUnauthorized) {
			return contracts.AuthTokenPair{}, s.handleMfaFailure(claims, err)
		}
		return contracts.AuthTokenPair{}, err
	}

	nowMs := s.now().UTC().UnixMilli()
	if err := s.mfa.UpdatePasskeyUsage(ctx, verified.PasskeyID, verified.SignCount, verified.BackupState, nowMs); err != nil {
		if errors.Is(err, contracts.ErrUnauthorized) {
			return contracts.AuthTokenPair{}, s.handleMfaFailure(claims, err)
		}
		return contracts.AuthTokenPair{}, err
	}

	if !s.signer.TryConsumeMfaToken(claims.TokenID, claims.ExpiresAtMs) {
		return contracts.AuthTokenPair{}, contracts.ErrMfaTokenInvalidated
	}

	return s.issueTokenPair(ctx, *user, uuid.NewString())
}

// DeletePasskey 删除账号名下指定 Passkey。
// 在单事务中按 user_id 串行校验剩余活跃因子数：
// 当实例处于强制 MFA 模式且该 Passkey 为账号最后一个活跃因子时返回 [contracts.ErrLastMfaFactor]；
// 当实例处于可选 MFA 模式且移除后不再持有任何活跃因子时，在同一事务内清空历史恢复码。
func (s *Service) DeletePasskey(ctx context.Context, userID, passkeyID string) error {
	if s.mfa == nil {
		return fmt.Errorf("%w: mfa storage unavailable", contracts.ErrConfigInvalid)
	}
	trimmedID := strings.TrimSpace(passkeyID)
	if strings.TrimSpace(userID) == "" || trimmedID == "" {
		return fmt.Errorf("%w: user_id and passkey_id are required", contracts.ErrInvalidArgument)
	}
	if _, err := s.requireActiveUser(ctx, userID); err != nil {
		return err
	}

	return s.mfa.DeletePasskeyFactor(ctx, userID, trimmedID, s.mfaRequired)
}

// RegenerateRecoveryCodes 校验二次确认凭证（当前密码或有效 TOTP）后覆盖签发 10 组新的一次性恢复码。
func (s *Service) RegenerateRecoveryCodes(ctx context.Context, userID, currentPassword, totpCode string) ([]string, error) {
	if s.mfa == nil {
		return nil, fmt.Errorf("%w: mfa storage unavailable", contracts.ErrConfigInvalid)
	}
	user, err := s.requireActiveUser(ctx, userID)
	if err != nil {
		return nil, err
	}

	state, err := s.loadUserMfaSummary(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	if !state.hasActiveFactor() {
		return nil, fmt.Errorf("%w: at least one MFA factor must be enabled before generating recovery codes", contracts.ErrFailedPrecondition)
	}

	if err := s.verifyStepUpCredentials(ctx, user, state.totpFactor, currentPassword, totpCode); err != nil {
		return nil, err
	}

	nowMs := s.now().UTC().UnixMilli()
	return s.generateAndStoreRecoveryCodes(ctx, user.ID, nowMs)
}

// ==============================
// 私有 MFA 状态查询、二次确认与恢复码签发助手
// ==============================

type userMfaSummary struct {
	totpFactor          *contracts.UserTotpFactor // 数据库记录的 TOTP 因子（未绑定时为 nil）
	totpEnabled         bool                      // TOTP 是否已完成首次验证并启用
	passkeys            []contracts.UserPasskey   // 账号名下已绑定的 Passkey 列表
	unusedRecoveryCodes int32                     // 剩余未使用的恢复码数量
}

func (u userMfaSummary) hasActiveFactor() bool {
	return u.totpEnabled || len(u.passkeys) > 0
}

func (s *Service) loadUserMfaSummary(ctx context.Context, userID string) (userMfaSummary, error) {
	if s.mfa == nil {
		return userMfaSummary{}, nil
	}
	var out userMfaSummary

	factor, err := s.mfa.GetTotpFactor(ctx, userID)
	if err == nil {
		out.totpFactor = factor
		out.totpEnabled = factor.Enabled
	} else if !errors.Is(err, contracts.ErrNotFound) {
		return userMfaSummary{}, err
	}

	passkeys, err := s.mfa.ListPasskeysByUser(ctx, userID)
	if err != nil {
		return userMfaSummary{}, err
	}
	out.passkeys = passkeys

	remaining, err := s.mfa.CountUnusedRecoveryCodes(ctx, userID)
	if err != nil {
		return userMfaSummary{}, err
	}
	out.unusedRecoveryCodes = remaining

	return out, nil
}

func (s *Service) availableVerifyMethods(state userMfaSummary) []contracts.MfaMethod {
	methods := make([]contracts.MfaMethod, 0, 3)
	if state.totpEnabled {
		methods = append(methods, contracts.MfaMethodTotp)
	}
	if len(state.passkeys) > 0 && s.passkeyEnabled() {
		methods = append(methods, contracts.MfaMethodPasskey)
	}
	if state.unusedRecoveryCodes > 0 {
		methods = append(methods, contracts.MfaMethodRecoveryCode)
	}
	return methods
}

func (s *Service) availableEnrollMethods() []contracts.MfaMethod {
	methods := []contracts.MfaMethod{contracts.MfaMethodTotp}
	if s.passkeyEnabled() {
		methods = append(methods, contracts.MfaMethodPasskey)
	}
	return methods
}

func (s *Service) requireActiveUser(ctx context.Context, userID string) (*contracts.User, error) {
	if strings.TrimSpace(userID) == "" {
		return nil, fmt.Errorf("%w: user_id is required", contracts.ErrInvalidArgument)
	}
	user, err := s.users.GetUserByID(ctx, userID)
	if err != nil {
		if errors.Is(err, contracts.ErrNotFound) {
			return nil, contracts.ErrUnauthorized
		}
		return nil, err
	}
	if user.Disabled {
		return nil, contracts.ErrPermissionDenied
	}
	return user, nil
}

func (s *Service) handleMfaFailure(claims contracts.AuthClaims, baseErr error) error {
	if claims.Scope == contracts.TokenScopeMfaVerify || claims.Scope == contracts.TokenScopeMfaEnroll {
		if s.signer != nil && s.signer.RecordMfaFailure(claims.TokenID, claims.ExpiresAtMs) {
			return contracts.ErrMfaTokenInvalidated
		}
	}
	return baseErr
}

func (s *Service) issueInitialRecoveryCodesIfNeeded(ctx context.Context, userID string, nowMs int64) ([]string, error) {
	remaining, err := s.mfa.CountUnusedRecoveryCodes(ctx, userID)
	if err != nil {
		return nil, err
	}
	if remaining > 0 {
		return nil, nil
	}
	return s.generateAndStoreRecoveryCodes(ctx, userID, nowMs)
}

func (s *Service) generateAndStoreRecoveryCodes(ctx context.Context, userID string, nowMs int64) ([]string, error) {
	plaintexts, err := GenerateRecoveryCodes(RecoveryCodeCount)
	if err != nil {
		return nil, err
	}
	records := make([]contracts.UserRecoveryCode, 0, len(plaintexts))
	for _, code := range plaintexts {
		hash, err := HashRecoveryCode(code)
		if err != nil {
			return nil, err
		}
		records = append(records, contracts.UserRecoveryCode{
			ID:          uuid.NewString(),
			UserID:      userID,
			CodeHash:    hash,
			CreatedAtMs: nowMs,
		})
	}
	if err := s.mfa.ReplaceRecoveryCodes(ctx, userID, records); err != nil {
		return nil, err
	}
	return plaintexts, nil
}

func (s *Service) verifyStepUpCredentials(
	ctx context.Context,
	user *contracts.User,
	totpFactor *contracts.UserTotpFactor,
	currentPassword string,
	totpCode string,
) error {
	hasPass := currentPassword != ""
	hasTotp := strings.TrimSpace(totpCode) != ""
	if !hasPass && !hasTotp {
		return fmt.Errorf("%w: current_password or totp_code is required for step-up confirmation", contracts.ErrInvalidArgument)
	}

	if hasPass {
		matched, err := VerifyPassword(user.PasswordHash, currentPassword)
		if err != nil || !matched {
			return contracts.ErrUnauthorized
		}
	}

	if hasTotp {
		if totpFactor == nil || !totpFactor.Enabled || s.totpCipher == nil {
			return contracts.ErrMfaCodeInvalid
		}
		secret, err := s.totpCipher.DecryptSecret(user.ID, totpFactor.SecretCiphertext, totpFactor.SecretNonce)
		if err != nil {
			return err
		}
		matchedStep, ok := VerifyTOTPCode(secret, totpCode, s.now().UTC(), TOTPSkewSteps)
		if !ok {
			return contracts.ErrMfaCodeInvalid
		}
		if err := s.mfa.AdvanceTotpLastUsedStep(ctx, user.ID, matchedStep); err != nil {
			return err
		}
	}

	return nil
}

func toPasskeySummary(pk contracts.UserPasskey) contracts.PasskeySummary {
	return contracts.PasskeySummary{
		ID:           pk.ID,
		Label:        pk.Label,
		CreatedAtMs:  pk.CreatedAtMs,
		LastUsedAtMs: pk.LastUsedAtMs,
	}
}
