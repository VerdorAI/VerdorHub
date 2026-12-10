package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/VerdorAI/VerdorHub/internal/config"
	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出认证业务服务与配置结构体
// ==============================

// 用户名与刷新令牌格式常量（依据 design/0004 §二.3 锁定）。
const (
	MinUsernameLen         = 3  // 用户名最小长度
	MaxUsernameLen         = 64 // 用户名最大长度
	RefreshTokenRandomSize = 32 // Refresh Token 随机熵字节数
)

// 编译期验证 Service 完整实现 contracts.AuthService 与 contracts.MfaService 契约。
var (
	_ contracts.AuthService = (*Service)(nil)
	_ contracts.MfaService  = (*Service)(nil)
)

// ServiceConfig 描述构造认证与 MFA 业务服务 [Service] 所需的全部依赖与策略参数。
type ServiceConfig struct {
	Users            contracts.UserRepository          // 账号持久化仓储
	RefreshTokens    contracts.RefreshTokenRepository  // 刷新令牌持久化仓储
	MFA              contracts.MfaRepository           // MFA 因子与恢复码持久化仓储
	DaemonPairing    contracts.DaemonPairingRepository // 守护端临时配对码持久化仓储
	OAuth            contracts.OAuthRepository         // Hub 自建 OAuth2 + PKCE 持久化仓储
	Signer           contracts.TokenSigner             // JWT 签发与校验器
	TOTPCipher       *TOTPCipher                       // TOTP 种子 AES-256-GCM 加密器
	Passkey          *PasskeyProvider                  // 可选 WebAuthn Passkey 提供器
	RegistrationMode contracts.RegistrationMode        // 实例注册策略（默认 closed_single_owner）
	MfaRequired      bool                              // 是否强制开启二次验证
	RefreshTokenTTL  time.Duration                     // Refresh Token 绝对有效期（默认 30 天）
	MfaVerifyTTL     time.Duration                     // mfa_verify 临时票据有效期（默认 5 分钟）
	MfaEnrollTTL     time.Duration                     // mfa_enroll 临时票据有效期（默认 10 分钟）
	TOTPIssuer       string                            // TOTP 二维码发行方名称（默认 VerdorHub）
	HubVersion       string                            // Hub 实例版本号
	Now              func() time.Time                  // 可选时钟函数（默认 time.Now）
}

// Service 实现账号策略查询、初始化主账号、注册、登录（含 MFA 状态机）、刷新令牌轮换、登出、改密、MFA 与客户端配对业务。
type Service struct {
	users            contracts.UserRepository          // 账号持久化仓储
	refreshTokens    contracts.RefreshTokenRepository  // 刷新令牌持久化仓储
	mfa              contracts.MfaRepository           // MFA 因子与恢复码持久化仓储
	daemonPairing    contracts.DaemonPairingRepository // 守护端临时配对码持久化仓储
	oauth            contracts.OAuthRepository         // OAuth2 PKCE 授权与控制端设备仓储
	signer           contracts.TokenSigner             // JWT 签发与作废状态跟踪器
	totpCipher       *TOTPCipher                       // TOTP 种子 AES-256-GCM 加密器
	passkey          *PasskeyProvider                  // WebAuthn Passkey 验证提供器
	registrationMode contracts.RegistrationMode        // 当前实例账号注册策略
	mfaRequired      bool                              // 是否强制启用二次验证
	refreshTokenTTL  time.Duration                     // Refresh Token 绝对有效期（full 与 oauth 共用，默认 30 天）
	mfaVerifyTTL     time.Duration                     // mfa_verify 临时票据有效期
	mfaEnrollTTL     time.Duration                     // mfa_enroll 临时票据有效期
	totpIssuer       string                            // TOTP 验证器发行方名称
	hubVersion       string                            // Hub 实例版本号
	now              func() time.Time                  // 当前时钟函数
	initMu           sync.Mutex                        // 保护 InitOwner 唯一主账号初始化的互斥锁
}

// NewService 根据给定配置构造认证与 MFA 业务服务实例。
func NewService(cfg ServiceConfig) *Service {
	mode := cfg.RegistrationMode
	if !mode.Valid() {
		mode = contracts.RegistrationModeClosedSingleOwner
	}
	refreshTTL := cfg.RefreshTokenTTL
	if refreshTTL <= 0 {
		refreshTTL = config.DefaultRefreshTokenTTL
	}
	mfaVerifyTTL := cfg.MfaVerifyTTL
	if mfaVerifyTTL <= 0 {
		mfaVerifyTTL = config.DefaultMfaVerifyTTL
	}
	mfaEnrollTTL := cfg.MfaEnrollTTL
	if mfaEnrollTTL <= 0 {
		mfaEnrollTTL = config.DefaultMfaEnrollTTL
	}
	totpIssuer := strings.TrimSpace(cfg.TOTPIssuer)
	if totpIssuer == "" {
		totpIssuer = DefaultTOTPIssuer
	}
	hubVersion := strings.TrimSpace(cfg.HubVersion)
	if hubVersion == "" {
		hubVersion = config.DefaultVersion
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	return &Service{
		users:            cfg.Users,
		refreshTokens:    cfg.RefreshTokens,
		mfa:              cfg.MFA,
		daemonPairing:    cfg.DaemonPairing,
		oauth:            cfg.OAuth,
		signer:           cfg.Signer,
		totpCipher:       cfg.TOTPCipher,
		passkey:          cfg.Passkey,
		registrationMode: mode,
		mfaRequired:      cfg.MfaRequired,
		refreshTokenTTL:  refreshTTL,
		mfaVerifyTTL:     mfaVerifyTTL,
		mfaEnrollTTL:     mfaEnrollTTL,
		totpIssuer:       totpIssuer,
		hubVersion:       hubVersion,
		now:              nowFn,
	}
}

// GetServerPolicy 返回当前实例的注册模式、主账号是否已初始化、MFA 策略、Passkey 开关及服务版本号。
func (s *Service) GetServerPolicy(ctx context.Context) (contracts.ServerPolicy, error) {
	count, err := s.users.CountUsers(ctx)
	if err != nil {
		return contracts.ServerPolicy{}, err
	}
	return contracts.ServerPolicy{
		RegistrationMode: s.registrationMode,
		OwnerInitialized: count > 0,
		HubVersion:       s.hubVersion,
		MfaPolicy:        s.mfaPolicy(),
		PasskeyEnabled:   s.passkeyEnabled(),
		WebAuthnRPID:     s.webAuthnRPID(),
	}, nil
}

// InitOwner 仅在库内尚无任何账号时创建唯一主账号（owner 角色）。
//
// 若库内已存在账号则返回 [contracts.ErrConflict]。
func (s *Service) InitOwner(ctx context.Context, username, password string) (contracts.User, error) {
	normalized, err := validateUsername(username)
	if err != nil {
		return contracts.User{}, err
	}
	passwordHash, err := HashPassword(password)
	if err != nil {
		return contracts.User{}, err
	}

	s.initMu.Lock()
	defer s.initMu.Unlock()

	count, err := s.users.CountUsers(ctx)
	if err != nil {
		return contracts.User{}, err
	}
	if count > 0 {
		return contracts.User{}, fmt.Errorf("%w: owner account already initialized", contracts.ErrConflict)
	}

	nowMs := s.now().UTC().UnixMilli()
	user := contracts.User{
		ID:           uuid.NewString(),
		Username:     normalized,
		PasswordHash: passwordHash,
		Role:         contracts.UserRoleOwner,
		Disabled:     false,
		CreatedAtMs:  nowMs,
		UpdatedAtMs:  nowMs,
	}
	if err := s.users.CreateUser(ctx, user); err != nil {
		return contracts.User{}, err
	}

	user.PasswordHash = ""
	return user, nil
}

// Register 在开放注册模式下创建普通账号（user 角色）。
//
// 当实例处于非开放注册模式时返回 [contracts.ErrRegistrationClosed]；
// 当实例开启强制 MFA（mfa_required=true）时仅落库账号而不签发任何会话令牌也不写入 refresh_tokens，
// 返回 (nil, nil)，要求新账号随后调用 Login 进入 mfa_setup_required 绑定流；
// 当 mfa_required=false 时直接签发正式双令牌。
func (s *Service) Register(ctx context.Context, username, password string) (*contracts.AuthTokenPair, error) {
	if s.registrationMode != contracts.RegistrationModeOpen {
		return nil, contracts.ErrRegistrationClosed
	}

	normalized, err := validateUsername(username)
	if err != nil {
		return nil, err
	}
	passwordHash, err := HashPassword(password)
	if err != nil {
		return nil, err
	}

	nowMs := s.now().UTC().UnixMilli()
	user := contracts.User{
		ID:           uuid.NewString(),
		Username:     normalized,
		PasswordHash: passwordHash,
		Role:         contracts.UserRoleUser,
		Disabled:     false,
		CreatedAtMs:  nowMs,
		UpdatedAtMs:  nowMs,
	}
	if err := s.users.CreateUser(ctx, user); err != nil {
		return nil, err
	}

	if s.mfaRequired {
		return nil, nil
	}

	pair, err := s.issueTokenPair(ctx, user, uuid.NewString())
	if err != nil {
		return nil, err
	}
	return &pair, nil
}

// Login 核验用户名与密码，依据实例 MFA 策略与账号已绑定因子决定直接放行或签发受限 MFA 票据。
//
// 查询不到用户时仍执行一次同等参数的虚拟 Argon2id 校验以缓解时序侧信道；
// 认证失败统一返回 [contracts.ErrUnauthorized]，已禁用账号返回 [contracts.ErrPermissionDenied]。
func (s *Service) Login(ctx context.Context, username, password string) (contracts.LoginResult, error) {
	normalized := contracts.NormalizeUsername(username)
	if normalized == "" || password == "" {
		_, _ = VerifyPassword(dummyPasswordHash, password)
		return contracts.LoginResult{}, contracts.ErrUnauthorized
	}

	user, err := s.users.GetUserByUsername(ctx, normalized)
	if err != nil {
		if errors.Is(err, contracts.ErrNotFound) {
			_, _ = VerifyPassword(dummyPasswordHash, password)
			return contracts.LoginResult{}, contracts.ErrUnauthorized
		}
		return contracts.LoginResult{}, err
	}

	matched, verifyErr := VerifyPassword(user.PasswordHash, password)
	if verifyErr != nil || !matched {
		return contracts.LoginResult{}, contracts.ErrUnauthorized
	}
	if user.Disabled {
		return contracts.LoginResult{}, contracts.ErrPermissionDenied
	}

	state, err := s.loadUserMfaSummary(ctx, user.ID)
	if err != nil {
		return contracts.LoginResult{}, err
	}

	// 已绑定任一活跃 MFA 因子（TOTP 或 Passkey）：绝不直发正式会话，强制进入 mfa_verify 二步验证。
	if state.hasActiveFactor() {
		mfaToken, mfaExpMs, err := s.signer.SignScopedToken(*user, contracts.TokenScopeMfaVerify, s.mfaVerifyTTL)
		if err != nil {
			return contracts.LoginResult{}, err
		}
		return contracts.LoginResult{
			MfaRequired:      true,
			MfaSetupRequired: false,
			MfaToken:         mfaToken,
			MfaExpiresMs:     mfaExpMs,
			AvailableMethods: s.availableVerifyMethods(state),
		}, nil
	}

	// 尚未绑定 MFA 且实例开启强制 MFA 策略：签发受限 mfa_enroll 票据，引导首次绑定。
	if s.mfaRequired {
		mfaToken, mfaExpMs, err := s.signer.SignScopedToken(*user, contracts.TokenScopeMfaEnroll, s.mfaEnrollTTL)
		if err != nil {
			return contracts.LoginResult{}, err
		}
		return contracts.LoginResult{
			MfaRequired:      false,
			MfaSetupRequired: true,
			MfaToken:         mfaToken,
			MfaExpiresMs:     mfaExpMs,
			AvailableMethods: s.availableEnrollMethods(),
		}, nil
	}

	// 非强制 MFA 且未绑定因子：直接放行签发正式双令牌。
	pair, err := s.issueTokenPair(ctx, *user, uuid.NewString())
	if err != nil {
		return contracts.LoginResult{}, err
	}
	return contracts.LoginResult{Tokens: &pair}, nil
}

// RefreshToken 执行单次原子刷新令牌轮换并签发新双令牌（依据 design/0004 §二.3 与 design/0033 §三.2）。
//
// 若提交的刷新令牌已被吊销，或在并发轮换时检测到重放竞争，立即吊销整个 family_id 族并返回 [contracts.ErrRefreshTokenReused]；
// 若刷新令牌归属 scope=oauth 控制端授权，同步核验 oauth_grant 未被吊销，并以配置的 refreshTokenTTL（默认 30 天）滚动签发。
func (s *Service) RefreshToken(ctx context.Context, refreshToken string) (contracts.AuthTokenPair, error) {
	raw := strings.TrimSpace(refreshToken)
	if !strings.HasPrefix(raw, contracts.RefreshTokenPrefix) || len(raw) <= len(contracts.RefreshTokenPrefix) {
		return contracts.AuthTokenPair{}, contracts.ErrUnauthorized
	}

	tokenHash := sha256Hex(raw)
	record, err := s.refreshTokens.GetRefreshTokenByHash(ctx, tokenHash)
	if err != nil {
		if errors.Is(err, contracts.ErrNotFound) {
			return contracts.AuthTokenPair{}, contracts.ErrUnauthorized
		}
		return contracts.AuthTokenPair{}, err
	}

	now := s.now().UTC()
	nowMs := now.UnixMilli()

	if record.RevokedAtMs > 0 {
		_ = s.refreshTokens.RevokeRefreshTokenFamily(ctx, record.FamilyID, nowMs)
		return contracts.AuthTokenPair{}, contracts.ErrRefreshTokenReused
	}
	if record.ExpiresAtMs <= nowMs {
		return contracts.AuthTokenPair{}, contracts.ErrUnauthorized
	}

	user, err := s.users.GetUserByID(ctx, record.UserID)
	if err != nil {
		if errors.Is(err, contracts.ErrNotFound) {
			return contracts.AuthTokenPair{}, contracts.ErrUnauthorized
		}
		return contracts.AuthTokenPair{}, err
	}
	if user.Disabled {
		return contracts.AuthTokenPair{}, contracts.ErrPermissionDenied
	}

	isOAuthGrant := record.Scope == contracts.TokenScopeOAuth || strings.TrimSpace(record.OAuthGrantID) != ""
	if isOAuthGrant {
		if s.oauth == nil || strings.TrimSpace(record.OAuthGrantID) == "" {
			return contracts.AuthTokenPair{}, contracts.ErrTokenRevoked
		}
		grant, err := s.oauth.GetOAuthGrantByID(ctx, record.OAuthGrantID)
		if err != nil {
			if errors.Is(err, contracts.ErrNotFound) {
				return contracts.AuthTokenPair{}, contracts.ErrTokenRevoked
			}
			return contracts.AuthTokenPair{}, err
		}
		if grant.RevokedAtMs > 0 || grant.UserID != user.ID {
			return contracts.AuthTokenPair{}, contracts.ErrTokenRevoked
		}
	}

	nextPlaintext, nextHash, err := generateRefreshToken()
	if err != nil {
		return contracts.AuthTokenPair{}, err
	}
	var (
		accessToken     string
		accessExpiresMs int64
	)
	if isOAuthGrant {
		accessToken, accessExpiresMs, err = s.signer.SignOAuthToken(*user, record.OAuthGrantID)
	} else {
		accessToken, accessExpiresMs, err = s.signer.SignAccessToken(*user)
	}
	if err != nil {
		return contracts.AuthTokenPair{}, err
	}

	nextExpiresMs := now.Add(s.refreshTokenTTL).UnixMilli()
	nextScope := contracts.TokenScopeFull
	if isOAuthGrant {
		nextScope = contracts.TokenScopeOAuth
	}
	nextRecord := contracts.RefreshToken{
		ID:           uuid.NewString(),
		UserID:       user.ID,
		FamilyID:     record.FamilyID,
		OAuthGrantID: record.OAuthGrantID,
		Scope:        nextScope,
		TokenHash:    nextHash,
		ExpiresAtMs:  nextExpiresMs,
		RevokedAtMs:  0,
		CreatedAtMs:  nowMs,
	}

	if err := s.refreshTokens.RotateRefreshToken(ctx, record.ID, nowMs, nextRecord); err != nil {
		if errors.Is(err, contracts.ErrRefreshTokenReused) {
			_ = s.refreshTokens.RevokeRefreshTokenFamily(ctx, record.FamilyID, nowMs)
			return contracts.AuthTokenPair{}, contracts.ErrRefreshTokenReused
		}
		if errors.Is(err, contracts.ErrNotFound) {
			return contracts.AuthTokenPair{}, contracts.ErrUnauthorized
		}
		return contracts.AuthTokenPair{}, err
	}
	if isOAuthGrant && s.oauth != nil {
		_ = s.oauth.TouchOAuthGrantLastUsed(ctx, record.OAuthGrantID, nowMs)
	}

	safeUser := *user
	safeUser.PasswordHash = ""
	return contracts.AuthTokenPair{
		AccessToken:      accessToken,
		AccessExpiresMs:  accessExpiresMs,
		RefreshToken:     nextPlaintext,
		RefreshExpiresMs: nextExpiresMs,
		User:             safeUser,
	}, nil
}

// Logout 计算明文 Refresh Token 的 SHA-256 哈希并幂等吊销对应记录。
func (s *Service) Logout(ctx context.Context, refreshToken string) error {
	raw := strings.TrimSpace(refreshToken)
	if raw == "" {
		return nil
	}
	return s.refreshTokens.RevokeRefreshTokenByHash(ctx, sha256Hex(raw), s.now().UTC().UnixMilli())
}

// ChangePassword 校验当前密码后更新新密码哈希，并即时吊销该账号全部历史刷新令牌。
func (s *Service) ChangePassword(ctx context.Context, userID, currentPassword, newPassword string) error {
	if strings.TrimSpace(userID) == "" {
		return fmt.Errorf("%w: user_id is required", contracts.ErrInvalidArgument)
	}
	if err := validatePasswordLength(newPassword); err != nil {
		return err
	}

	user, err := s.users.GetUserByID(ctx, userID)
	if err != nil {
		return err
	}
	if user.Disabled {
		return contracts.ErrPermissionDenied
	}

	matched, verifyErr := VerifyPassword(user.PasswordHash, currentPassword)
	if verifyErr != nil || !matched {
		return contracts.ErrUnauthorized
	}

	newHash, err := HashPassword(newPassword)
	if err != nil {
		return err
	}

	nowMs := s.now().UTC().UnixMilli()
	if err := s.users.UpdateUserPassword(ctx, user.ID, newHash, nowMs); err != nil {
		return err
	}
	return s.refreshTokens.RevokeAllUserRefreshTokens(ctx, user.ID, nowMs)
}

// ==============================
// 私有校验、令牌生成与签发助手
// ==============================

func (s *Service) mfaPolicy() contracts.MfaPolicy {
	if s.mfaRequired {
		return contracts.MfaPolicyRequired
	}
	return contracts.MfaPolicyOptional
}

func (s *Service) passkeyEnabled() bool {
	return s.passkey != nil && s.passkey.Enabled()
}

func (s *Service) webAuthnRPID() string {
	if !s.passkeyEnabled() {
		return ""
	}
	return s.passkey.RPID()
}

func (s *Service) issueTokenPair(ctx context.Context, user contracts.User, familyID string) (contracts.AuthTokenPair, error) {
	accessToken, accessExpiresMs, err := s.signer.SignAccessToken(user)
	if err != nil {
		return contracts.AuthTokenPair{}, err
	}

	refreshPlaintext, refreshHash, err := generateRefreshToken()
	if err != nil {
		return contracts.AuthTokenPair{}, err
	}

	now := s.now().UTC()
	nowMs := now.UnixMilli()
	refreshExpiresMs := now.Add(s.refreshTokenTTL).UnixMilli()

	record := contracts.RefreshToken{
		ID:          uuid.NewString(),
		UserID:      user.ID,
		FamilyID:    familyID,
		TokenHash:   refreshHash,
		ExpiresAtMs: refreshExpiresMs,
		RevokedAtMs: 0,
		CreatedAtMs: nowMs,
	}
	if err := s.refreshTokens.CreateRefreshToken(ctx, record); err != nil {
		return contracts.AuthTokenPair{}, err
	}

	safeUser := user
	safeUser.PasswordHash = ""
	return contracts.AuthTokenPair{
		AccessToken:      accessToken,
		AccessExpiresMs:  accessExpiresMs,
		RefreshToken:     refreshPlaintext,
		RefreshExpiresMs: refreshExpiresMs,
		User:             safeUser,
	}, nil
}

func validateUsername(raw string) (string, error) {
	normalized := contracts.NormalizeUsername(raw)
	if len(normalized) < MinUsernameLen || len(normalized) > MaxUsernameLen {
		return "", fmt.Errorf(
			"%w: username length must be between %d and %d characters",
			contracts.ErrInvalidArgument,
			MinUsernameLen,
			MaxUsernameLen,
		)
	}
	for i := 0; i < len(normalized); i++ {
		ch := normalized[i]
		isLower := ch >= 'a' && ch <= 'z'
		isDigit := ch >= '0' && ch <= '9'
		isAllowedPunct := ch == '.' || ch == '_' || ch == '-'
		if !isLower && !isDigit && !isAllowedPunct {
			return "", fmt.Errorf(
				"%w: username contains invalid character %q (allowed: a-z, 0-9, ., _, -)",
				contracts.ErrInvalidArgument,
				ch,
			)
		}
	}
	return normalized, nil
}

func generateRefreshToken() (plaintext, hash string, err error) {
	buf := make([]byte, RefreshTokenRandomSize)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate refresh token entropy: %w", err)
	}
	plaintext = contracts.RefreshTokenPrefix + base64.RawURLEncoding.EncodeToString(buf)
	return plaintext, sha256Hex(plaintext), nil
}

func sha256Hex(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
