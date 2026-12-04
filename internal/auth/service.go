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

// 用户名与刷新令牌格式常量。
const (
	MinUsernameLen         = 3  // 用户名最小长度
	MaxUsernameLen         = 64 // 用户名最大长度
	RefreshTokenRandomSize = 32 // Refresh Token 随机熵字节数
)

// 编译期验证 Service 完整实现 contracts.AuthService 契约。
var _ contracts.AuthService = (*Service)(nil)

// ServiceConfig 描述构造认证业务服务 [Service] 所需的全部依赖与策略参数。
type ServiceConfig struct {
	Users            contracts.UserRepository         // 账号持久化仓储
	RefreshTokens    contracts.RefreshTokenRepository // 刷新令牌持久化仓储
	Signer           contracts.TokenSigner            // JWT Access Token 签发校验器
	RegistrationMode contracts.RegistrationMode       // 实例注册策略（默认 closed_single_owner）
	RefreshTokenTTL  time.Duration                    // Refresh Token 绝对有效期（默认 30 天）
	HubVersion       string                           // Hub 实例版本号
	Now              func() time.Time                 // 可选时钟函数（默认 time.Now）
}

// Service 实现账号策略查询、初始化主账号、注册、登录、刷新令牌轮换、登出与改密核心逻辑。
type Service struct {
	users            contracts.UserRepository
	refreshTokens    contracts.RefreshTokenRepository
	signer           contracts.TokenSigner
	registrationMode contracts.RegistrationMode
	refreshTokenTTL  time.Duration
	hubVersion       string
	now              func() time.Time
	initMu           sync.Mutex
}

// NewService 根据给定配置构造认证业务服务实例。
func NewService(cfg ServiceConfig) *Service {
	mode := cfg.RegistrationMode
	if !mode.Valid() {
		mode = contracts.RegistrationModeClosedSingleOwner
	}
	refreshTTL := cfg.RefreshTokenTTL
	if refreshTTL <= 0 {
		refreshTTL = config.DefaultRefreshTokenTTL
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
		signer:           cfg.Signer,
		registrationMode: mode,
		refreshTokenTTL:  refreshTTL,
		hubVersion:       hubVersion,
		now:              nowFn,
	}
}

// GetServerPolicy 返回当前实例的注册模式、主账号是否已初始化及服务版本号。
func (s *Service) GetServerPolicy(ctx context.Context) (contracts.ServerPolicy, error) {
	count, err := s.users.CountUsers(ctx)
	if err != nil {
		return contracts.ServerPolicy{}, err
	}
	return contracts.ServerPolicy{
		RegistrationMode: s.registrationMode,
		OwnerInitialized: count > 0,
		HubVersion:       s.hubVersion,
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

// Register 在开放注册模式下创建普通账号（user 角色）并直接签发双令牌。
//
// 当实例处于非开放注册模式时返回 [contracts.ErrRegistrationClosed]。
func (s *Service) Register(ctx context.Context, username, password string) (contracts.AuthTokenPair, error) {
	if s.registrationMode != contracts.RegistrationModeOpen {
		return contracts.AuthTokenPair{}, contracts.ErrRegistrationClosed
	}

	normalized, err := validateUsername(username)
	if err != nil {
		return contracts.AuthTokenPair{}, err
	}
	passwordHash, err := HashPassword(password)
	if err != nil {
		return contracts.AuthTokenPair{}, err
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
		return contracts.AuthTokenPair{}, err
	}

	return s.issueTokenPair(ctx, user, uuid.NewString())
}

// Login 核验用户名与密码并签发新的 Access Token 与 Refresh Token 双令牌。
//
// 查询不到用户时仍执行一次同等参数的虚拟 Argon2id 校验以缓解时序侧信道；
// 认证失败统一返回 [contracts.ErrUnauthorized]，已禁用账号返回 [contracts.ErrPermissionDenied]。
func (s *Service) Login(ctx context.Context, username, password string) (contracts.AuthTokenPair, error) {
	normalized := contracts.NormalizeUsername(username)
	if normalized == "" || password == "" {
		_, _ = VerifyPassword(dummyPasswordHash, password)
		return contracts.AuthTokenPair{}, contracts.ErrUnauthorized
	}

	user, err := s.users.GetUserByUsername(ctx, normalized)
	if err != nil {
		if errors.Is(err, contracts.ErrNotFound) {
			_, _ = VerifyPassword(dummyPasswordHash, password)
			return contracts.AuthTokenPair{}, contracts.ErrUnauthorized
		}
		return contracts.AuthTokenPair{}, err
	}

	matched, verifyErr := VerifyPassword(user.PasswordHash, password)
	if verifyErr != nil || !matched {
		return contracts.AuthTokenPair{}, contracts.ErrUnauthorized
	}
	if user.Disabled {
		return contracts.AuthTokenPair{}, contracts.ErrPermissionDenied
	}

	return s.issueTokenPair(ctx, *user, uuid.NewString())
}

// RefreshToken 执行单次原子刷新令牌轮换并签发新双令牌。
//
// 若提交的刷新令牌已被吊销，或在并发轮换时检测到重放竞争，立即吊销整个 family_id 族并返回 [contracts.ErrRefreshTokenReused]。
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

	nextPlaintext, nextHash, err := generateRefreshToken()
	if err != nil {
		return contracts.AuthTokenPair{}, err
	}
	accessToken, accessExpiresMs, err := s.signer.SignAccessToken(*user)
	if err != nil {
		return contracts.AuthTokenPair{}, err
	}

	nextExpiresMs := now.Add(s.refreshTokenTTL).UnixMilli()
	nextRecord := contracts.RefreshToken{
		ID:          uuid.NewString(),
		UserID:      user.ID,
		FamilyID:    record.FamilyID,
		TokenHash:   nextHash,
		ExpiresAtMs: nextExpiresMs,
		RevokedAtMs: 0,
		CreatedAtMs: nowMs,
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
