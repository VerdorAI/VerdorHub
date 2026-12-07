package auth

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/VerdorAI/VerdorHub/internal/config"
	"github.com/VerdorAI/VerdorHub/internal/contracts"
	"github.com/VerdorAI/VerdorHub/internal/storage"
)

// ==============================
// Argon2id 密码哈希与 JWT 签名校验测试
// ==============================

func TestPasswordHashAndVerify(t *testing.T) {
	h1, err := HashPassword("CorrectHorseBattery1!")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}
	h2, err := HashPassword("CorrectHorseBattery1!")
	if err != nil {
		t.Fatalf("second HashPassword failed: %v", err)
	}
	if !strings.HasPrefix(h1, "$argon2id$v=19$m=65536,t=3,p=1$") {
		t.Fatalf("unexpected PHC prefix: %q", h1)
	}
	if h1 == h2 {
		t.Fatalf("expected distinct salts for identical password")
	}

	ok, err := VerifyPassword(h1, "CorrectHorseBattery1!")
	if err != nil || !ok {
		t.Fatalf("VerifyPassword should match valid password: ok=%v err=%v", ok, err)
	}
	ok, err = VerifyPassword(h1, "WrongPassword123!")
	if err != nil || ok {
		t.Fatalf("VerifyPassword should reject wrong password: ok=%v err=%v", ok, err)
	}

	if _, err := HashPassword("short"); !errors.Is(err, contracts.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument for short password, got %v", err)
	}
}

func TestJWTSignerSignVerifyAndRejectTamper(t *testing.T) {
	secretA := []byte(strings.Repeat("a", 32))
	secretB := []byte(strings.Repeat("b", 32))

	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	signerA, err := NewJWTSigner(secretA, 5*time.Minute)
	if err != nil {
		t.Fatalf("NewJWTSigner A failed: %v", err)
	}
	signerA.now = func() time.Time { return now }

	signerB, err := NewJWTSigner(secretB, 5*time.Minute)
	if err != nil {
		t.Fatalf("NewJWTSigner B failed: %v", err)
	}
	signerB.now = func() time.Time { return now }

	user := contracts.User{
		ID:       "user-jwt-1",
		Username: "konata",
		Role:     contracts.UserRoleOwner,
	}
	tok, expMs, err := signerA.SignAccessToken(user)
	if err != nil {
		t.Fatalf("SignAccessToken failed: %v", err)
	}
	if expMs != now.Add(5*time.Minute).UnixMilli() {
		t.Fatalf("unexpected expMs: %d", expMs)
	}

	claims, err := signerA.VerifyAccessToken(tok)
	if err != nil {
		t.Fatalf("VerifyAccessToken failed: %v", err)
	}
	if claims.UserID != user.ID || claims.Username != user.Username || claims.Role != user.Role || claims.TokenID == "" {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	// 错误密钥验签必须被拒。
	if _, err := signerB.VerifyAccessToken(tok); !errors.Is(err, contracts.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for wrong secret, got %v", err)
	}

	// 篡改令牌签名段必须被拒。
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		t.Fatalf("expected 3 JWT segments, got %d", len(parts))
	}
	tampered := parts[0] + "." + parts[1] + "." + parts[2][:len(parts[2])-2] + "ZZ"
	if _, err := signerA.VerifyAccessToken(tampered); !errors.Is(err, contracts.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for tampered JWT, got %v", err)
	}

	// 过期后必须被拒。
	now = now.Add(6 * time.Minute)
	if _, err := signerA.VerifyAccessToken(tok); !errors.Is(err, contracts.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for expired JWT, got %v", err)
	}
}

// ==============================
// 认证业务服务核心策略、轮换与改密测试
// ==============================

func TestClosedSingleOwnerPolicyAndInitOwner(t *testing.T) {
	svc, cleanup := newTestAuthService(t, contracts.RegistrationModeClosedSingleOwner)
	defer cleanup()

	ctx := context.Background()

	policy, err := svc.GetServerPolicy(ctx)
	if err != nil {
		t.Fatalf("GetServerPolicy failed: %v", err)
	}
	if policy.RegistrationMode != contracts.RegistrationModeClosedSingleOwner || policy.OwnerInitialized {
		t.Fatalf("unexpected initial policy: %+v", policy)
	}

	// 唯一账号模式下禁止公开注册。
	if _, err := svc.Register(ctx, "outsider", "Password123!"); !errors.Is(err, contracts.ErrRegistrationClosed) {
		t.Fatalf("expected ErrRegistrationClosed, got %v", err)
	}

	// 首次初始化主账号成功。
	owner, err := svc.InitOwner(ctx, "AdminUser", "OwnerPass123!")
	if err != nil {
		t.Fatalf("InitOwner failed: %v", err)
	}
	if owner.Username != "adminuser" || owner.Role != contracts.UserRoleOwner || owner.PasswordHash != "" {
		t.Fatalf("unexpected owner returned: %+v", owner)
	}

	// 重复初始化主账号必须返回 ErrConflict。
	if _, err := svc.InitOwner(ctx, "another", "OwnerPass456!"); !errors.Is(err, contracts.ErrConflict) {
		t.Fatalf("expected ErrConflict on duplicate InitOwner, got %v", err)
	}

	// 策略应更新为 OwnerInitialized == true。
	policyAfter, err := svc.GetServerPolicy(ctx)
	if err != nil {
		t.Fatalf("GetServerPolicy after init failed: %v", err)
	}
	if !policyAfter.OwnerInitialized {
		t.Fatalf("expected OwnerInitialized=true after InitOwner")
	}

	// 正常登录与错误口令拒绝。
	loginRes, err := svc.Login(ctx, "adminuser", "OwnerPass123!")
	if err != nil || loginRes.Tokens == nil || loginRes.Tokens.AccessToken == "" || !strings.HasPrefix(loginRes.Tokens.RefreshToken, contracts.RefreshTokenPrefix) {
		t.Fatalf("Login failed: res=%+v err=%v", loginRes, err)
	}
	if _, err := svc.Login(ctx, "adminuser", "WrongPass999!"); !errors.Is(err, contracts.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for wrong password, got %v", err)
	}
}

func TestOpenRegistrationDualUsers(t *testing.T) {
	svc, cleanup := newTestAuthService(t, contracts.RegistrationModeOpen)
	defer cleanup()

	ctx := context.Background()

	alicePair, err := svc.Register(ctx, "alice", "AlicePass123!")
	if err != nil {
		t.Fatalf("register alice failed: %v", err)
	}
	bobPair, err := svc.Register(ctx, "bob", "BobPass123!")
	if err != nil {
		t.Fatalf("register bob failed: %v", err)
	}
	if alicePair.User.ID == bobPair.User.ID || alicePair.User.Role != contracts.UserRoleUser || bobPair.User.Role != contracts.UserRoleUser {
		t.Fatalf("unexpected registered users: alice=%+v bob=%+v", alicePair.User, bobPair.User)
	}

	// 重复用户名注册返回 ErrConflict。
	if _, err := svc.Register(ctx, "ALICE", "OtherPass123!"); !errors.Is(err, contracts.ErrConflict) {
		t.Fatalf("expected ErrConflict for duplicate username, got %v", err)
	}

	// 双用户分别登录成功。
	if _, err := svc.Login(ctx, "alice", "AlicePass123!"); err != nil {
		t.Fatalf("alice login failed: %v", err)
	}
	if _, err := svc.Login(ctx, "bob", "BobPass123!"); err != nil {
		t.Fatalf("bob login failed: %v", err)
	}
}

func TestOpenRegistrationWithMfaRequiredSkipsTokensAndRefreshTable(t *testing.T) {
	store, err := storage.Open(config.StorageConfig{
		Driver:     storage.DriverSQLite,
		SQLitePath: ":memory:",
	})
	if err != nil {
		t.Fatalf("open memory sqlite failed: %v", err)
	}
	defer func() { _ = store.Close() }()

	signer, err := NewJWTSigner([]byte(strings.Repeat("r", 32)), 15*time.Minute)
	if err != nil {
		t.Fatalf("NewJWTSigner failed: %v", err)
	}
	svc := NewService(ServiceConfig{
		Users:            store,
		RefreshTokens:    store,
		MFA:              store,
		Signer:           signer,
		RegistrationMode: contracts.RegistrationModeOpen,
		MfaRequired:      true,
		RefreshTokenTTL:  24 * time.Hour,
		HubVersion:       "0.2.0-test",
	})

	ctx := context.Background()
	pair, err := svc.Register(ctx, "mfa_newbie", "MfaNewbiePass1!")
	if err != nil {
		t.Fatalf("Register under open+mfa_required failed: %v", err)
	}
	if pair != nil {
		t.Fatalf("expected nil AuthTokenPair on open registration when mfa_required=true, got %+v", pair)
	}

	// refresh_tokens 表必须保持 0 条记录。
	rtCount, err := store.CountRefreshTokensByUser(ctx, "")
	if err != nil {
		t.Fatalf("CountRefreshTokensByUser failed: %v", err)
	}
	if rtCount != 0 {
		t.Fatalf("expected 0 refresh_tokens rows after open registration with mfa_required=true, got %d", rtCount)
	}

	// 随后调用 Login 必须进入 mfa_setup_required=true 绑定流且不签发正式令牌。
	loginRes, err := svc.Login(ctx, "mfa_newbie", "MfaNewbiePass1!")
	if err != nil {
		t.Fatalf("Login after register failed: %v", err)
	}
	if loginRes.Tokens != nil || !loginRes.MfaSetupRequired || loginRes.MfaRequired || loginRes.MfaToken == "" {
		t.Fatalf("expected mfa_setup_required=true with nil tokens, got %+v", loginRes)
	}
	claims, err := signer.VerifyAccessToken(loginRes.MfaToken)
	if err != nil || claims.Scope != contracts.TokenScopeMfaEnroll {
		t.Fatalf("expected mfa_enroll scope token, claims=%+v err=%v", claims, err)
	}
}

func TestRefreshTokenRotationAndFamilyRevocation(t *testing.T) {
	svc, cleanup := newTestAuthService(t, contracts.RegistrationModeOpen)
	defer cleanup()

	ctx := context.Background()
	pair1, err := svc.Register(ctx, "rotator", "RotatePass123!")
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	// 另一独立登录家族，不应被重放攻击波及。
	otherFamily, err := svc.Login(ctx, "rotator", "RotatePass123!")
	if err != nil {
		t.Fatalf("second Login failed: %v", err)
	}

	// 首次正常轮换：rt1 -> rt2。
	pair2, err := svc.RefreshToken(ctx, pair1.RefreshToken)
	if err != nil {
		t.Fatalf("first RefreshToken failed: %v", err)
	}
	if pair2.RefreshToken == pair1.RefreshToken || pair2.AccessToken == "" {
		t.Fatalf("expected rotated refresh token and new access token")
	}

	// 重放已被轮换的旧令牌 rt1：必须触发整族吊销并返回 ErrRefreshTokenReused。
	if _, err := svc.RefreshToken(ctx, pair1.RefreshToken); !errors.Is(err, contracts.ErrRefreshTokenReused) {
		t.Fatalf("expected ErrRefreshTokenReused when replaying old refresh token, got %v", err)
	}

	// 同族的新签发令牌 rt2 必须已同步失效！
	if _, err := svc.RefreshToken(ctx, pair2.RefreshToken); !errors.Is(err, contracts.ErrRefreshTokenReused) {
		t.Fatalf("expected newly rotated token in revoked family to fail with ErrRefreshTokenReused, got %v", err)
	}

	// 独立登录家族仍保持可用。
	if otherFamily.Tokens == nil {
		t.Fatalf("expected direct tokens for otherFamily in optional MFA mode")
	}
	if _, err := svc.RefreshToken(ctx, otherFamily.Tokens.RefreshToken); err != nil {
		t.Fatalf("independent refresh token family should remain valid, got %v", err)
	}
}

func TestChangePasswordInvalidatesOldPasswordAndAllRefreshTokens(t *testing.T) {
	svc, cleanup := newTestAuthService(t, contracts.RegistrationModeOpen)
	defer cleanup()

	ctx := context.Background()
	session1, err := svc.Register(ctx, "changer", "OldPass12345!")
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	session2, err := svc.Login(ctx, "changer", "OldPass12345!")
	if err != nil {
		t.Fatalf("Login session2 failed: %v", err)
	}

	// 旧密码错误时拒绝改密。
	if err := svc.ChangePassword(ctx, session1.User.ID, "WrongOldPass!", "NewPass67890!"); !errors.Is(err, contracts.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized for wrong current password, got %v", err)
	}

	// 正确改密成功。
	if err := svc.ChangePassword(ctx, session1.User.ID, "OldPass12345!", "NewPass67890!"); err != nil {
		t.Fatalf("ChangePassword failed: %v", err)
	}

	// 旧密码无法登录，新密码可以登录。
	if _, err := svc.Login(ctx, "changer", "OldPass12345!"); !errors.Is(err, contracts.ErrUnauthorized) {
		t.Fatalf("expected old password login to fail with ErrUnauthorized, got %v", err)
	}
	if _, err := svc.Login(ctx, "changer", "NewPass67890!"); err != nil {
		t.Fatalf("expected new password login to succeed, got %v", err)
	}

	// 历史全部 Refresh Token 均已失效。
	if _, err := svc.RefreshToken(ctx, session1.RefreshToken); !errors.Is(err, contracts.ErrRefreshTokenReused) {
		t.Fatalf("expected session1 refresh token revoked after password change, got %v", err)
	}
	if session2.Tokens == nil {
		t.Fatalf("expected direct tokens for session2 in optional MFA mode")
	}
	if _, err := svc.RefreshToken(ctx, session2.Tokens.RefreshToken); !errors.Is(err, contracts.ErrRefreshTokenReused) {
		t.Fatalf("expected session2 refresh token revoked after password change, got %v", err)
	}
}

// ==============================
// 测试辅助工厂
// ==============================

func newTestAuthService(t *testing.T, mode contracts.RegistrationMode) (*Service, func()) {
	t.Helper()
	store, err := storage.Open(config.StorageConfig{
		Driver:     storage.DriverSQLite,
		SQLitePath: ":memory:",
	})
	if err != nil {
		t.Fatalf("open memory sqlite failed: %v", err)
	}
	signer, err := NewJWTSigner([]byte(strings.Repeat("s", 32)), 15*time.Minute)
	if err != nil {
		_ = store.Close()
		t.Fatalf("NewJWTSigner failed: %v", err)
	}
	svc := NewService(ServiceConfig{
		Users:            store,
		RefreshTokens:    store,
		Signer:           signer,
		RegistrationMode: mode,
		RefreshTokenTTL:  24 * time.Hour,
		HubVersion:       "0.1.0-test",
	})
	return svc, func() { _ = store.Close() }
}
