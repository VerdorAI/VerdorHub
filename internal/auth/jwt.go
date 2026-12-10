package auth

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出 JWT 签发器与常量定义
// ==============================

// JWT 签发策略与受限 MFA 票据防爆破常量（依据 design/0004 §二.3 与 runbook/0001 §5.4）。
const (
	JWTIssuer                 = "verdor-hub" // 锁定签发者标识
	MinJWTSecretBytes         = 32           // HS256 最小密钥字节数
	MaxMfaTokenFailures       = 5            // 受限 MFA 票据允许的最大连续失败次数，达到即自动作废
	maxTrackedTokenStates     = 16384        // 触发过期条目扫描的常规阈值
	hardMaxTrackedTokenStates = 262144       // 极端基数安全上限（仅允许淘汰未作废的纯失败计数项，绝不驱逐未过期作废/已消费 JTI）
)

// 编译期验证 JWTSigner 完整实现 contracts.TokenSigner 契约。
var _ contracts.TokenSigner = (*JWTSigner)(nil)

type trackedTokenState struct {
	failures    int   // 当前累计 MFA 验证失败次数
	consumed    bool  // 标记该受限 MFA 票据是否已被一次性成功消费
	invalidated bool  // 标记该 JTI 是否已被作废
	expiresAtMs int64 // 对应令牌过期时间戳（Unix 毫秒）
}

// JWTSigner 基于 HS256 实现正式 Access Token 与受限 MFA 票据的签发、严格验签及防爆破作废跟踪。
type JWTSigner struct {
	secret []byte           // HS256 签名密钥副本（>= 32 字节）
	ttl    time.Duration    // 正式令牌（full / oauth）有效期
	now    func() time.Time // 当前时钟函数

	mu     sync.Mutex                    // 保护 states 与 lastGC 的互斥锁
	states map[string]*trackedTokenState // 按 jti 索引的失败计数与作废/已消费状态表
	lastGC time.Time                     // 上次执行过期状态回收的时间戳
}

// NewJWTSigner 创建新的 HS256 JWT 签发器。
//
// secret 长度不得少于 32 字节且 ttl 必须大于 0，否则返回 [contracts.ErrConfigInvalid]。
func NewJWTSigner(secret []byte, ttl time.Duration) (*JWTSigner, error) {
	if len(secret) < MinJWTSecretBytes {
		return nil, fmt.Errorf("%w: jwt secret must be at least %d bytes", contracts.ErrConfigInvalid, MinJWTSecretBytes)
	}
	if ttl <= 0 {
		return nil, fmt.Errorf("%w: access token ttl must be positive", contracts.ErrConfigInvalid)
	}

	copied := make([]byte, len(secret))
	copy(copied, secret)
	return &JWTSigner{
		secret: copied,
		ttl:    ttl,
		now:    time.Now,
		states: make(map[string]*trackedTokenState),
		lastGC: time.Now(),
	}, nil
}

// SignAccessToken 为指定账号签发 scope=full 的短期 HS256 Access Token，
// 返回完整 JWT 字符串及过期时间（Unix 毫秒）。
func (s *JWTSigner) SignAccessToken(user contracts.User) (string, int64, error) {
	if s == nil {
		return "", 0, fmt.Errorf("%w: jwt signer is nil", contracts.ErrConfigInvalid)
	}
	return s.SignScopedToken(user, contracts.TokenScopeFull, s.ttl)
}

// SignOAuthToken 为纯控制端 OAuth2（scope=oauth）签发短期 HS256 Access Token（内嵌 grant_id），
// 服务端将实时核验对应 oauth_grant 活跃态，支持即时吊销。
func (s *JWTSigner) SignOAuthToken(user contracts.User, grantID string) (string, int64, error) {
	if s == nil {
		return "", 0, fmt.Errorf("%w: jwt signer is nil", contracts.ErrConfigInvalid)
	}
	if strings.TrimSpace(grantID) == "" {
		return "", 0, fmt.Errorf("%w: grant_id is required to sign oauth token", contracts.ErrInvalidArgument)
	}
	return s.signToken(user, contracts.TokenScopeOAuth, strings.TrimSpace(grantID), s.ttl)
}

// SignScopedToken 为指定账号签发包含 sub、username、role、scope、jti、iat、exp 的 HS256 JWT，
// 用于签发正式令牌（full）或受限 MFA 临时票据（mfa_verify / mfa_enroll）。
func (s *JWTSigner) SignScopedToken(user contracts.User, scope contracts.TokenScope, ttl time.Duration) (string, int64, error) {
	return s.signToken(user, scope, "", ttl)
}

func (s *JWTSigner) signToken(user contracts.User, scope contracts.TokenScope, grantID string, ttl time.Duration) (string, int64, error) {
	if s == nil {
		return "", 0, fmt.Errorf("%w: jwt signer is nil", contracts.ErrConfigInvalid)
	}
	if strings.TrimSpace(user.ID) == "" || strings.TrimSpace(user.Username) == "" {
		return "", 0, fmt.Errorf("%w: user id and username are required to sign access token", contracts.ErrInvalidArgument)
	}
	if !scope.Valid() {
		return "", 0, fmt.Errorf("%w: unsupported token scope %q", contracts.ErrInvalidArgument, scope)
	}
	if ttl <= 0 {
		return "", 0, fmt.Errorf("%w: token ttl must be positive", contracts.ErrInvalidArgument)
	}

	issuedAt := s.now().UTC()
	expiresAt := issuedAt.Add(ttl)

	claims := accessTokenClaims{
		Username: user.Username,
		Role:     user.Role,
		Scope:    scope,
		GrantID:  grantID,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    JWTIssuer,
			Subject:   user.ID,
			ID:        uuid.NewString(),
			IssuedAt:  jwt.NewNumericDate(issuedAt),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	}

	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := token.SignedString(s.secret)
	if err != nil {
		return "", 0, fmt.Errorf("sign access token: %w", err)
	}
	return signed, expiresAt.UnixMilli(), nil
}

// VerifyAccessToken 严格校验 HS256 签名算法、签发者、有效期、作用域与作废状态，解析并返回 [contracts.AuthClaims]。
//
// 任何格式错误、alg 降级尝试、签名不匹配或过期令牌均返回 [contracts.ErrUnauthorized]；
// 若 jti 因失败次数达限或已消费而作废，则返回 [contracts.ErrMfaTokenInvalidated]。
func (s *JWTSigner) VerifyAccessToken(tokenStr string) (*contracts.AuthClaims, error) {
	if s == nil {
		return nil, contracts.ErrUnauthorized
	}
	trimmed := strings.TrimSpace(tokenStr)
	if trimmed == "" {
		return nil, contracts.ErrUnauthorized
	}

	var claims accessTokenClaims
	parsed, err := jwt.ParseWithClaims(
		trimmed,
		&claims,
		func(tok *jwt.Token) (any, error) {
			method, ok := tok.Method.(*jwt.SigningMethodHMAC)
			if !ok || method.Alg() != jwt.SigningMethodHS256.Alg() {
				return nil, fmt.Errorf("unexpected signing method: %v", tok.Header["alg"])
			}
			return s.secret, nil
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(JWTIssuer),
		jwt.WithTimeFunc(s.now),
	)
	if err != nil || parsed == nil || !parsed.Valid {
		return nil, contracts.ErrUnauthorized
	}
	if strings.TrimSpace(claims.Subject) == "" || strings.TrimSpace(claims.Username) == "" {
		return nil, contracts.ErrUnauthorized
	}

	scope := claims.Scope
	if scope == "" {
		scope = contracts.TokenScopeFull
	}
	if !scope.Valid() {
		return nil, contracts.ErrUnauthorized
	}
	if scope == contracts.TokenScopeOAuth && strings.TrimSpace(claims.GrantID) == "" {
		return nil, contracts.ErrUnauthorized
	}

	if claims.ID != "" && s.isTokenInvalidated(claims.ID) {
		return nil, contracts.ErrMfaTokenInvalidated
	}

	var expMs int64
	if claims.ExpiresAt != nil {
		expMs = claims.ExpiresAt.Time.UTC().UnixMilli()
	}

	return &contracts.AuthClaims{
		UserID:      claims.Subject,
		Username:    claims.Username,
		Role:        claims.Role,
		TokenID:     claims.ID,
		Scope:       scope,
		GrantID:     claims.GrantID,
		ExpiresAtMs: expMs,
	}, nil
}

// RecordMfaFailure 在单把互斥锁下原子记录指定受限 MFA 票据（jti）的一次验证失败。
// 当累计失败次数达到 [MaxMfaTokenFailures]（5 次）或票据已消费/作废时标记作废并返回 true。
func (s *JWTSigner) RecordMfaFailure(tokenID string, expiresAtMs int64) bool {
	if s == nil || strings.TrimSpace(tokenID) == "" {
		return false
	}

	now := s.now().UTC()
	nowMs := now.UnixMilli()
	if expiresAtMs <= nowMs {
		expiresAtMs = now.Add(15 * time.Minute).UnixMilli()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.gcLocked(now)
	st, ok := s.states[tokenID]
	if ok && st.expiresAtMs > 0 && nowMs > st.expiresAtMs {
		delete(s.states, tokenID)
		ok = false
	}
	if !ok {
		st = &trackedTokenState{expiresAtMs: expiresAtMs}
		s.states[tokenID] = st
	} else if expiresAtMs > st.expiresAtMs {
		st.expiresAtMs = expiresAtMs
	}
	if st.consumed || st.invalidated {
		st.invalidated = true
		return true
	}
	st.failures++
	if st.failures >= MaxMfaTokenFailures {
		st.invalidated = true
	}
	return st.invalidated
}

// TryConsumeMfaToken 在同一把互斥锁下原子裁决并一次性消费指定受限 MFA 票据（jti）。
//
// 仅当该票据未过期、尚未作废、尚未消费且累计失败次数严格小于 [MaxMfaTokenFailures]（5 次）时，
// 原子标记为已消费并作废、返回 true；否则返回 false，杜绝并发请求双签正式会话令牌。
func (s *JWTSigner) TryConsumeMfaToken(tokenID string, expiresAtMs int64) bool {
	if s == nil || strings.TrimSpace(tokenID) == "" {
		return false
	}

	now := s.now().UTC()
	nowMs := now.UnixMilli()
	if expiresAtMs > 0 && nowMs > expiresAtMs {
		return false
	}
	if expiresAtMs <= 0 {
		expiresAtMs = now.Add(15 * time.Minute).UnixMilli()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.gcLocked(now)
	st, ok := s.states[tokenID]
	if ok && st.expiresAtMs > 0 && nowMs > st.expiresAtMs {
		delete(s.states, tokenID)
		ok = false
	}
	if ok {
		if st.consumed || st.invalidated || st.failures >= MaxMfaTokenFailures {
			return false
		}
		if expiresAtMs > st.expiresAtMs {
			st.expiresAtMs = expiresAtMs
		}
		st.consumed = true
		st.invalidated = true
		return true
	}

	s.states[tokenID] = &trackedTokenState{
		consumed:    true,
		invalidated: true,
		expiresAtMs: expiresAtMs,
	}
	return true
}

// InvalidateToken 主动将指定 jti 标记为作废，确保受限 MFA 票据被一次性消费或吊销后不可重复使用。
func (s *JWTSigner) InvalidateToken(tokenID string, expiresAtMs int64) {
	if s == nil || strings.TrimSpace(tokenID) == "" {
		return
	}

	now := s.now().UTC()
	nowMs := now.UnixMilli()
	if expiresAtMs <= nowMs {
		expiresAtMs = now.Add(15 * time.Minute).UnixMilli()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.gcLocked(now)
	st, ok := s.states[tokenID]
	if ok && st.expiresAtMs > 0 && nowMs > st.expiresAtMs {
		delete(s.states, tokenID)
		ok = false
	}
	if !ok {
		st = &trackedTokenState{expiresAtMs: expiresAtMs}
		s.states[tokenID] = st
	} else if expiresAtMs > st.expiresAtMs {
		st.expiresAtMs = expiresAtMs
	}
	st.invalidated = true
}

// ==============================
// 私有 JWT Claims 与作废状态回收实现
// ==============================

type accessTokenClaims struct {
	Username string               `json:"username"`
	Role     contracts.UserRole   `json:"role"`
	Scope    contracts.TokenScope `json:"scope,omitempty"`
	GrantID  string               `json:"grant_id,omitempty"`
	jwt.RegisteredClaims
}

func (s *JWTSigner) isTokenInvalidated(tokenID string) bool {
	now := s.now().UTC()
	nowMs := now.UnixMilli()

	s.mu.Lock()
	defer s.mu.Unlock()

	st, ok := s.states[tokenID]
	if !ok {
		return false
	}
	if st.expiresAtMs > 0 && nowMs > st.expiresAtMs {
		delete(s.states, tokenID)
		return false
	}
	return st.consumed || st.invalidated || st.failures >= MaxMfaTokenFailures
}

func (s *JWTSigner) gcLocked(now time.Time) {
	if now.Sub(s.lastGC) < time.Minute && len(s.states) < maxTrackedTokenStates {
		return
	}
	s.lastGC = now
	nowMs := now.UnixMilli()
	// 仅删除严格已过期（now > expiresAt）的条目；绝不提前驱逐未过期的作废或已消费 JTI。
	for id, st := range s.states {
		if st.expiresAtMs > 0 && nowMs > st.expiresAtMs {
			delete(s.states, id)
		}
	}
	if len(s.states) < hardMaxTrackedTokenStates {
		return
	}
	// 极端高基数兜底：仅淘汰尚未作废且未消费的纯失败计数项，仍完整保留所有未过期的作废/已消费 JTI。
	type item struct {
		id          string
		expiresAtMs int64
	}
	candidates := make([]item, 0)
	for id, st := range s.states {
		if !st.consumed && !st.invalidated && st.failures < MaxMfaTokenFailures {
			candidates = append(candidates, item{id: id, expiresAtMs: st.expiresAtMs})
		}
	}
	if len(candidates) == 0 {
		return
	}
	slices.SortFunc(candidates, func(a, b item) int {
		return cmp.Compare(a.expiresAtMs, b.expiresAtMs)
	})
	excess := len(s.states) - hardMaxTrackedTokenStates/2
	if excess > len(candidates) {
		excess = len(candidates)
	}
	for i := 0; i < excess; i++ {
		delete(s.states, candidates[i].id)
	}
}
