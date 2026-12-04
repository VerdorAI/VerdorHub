package auth

import (
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出 JWT 签发器与常量定义
// ==============================

// JWT 签发策略常量。
const (
	JWTIssuer         = "verdor-hub" // 锁定签发者标识
	MinJWTSecretBytes = 32           // HS256 最小密钥字节数
)

// 编译期验证 JWTSigner 完整实现 contracts.TokenSigner 契约。
var _ contracts.TokenSigner = (*JWTSigner)(nil)

// JWTSigner 基于 HS256 实现短期 Access Token 的签发与严格验签。
type JWTSigner struct {
	secret []byte
	ttl    time.Duration
	now    func() time.Time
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
	}, nil
}

// SignAccessToken 为指定账号签发包含 sub、username、role、jti、iat、exp 的 HS256 Access Token，
// 返回完整 JWT 字符串及过期时间（Unix 毫秒）。
func (s *JWTSigner) SignAccessToken(user contracts.User) (string, int64, error) {
	if s == nil {
		return "", 0, fmt.Errorf("%w: jwt signer is nil", contracts.ErrConfigInvalid)
	}
	if strings.TrimSpace(user.ID) == "" || strings.TrimSpace(user.Username) == "" {
		return "", 0, fmt.Errorf("%w: user id and username are required to sign access token", contracts.ErrInvalidArgument)
	}

	issuedAt := s.now().UTC()
	expiresAt := issuedAt.Add(s.ttl)

	claims := accessTokenClaims{
		Username: user.Username,
		Role:     user.Role,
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

// VerifyAccessToken 严格校验 HS256 签名算法、签发者与有效期，解析并返回 [contracts.AuthClaims]。
//
// 任何格式错误、alg 降级尝试、签名不匹配或过期令牌均统一返回 [contracts.ErrUnauthorized]。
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

	return &contracts.AuthClaims{
		UserID:   claims.Subject,
		Username: claims.Username,
		Role:     claims.Role,
		TokenID:  claims.ID,
	}, nil
}

// ==============================
// 私有 JWT Claims 定义
// ==============================

type accessTokenClaims struct {
	Username string             `json:"username"`
	Role     contracts.UserRole `json:"role"`
	jwt.RegisteredClaims
}
