package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出 Hub 自建 OAuth2 + PKCE (S256) 服务实现
// ==============================

// 自建 OAuth2 + PKCE (S256) 授权码有效期与校验参数常量（依据 design/0033 §二.3 与 §四.1）。
const (
	defaultOAuthCodeTTL    = 120 * time.Second // 一次性 OAuth2 授权码有效期（120 秒）
	oauthCodeRandomBytes   = 32                // vhuba_ 授权码随机熵字节数
	oauthDefaultScope      = "relay"           // 默认授予的控制端中继作用域
	oauthMinVerifierLength = 43                // RFC 7636 PKCE code_verifier 最小长度
	oauthMaxVerifierLength = 128               // RFC 7636 PKCE code_verifier 最大长度
)

// 编译期接口一致性断言及公开客户端白名单。
var (
	_ contracts.OAuthService       = (*Service)(nil)
	_ contracts.OAuthGrantVerifier = (*Service)(nil)

	allowedOAuthClients = map[string]struct{}{
		"verdor-desktop": {}, // 幽篁桌面端（纯控制模式）
		"verdor-cli":     {}, // 幽篁命令行终端
		"verdor-mobile":  {}, // 幽篁移动端
		"verdor-web":     {}, // 幽篁独立网页控制端
	}
)

// ValidateAuthorizeRequest 校验 OAuth2 公开客户端标识、PKCE S256 挑战与允许的白名单回调地址。
func (s *Service) ValidateAuthorizeRequest(clientID, redirectURI, codeChallenge, codeChallengeMethod string) error {
	cid := strings.TrimSpace(clientID)
	if _, ok := allowedOAuthClients[cid]; !ok {
		return fmt.Errorf("%w: unsupported oauth client_id %q", contracts.ErrInvalidArgument, cid)
	}
	if !s.IsRedirectURIAllowed(cid, redirectURI) {
		return fmt.Errorf("%w: disallowed oauth redirect_uri for client %q", contracts.ErrInvalidArgument, cid)
	}
	if strings.TrimSpace(codeChallengeMethod) != "S256" {
		return fmt.Errorf("%w: code_challenge_method must be S256", contracts.ErrInvalidArgument)
	}
	trimmedChallenge := strings.TrimSpace(codeChallenge)
	decoded, err := base64.RawURLEncoding.DecodeString(trimmedChallenge)
	if err != nil || len(decoded) != sha256.Size {
		return fmt.Errorf("%w: invalid PKCE S256 code_challenge", contracts.ErrInvalidArgument)
	}
	return nil
}

// IsRedirectURIAllowed 按 RFC 8252 与 design/0033 §四.1 校验客户端回调 URI 是否处于允许的白名单拓扑中。
//
// 当前实现行为：
//   - verdor://oauth/callback：当前放行 clientID 为 "verdor-desktop" 或 "verdor-mobile"；
//   - http:// 与 https://：当前均要求路径为 "/oauth/callback" 且主机为回环地址（localhost / 127.0.0.1 / ::1）。
func (s *Service) IsRedirectURIAllowed(clientID, rawRedirectURI string) bool {
	cid := strings.TrimSpace(clientID)
	if _, ok := allowedOAuthClients[cid]; !ok {
		return false
	}
	trimmed := strings.TrimSpace(rawRedirectURI)
	if trimmed == "" || len(trimmed) > 512 {
		return false
	}
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed == nil || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}

	scheme := strings.ToLower(strings.TrimSpace(parsed.Scheme))
	switch scheme {
	case "verdor":
		// 自定义协议仅允许 Desktop 与 Mobile 的严格回调路径，防止其它路径劫持。
		return (cid == "verdor-desktop" || cid == "verdor-mobile") &&
			strings.ToLower(parsed.Host) == "oauth" &&
			parsed.Path == "/callback"
	case "http":
		// HTTP 回调仅限本机 loopback 地址（RFC 8252 §7.3）。
		if !isOAuthLoopbackHost(parsed.Hostname()) {
			return false
		}
		return parsed.Path == "/oauth/callback"
	case "https":
		// 仅 Web 纯控制同源或 loopback https 放行，防止开放重定向窃取授权码。
		return parsed.Path == "/oauth/callback" && isOAuthLoopbackHost(parsed.Hostname())
	default:
		return false
	}
}

// CreateOAuthAuthorizationCode 为已登录网页管理端签发 120 秒一次性 OAuth2 PKCE 授权码与安全回调地址。
func (s *Service) CreateOAuthAuthorizationCode(
	ctx context.Context,
	userID, clientID, redirectURI, codeChallenge, codeChallengeMethod, state, scope, deviceName string,
) (contracts.CreatedOAuthAuthCode, error) {
	if s == nil || s.oauth == nil {
		return contracts.CreatedOAuthAuthCode{}, fmt.Errorf("%w: oauth repository is not configured", contracts.ErrConfigInvalid)
	}
	trimmedUserID := strings.TrimSpace(userID)
	if trimmedUserID == "" {
		return contracts.CreatedOAuthAuthCode{}, fmt.Errorf("%w: user_id is required", contracts.ErrInvalidArgument)
	}
	if err := s.ValidateAuthorizeRequest(clientID, redirectURI, codeChallenge, codeChallengeMethod); err != nil {
		return contracts.CreatedOAuthAuthCode{}, err
	}

	raw := make([]byte, oauthCodeRandomBytes)
	if _, err := rand.Read(raw); err != nil {
		return contracts.CreatedOAuthAuthCode{}, fmt.Errorf("generate oauth code entropy: %w", err)
	}
	plaintextCode := contracts.OAuthAuthCodePrefix + base64.RawURLEncoding.EncodeToString(raw)

	now := s.now().UTC()
	nowMs := now.UnixMilli()
	expiresAtMs := now.Add(defaultOAuthCodeTTL).UnixMilli()

	normalizedScope := strings.TrimSpace(scope)
	if normalizedScope == "" {
		normalizedScope = oauthDefaultScope
	}
	defaultLabel := defaultOAuthDeviceLabel(clientID)
	resolvedDevice := sanitizeShortDisplayName(deviceName, defaultLabel, 64)

	rec := contracts.OAuthAuthCode{
		ID:                  uuid.NewString(),
		UserID:              trimmedUserID,
		ClientID:            strings.TrimSpace(clientID),
		RedirectURI:         strings.TrimSpace(redirectURI),
		CodeHash:            sha256Hex(plaintextCode),
		CodeChallenge:       strings.TrimSpace(codeChallenge),
		CodeChallengeMethod: "S256",
		Scope:               normalizedScope,
		DeviceName:          resolvedDevice,
		ExpiresAtMs:         expiresAtMs,
		CreatedAtMs:         nowMs,
	}
	if err := s.oauth.CreateOAuthAuthCode(ctx, rec); err != nil {
		return contracts.CreatedOAuthAuthCode{}, err
	}

	target, err := url.Parse(rec.RedirectURI)
	if err != nil {
		return contracts.CreatedOAuthAuthCode{}, err
	}
	q := target.Query()
	q.Set("code", plaintextCode)
	if trimmedState := strings.TrimSpace(state); trimmedState != "" {
		q.Set("state", trimmedState)
	}
	target.RawQuery = q.Encode()

	return contracts.CreatedOAuthAuthCode{
		Code:        plaintextCode,
		RedirectTo:  target.String(),
		ExpiresAtMs: expiresAtMs,
	}, nil
}

// ExchangeOAuthAuthorizationCode 核验 PKCE S256 verifier 并原子消费授权码，
// 创建 oauth_grants 后签发 scope=oauth 双令牌（依据 design/0033 §二.3；Refresh Token 沿用服务配置的 refreshTokenTTL，默认 30 天）。
func (s *Service) ExchangeOAuthAuthorizationCode(
	ctx context.Context,
	clientID, code, redirectURI, codeVerifier, platform string,
) (contracts.OAuthTokenExchangeResult, error) {
	if s == nil || s.oauth == nil {
		return contracts.OAuthTokenExchangeResult{}, fmt.Errorf("%w: oauth repository is not configured", contracts.ErrConfigInvalid)
	}
	rawCode := strings.TrimSpace(code)
	if !strings.HasPrefix(rawCode, contracts.OAuthAuthCodePrefix) || len(rawCode) <= len(contracts.OAuthAuthCodePrefix) {
		return contracts.OAuthTokenExchangeResult{}, contracts.ErrUnauthorized
	}
	verifier := strings.TrimSpace(codeVerifier)
	if !isValidPKCEVerifier(verifier) {
		return contracts.OAuthTokenExchangeResult{}, contracts.ErrUnauthorized
	}

	verifierDigest := sha256.Sum256([]byte(verifier))
	computedChallenge := base64.RawURLEncoding.EncodeToString(verifierDigest[:])

	now := s.now().UTC()
	nowMs := now.UnixMilli()
	refreshExpiresMs := now.Add(s.refreshTokenTTL).UnixMilli()
	grantID := uuid.NewString()
	familyID := uuid.NewString()

	refreshPlaintext, refreshHash, err := generateRefreshToken()
	if err != nil {
		return contracts.OAuthTokenExchangeResult{}, err
	}
	resolvedPlatform := sanitizeShortDisplayName(platform, "unknown", 48)

	user, grant, err := s.oauth.ConsumeOAuthCodeAndCreateGrant(
		ctx,
		sha256Hex(rawCode),
		strings.TrimSpace(clientID),
		strings.TrimSpace(redirectURI),
		nowMs,
		func(storedChallenge, method string) error {
			if method != "S256" {
				return contracts.ErrUnauthorized
			}
			if subtle.ConstantTimeCompare([]byte(computedChallenge), []byte(storedChallenge)) != 1 {
				return contracts.ErrUnauthorized
			}
			return nil
		},
		func(authCode contracts.OAuthAuthCode) (contracts.OAuthGrant, contracts.RefreshToken, error) {
			g := contracts.OAuthGrant{
				ID:           grantID,
				UserID:       authCode.UserID,
				ClientID:     authCode.ClientID,
				DeviceName:   authCode.DeviceName,
				Platform:     resolvedPlatform,
				Scope:        authCode.Scope,
				LastUsedAtMs: nowMs,
				CreatedAtMs:  nowMs,
			}
			rt := contracts.RefreshToken{
				ID:           uuid.NewString(),
				UserID:       authCode.UserID,
				FamilyID:     familyID,
				OAuthGrantID: grantID,
				Scope:        contracts.TokenScopeOAuth,
				TokenHash:    refreshHash,
				ExpiresAtMs:  refreshExpiresMs,
				CreatedAtMs:  nowMs,
			}
			return g, rt, nil
		},
	)
	if err != nil {
		return contracts.OAuthTokenExchangeResult{}, err
	}

	accessToken, accessExpiresMs, err := s.signer.SignOAuthToken(*user, grant.ID)
	if err != nil {
		return contracts.OAuthTokenExchangeResult{}, err
	}

	return contracts.OAuthTokenExchangeResult{
		Tokens: contracts.AuthTokenPair{
			AccessToken:      accessToken,
			AccessExpiresMs:  accessExpiresMs,
			RefreshToken:     refreshPlaintext,
			RefreshExpiresMs: refreshExpiresMs,
			User:             *user,
		},
		Grant: *grant,
	}, nil
}

// ListOAuthGrants 列出指定账号名下全部已授权控制端设备列表。
func (s *Service) ListOAuthGrants(ctx context.Context, userID string) ([]contracts.OAuthGrant, error) {
	if s == nil || s.oauth == nil {
		return nil, fmt.Errorf("%w: oauth repository is not configured", contracts.ErrConfigInvalid)
	}
	trimmedUserID := strings.TrimSpace(userID)
	if trimmedUserID == "" {
		return nil, fmt.Errorf("%w: user_id is required", contracts.ErrInvalidArgument)
	}
	return s.oauth.ListOAuthGrantsByUser(ctx, trimmedUserID)
}

// RevokeOAuthGrant 吊销归属指定账号的 OAuth 控制端授权并作废关联全部 Refresh Token。
func (s *Service) RevokeOAuthGrant(ctx context.Context, userID, grantID string) error {
	if s == nil || s.oauth == nil {
		return fmt.Errorf("%w: oauth repository is not configured", contracts.ErrConfigInvalid)
	}
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(grantID) == "" {
		return fmt.Errorf("%w: user_id and grant_id are required", contracts.ErrInvalidArgument)
	}
	return s.oauth.RevokeOAuthGrant(ctx, strings.TrimSpace(userID), strings.TrimSpace(grantID), s.now().UTC().UnixMilli())
}

// IsOAuthGrantActive 实时校验指定 oauth_grant 是否存在且未被吊销。
func (s *Service) IsOAuthGrantActive(ctx context.Context, grantID string) (bool, error) {
	if s == nil || s.oauth == nil {
		return false, nil
	}
	trimmed := strings.TrimSpace(grantID)
	if trimmed == "" {
		return false, nil
	}
	grant, err := s.oauth.GetOAuthGrantByID(ctx, trimmed)
	if err != nil {
		if errors.Is(err, contracts.ErrNotFound) {
			return false, nil
		}
		return false, err
	}
	return grant.RevokedAtMs == 0, nil
}

// ==============================
// 私有 OAuth2 校验与展示标签助手
// ==============================

func defaultOAuthDeviceLabel(clientID string) string {
	switch strings.TrimSpace(clientID) {
	case "verdor-desktop":
		return "VerdorDesktop（纯控制端）"
	case "verdor-cli":
		return "VerdorCLI 终端"
	case "verdor-mobile":
		return "VerdorMobile 移动端"
	default:
		return "控制端网页会话"
	}
}

func isOAuthLoopbackHost(host string) bool {
	trimmed := strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(trimmed, "localhost") {
		return true
	}
	ip := net.ParseIP(trimmed)
	return ip != nil && ip.IsLoopback()
}

func isValidPKCEVerifier(v string) bool {
	if len(v) < oauthMinVerifierLength || len(v) > oauthMaxVerifierLength {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '.' || c == '_' || c == '~' {
			continue
		}
		return false
	}
	return true
}
