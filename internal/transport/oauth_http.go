package transport

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出 OAuth2 + PKCE 标准 HTTP 端点处理器
// ==============================

const maxOAuthHTTPBodyBytes = 32 << 10

// OAuthHTTPHandlers 提供 Hub 自建 OAuth2 授权中心的标准 HTTP 端点（POST /oauth/token 与 POST /oauth/revoke，依据 design/0033 §二.3）。
type OAuthHTTPHandlers struct {
	Auth         contracts.AuthService  // 刷新令牌与登出吊销业务服务
	OAuth        contracts.OAuthService // PKCE 授权码兑换与 grant 签发业务服务
	Signer       contracts.TokenSigner  // Access Token 作用域校验器（确保仅放行 scope=oauth）
	LoginLimiter *KeyedLimiter          // 按源 IP 的令牌端点限流器
}

type oauthTokenSuccessResponse struct {
	AccessToken      string `json:"access_token"`
	TokenType        string `json:"token_type"`
	ExpiresIn        int64  `json:"expires_in"`
	AccessExpiresMs  int64  `json:"access_expires_ms"`
	RefreshToken     string `json:"refresh_token"`
	RefreshExpiresMs int64  `json:"refresh_expires_ms"`
	Scope            string `json:"scope"`
	GrantID          string `json:"grant_id,omitempty"`
	UserID           string `json:"user_id,omitempty"`
	Username         string `json:"username,omitempty"`
	Role             string `json:"role,omitempty"`
}

type oauthErrorResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description,omitempty"`
}

// HandleToken 处理 RFC 6749 §4.1.3（authorization_code + PKCE S256）与 §6（refresh_token）标准令牌请求。
func (h *OAuthHTTPHandlers) HandleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST method required")
		return
	}
	if h.LoginLimiter != nil && !h.LoginLimiter.Allow(ClientIPFromContext(r.Context())) {
		writeOAuthError(w, http.StatusTooManyRequests, "temporarily_unavailable", "too many oauth token requests, please retry later")
		return
	}

	params, err := parseOAuthBodyParams(w, r)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}

	grantType := strings.TrimSpace(params["grant_type"])
	if grantType == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "grant_type is required")
		return
	}

	switch grantType {
	case "authorization_code":
		if h.OAuth == nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "oauth service unavailable")
			return
		}
		clientID := strings.TrimSpace(params["client_id"])
		code := strings.TrimSpace(params["code"])
		redirectURI := strings.TrimSpace(params["redirect_uri"])
		codeVerifier := strings.TrimSpace(params["code_verifier"])
		platform := strings.TrimSpace(params["platform"])
		if clientID == "" || code == "" || redirectURI == "" || codeVerifier == "" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "client_id, code, redirect_uri, and code_verifier are required")
			return
		}

		res, exErr := h.OAuth.ExchangeOAuthAuthorizationCode(r.Context(), clientID, code, redirectURI, codeVerifier, platform)
		if exErr != nil {
			writeMappedOAuthDomainError(w, exErr)
			return
		}
		writeOAuthTokenResponse(w, res.Tokens, res.Grant.ID, res.Grant.Scope)

	case "refresh_token":
		if h.Auth == nil || h.Signer == nil {
			writeOAuthError(w, http.StatusInternalServerError, "server_error", "auth service unavailable")
			return
		}
		refreshToken := strings.TrimSpace(params["refresh_token"])
		if refreshToken == "" {
			writeOAuthError(w, http.StatusBadRequest, "invalid_request", "refresh_token is required")
			return
		}
		pair, rErr := h.Auth.RefreshToken(r.Context(), refreshToken)
		if rErr != nil {
			writeMappedOAuthDomainError(w, rErr)
			return
		}
		claims, vErr := h.Signer.VerifyAccessToken(pair.AccessToken)
		if vErr != nil || claims.Scope != contracts.TokenScopeOAuth {
			// /oauth/token 仅向控制端发放 scope=oauth 令牌，禁止借此通道签发全权后台令牌。
			_ = h.Auth.Logout(r.Context(), pair.RefreshToken)
			writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "refresh token is not an oauth grant token")
			return
		}
		writeOAuthTokenResponse(w, pair, claims.GrantID, "relay")

	default:
		writeOAuthError(w, http.StatusBadRequest, "unsupported_grant_type", "unsupported grant_type")
	}
}

// HandleRevoke 处理 RFC 7009 标准令牌吊销请求（作废 OAuth2 Refresh Token；已失效令牌亦按规范幂等返回 200）。
func (h *OAuthHTTPHandlers) HandleRevoke(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		writeOAuthError(w, http.StatusMethodNotAllowed, "invalid_request", "POST method required")
		return
	}
	params, err := parseOAuthBodyParams(w, r)
	if err != nil {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	token := strings.TrimSpace(params["token"])
	if token == "" {
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "token is required")
		return
	}
	if h.Auth == nil {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "auth service unavailable")
		return
	}
	if lErr := h.Auth.Logout(r.Context(), token); lErr != nil &&
		!errors.Is(lErr, contracts.ErrNotFound) &&
		!errors.Is(lErr, contracts.ErrUnauthorized) &&
		!errors.Is(lErr, contracts.ErrTokenRevoked) {
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "failed to revoke token")
		return
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"revoked":true}`))
}

// ==============================
// 私有参数解析与 RFC 6749 响应映射助手
// ==============================

func parseOAuthBodyParams(w http.ResponseWriter, r *http.Request) (map[string]string, error) {
	bodyBytes, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxOAuthHTTPBodyBytes))
	if err != nil {
		return nil, errors.New("request body too large or unreadable")
	}

	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	out := make(map[string]string)

	if mediaType == "application/json" {
		if len(strings.TrimSpace(string(bodyBytes))) == 0 {
			return out, nil
		}
		var raw map[string]any
		if uErr := json.Unmarshal(bodyBytes, &raw); uErr != nil {
			return nil, errors.New("malformed JSON oauth request body")
		}
		for k, v := range raw {
			if str, ok := v.(string); ok {
				out[k] = str
			}
		}
		return out, nil
	}

	values, pErr := url.ParseQuery(string(bodyBytes))
	if pErr != nil {
		return nil, errors.New("malformed form-urlencoded oauth request body")
	}
	for k, vals := range values {
		if len(vals) > 0 {
			out[k] = vals[0]
		}
	}
	return out, nil
}

func writeOAuthTokenResponse(w http.ResponseWriter, pair contracts.AuthTokenPair, grantID, scope string) {
	nowMs := time.Now().UTC().UnixMilli()
	expiresIn := (pair.AccessExpiresMs - nowMs) / 1000
	if expiresIn < 1 {
		expiresIn = 1
	}
	if strings.TrimSpace(scope) == "" {
		scope = "relay"
	}

	payload := oauthTokenSuccessResponse{
		AccessToken:      pair.AccessToken,
		TokenType:        "Bearer",
		ExpiresIn:        expiresIn,
		AccessExpiresMs:  pair.AccessExpiresMs,
		RefreshToken:     pair.RefreshToken,
		RefreshExpiresMs: pair.RefreshExpiresMs,
		Scope:            scope,
		GrantID:          grantID,
		UserID:           pair.User.ID,
		Username:         pair.User.Username,
		Role:             string(pair.User.Role),
	}

	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeMappedOAuthDomainError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, contracts.ErrInvalidArgument):
		writeOAuthError(w, http.StatusBadRequest, "invalid_request", "invalid oauth request parameter")
	case errors.Is(err, contracts.ErrUnauthorized),
		errors.Is(err, contracts.ErrFailedPrecondition),
		errors.Is(err, contracts.ErrTokenRevoked),
		errors.Is(err, contracts.ErrRefreshTokenReused):
		writeOAuthError(w, http.StatusBadRequest, "invalid_grant", "invalid, expired, or revoked oauth grant")
	case errors.Is(err, contracts.ErrPermissionDenied):
		writeOAuthError(w, http.StatusForbidden, "access_denied", "oauth client access denied")
	default:
		writeOAuthError(w, http.StatusInternalServerError, "server_error", "internal oauth server error")
	}
}

func writeOAuthError(w http.ResponseWriter, status int, code, description string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(oauthErrorResponse{
		Error:            code,
		ErrorDescription: description,
	})
}
