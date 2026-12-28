package transport

import (
	"net/http"
	"net/url"
	"strings"
)

// ==============================
// 导出独立 Web SPA 跨域（CORS）中间件
// ==============================

// CORS 响应头与预检缓存常量（依据 runbook/0001 §2.4 锁定 Connect-Protocol-Version 放行列表，
// 并按 design/0080 增补 X-Verdor-Locale 跨端语言协商请求头）。
const (
	corsAllowMethods  = "GET, POST, OPTIONS"
	corsAllowHeaders  = "Authorization, Content-Type, Connect-Protocol-Version, Connect-Timeout-Ms, X-Verdor-Locale"
	corsExposeHeaders = "Connect-Protocol-Version, Grpc-Status, Grpc-Message"
	corsMaxAgeSeconds = "600"
)

// NewCORSMiddleware 依据精确 Origin 白名单构造 CORS 处理中间件（依据 runbook/0001 §2.4、§3.3 与 design/0080）。
//
// 当 allowedOrigins 为空时仅允许同源请求，所有跨域 OPTIONS 预检返回 403 Forbidden 且不下发任何 Access-Control-Allow-* 头；
// 命中白名单的跨域请求精准回显该 Origin，并放行 Connect Protocol v1 所需的 Authorization、Content-Type、
// Connect-Protocol-Version、Connect-Timeout-Ms 与 X-Verdor-Locale 请求头。
func NewCORSMiddleware(allowedOrigins []string, next http.Handler) http.Handler {
	allowSet := make(map[string]struct{}, len(allowedOrigins))
	for _, raw := range allowedOrigins {
		if canonical, ok := canonicalizeOrigin(raw); ok {
			allowSet[canonical] = struct{}{}
		}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawOrigin := strings.TrimSpace(r.Header.Get("Origin"))
		if rawOrigin == "" {
			next.ServeHTTP(w, r)
			return
		}

		w.Header().Add("Vary", "Origin")

		canonical, valid := canonicalizeOrigin(rawOrigin)
		_, allowed := allowSet[canonical]

		if valid && allowed {
			w.Header().Set("Access-Control-Allow-Origin", rawOrigin)
			w.Header().Set("Access-Control-Allow-Methods", corsAllowMethods)
			w.Header().Set("Access-Control-Allow-Headers", corsAllowHeaders)
			w.Header().Set("Access-Control-Expose-Headers", corsExposeHeaders)
			w.Header().Set("Access-Control-Max-Age", corsMaxAgeSeconds)

			if r.Method == http.MethodOptions {
				w.Header().Add("Vary", "Access-Control-Request-Method")
				w.Header().Add("Vary", "Access-Control-Request-Headers")
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
			return
		}

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ==============================
// 私有 Origin 归一化助手
// ==============================

func canonicalizeOrigin(raw string) (string, bool) {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	if trimmed == "" || trimmed == "*" {
		return "", false
	}
	parsed, err := url.Parse(trimmed)
	if err != nil {
		return "", false
	}
	scheme := strings.ToLower(parsed.Scheme)
	if (scheme != "http" && scheme != "https") || parsed.Host == "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
		return "", false
	}
	return scheme + "://" + strings.ToLower(parsed.Host), true
}
