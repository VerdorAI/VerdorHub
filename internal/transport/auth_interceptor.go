package transport

import (
	"context"
	"errors"
	"strings"

	"connectrpc.com/connect"
	"github.com/VerdorAI/VerdorHub/gen/verdor/hub/v1/hubv1connect"
	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出上下文键、JWT 鉴权与限流拦截器
// ==============================

type ctxKey uint8

const (
	ctxKeyAuthClaims ctxKey = iota + 1
	ctxKeyClientIP
)

// WithClientIP 将解析后的客户端 IP 写入请求上下文，供 RPC 限流拦截器读取。
func WithClientIP(ctx context.Context, ip string) context.Context {
	return context.WithValue(ctx, ctxKeyClientIP, ip)
}

// ClientIPFromContext 从请求上下文读取客户端 IP。
func ClientIPFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(ctxKeyClientIP).(string); ok && v != "" {
		return v
	}
	return "unknown"
}

// ClaimsFromContext 从已鉴权的 RPC 上下文中提取账号身份声明。
func ClaimsFromContext(ctx context.Context) (*contracts.AuthClaims, bool) {
	claims, ok := ctx.Value(ctxKeyAuthClaims).(*contracts.AuthClaims)
	return claims, ok && claims != nil
}

// InterceptorConfig 聚合鉴权校验器与限流器依赖。
type InterceptorConfig struct {
	Signer       contracts.TokenSigner
	LoginLimiter *KeyedLimiter
	RelayLimiter *KeyedLimiter
}

// NewAuthAndRateLimitInterceptor 创建统一处理公开路由放行、IP 限流、JWT 验签与账号频控的 Connect 拦截器。
func NewAuthAndRateLimitInterceptor(cfg InterceptorConfig) connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			proc := req.Spec().Procedure

			// 对登录与注册接口实施基于客户端 IP 的暴力破解防护。
			if proc == hubv1connect.AuthServiceLoginProcedure || proc == hubv1connect.AuthServiceRegisterProcedure {
				if cfg.LoginLimiter != nil && !cfg.LoginLimiter.Allow(ClientIPFromContext(ctx)) {
					return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many authentication requests, please retry later"))
				}
			}

			if isPublicProcedure(proc) {
				return next(ctx, req)
			}

			token, ok := extractBearerToken(req.Header().Get("Authorization"))
			if !ok {
				return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("missing or malformed bearer token"))
			}
			if cfg.Signer == nil {
				return nil, connect.NewError(connect.CodeInternal, errors.New("token signer unavailable"))
			}

			claims, err := cfg.Signer.VerifyAccessToken(token)
			if err != nil {
				return nil, mapDomainError(err)
			}

			// 对 OpenRelaySession 实施基于账号 ID 的票据防洪泛限流。
			if proc == hubv1connect.NodeDirectoryServiceOpenRelaySessionProcedure {
				if cfg.RelayLimiter != nil && !cfg.RelayLimiter.Allow(claims.UserID) {
					return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many relay session requests, please retry later"))
				}
			}

			authedCtx := context.WithValue(ctx, ctxKeyAuthClaims, claims)
			return next(authedCtx, req)
		}
	}
}

// ==============================
// 私有公开路由表、Bearer 提取与领域错误映射
// ==============================

func isPublicProcedure(procedure string) bool {
	switch procedure {
	case hubv1connect.AuthServiceGetServerPolicyProcedure,
		hubv1connect.AuthServiceRegisterProcedure,
		hubv1connect.AuthServiceLoginProcedure,
		hubv1connect.AuthServiceRefreshTokenProcedure,
		hubv1connect.AuthServiceLogoutProcedure:
		return true
	default:
		return false
	}
}

func extractBearerToken(header string) (string, bool) {
	trimmed := strings.TrimSpace(header)
	if len(trimmed) < 7 {
		return "", false
	}
	if !strings.EqualFold(trimmed[:7], "Bearer ") {
		return "", false
	}
	token := strings.TrimSpace(trimmed[7:])
	return token, token != ""
}

func mapDomainError(err error) error {
	if err == nil {
		return nil
	}
	switch {
	case errors.Is(err, contracts.ErrInvalidArgument):
		return connect.NewError(connect.CodeInvalidArgument, contracts.ErrInvalidArgument)
	case errors.Is(err, contracts.ErrRegistrationClosed):
		return connect.NewError(connect.CodePermissionDenied, contracts.ErrRegistrationClosed)
	case errors.Is(err, contracts.ErrPermissionDenied):
		return connect.NewError(connect.CodePermissionDenied, contracts.ErrPermissionDenied)
	case errors.Is(err, contracts.ErrRefreshTokenReused):
		return connect.NewError(connect.CodeUnauthenticated, contracts.ErrRefreshTokenReused)
	case errors.Is(err, contracts.ErrTokenRevoked):
		return connect.NewError(connect.CodeUnauthenticated, contracts.ErrTokenRevoked)
	case errors.Is(err, contracts.ErrUnauthorized):
		return connect.NewError(connect.CodeUnauthenticated, contracts.ErrUnauthorized)
	case errors.Is(err, contracts.ErrNotFound):
		return connect.NewError(connect.CodeNotFound, contracts.ErrNotFound)
	case errors.Is(err, contracts.ErrConflict):
		return connect.NewError(connect.CodeAlreadyExists, contracts.ErrConflict)
	case errors.Is(err, contracts.ErrNodeOffline):
		return connect.NewError(connect.CodeFailedPrecondition, contracts.ErrNodeOffline)
	case errors.Is(err, contracts.ErrTunnelQuotaExceeded):
		return connect.NewError(connect.CodeResourceExhausted, contracts.ErrTunnelQuotaExceeded)
	case errors.Is(err, contracts.ErrPairTimeout):
		return connect.NewError(connect.CodeDeadlineExceeded, contracts.ErrPairTimeout)
	default:
		return connect.NewError(connect.CodeInternal, errors.New("internal server error"))
	}
}
