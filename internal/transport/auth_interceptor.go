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
// 导出上下文键、JWT 作用域隔离与限流拦截器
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

// ClaimsFromContext 从已鉴权的 RPC 上下文中提取账号身份与作用域声明。
func ClaimsFromContext(ctx context.Context) (*contracts.AuthClaims, bool) {
	claims, ok := ctx.Value(ctxKeyAuthClaims).(*contracts.AuthClaims)
	return claims, ok && claims != nil
}

// InterceptorConfig 聚合鉴权校验器、客户端授权实时核验器与限流器依赖。
type InterceptorConfig struct {
	Signer        contracts.TokenSigner
	GrantVerifier contracts.ClientGrantVerifier
	LoginLimiter  *KeyedLimiter
	MfaLimiter    *KeyedLimiter
	RelayLimiter  *KeyedLimiter
}

// NewAuthAndRateLimitInterceptor 创建统一处理公开路由放行、IP 限流、JWT 验签、四态 scope 硬隔离与账号频控的 Connect 拦截器。
func NewAuthAndRateLimitInterceptor(cfg InterceptorConfig) connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			proc := req.Spec().Procedure

			// 对登录、注册与客户端配对码兑换接口实施基于客户端 IP 的暴力破解防护。
			if proc == hubv1connect.AuthServiceLoginProcedure ||
				proc == hubv1connect.AuthServiceRegisterProcedure ||
				proc == hubv1connect.ClientPairingServiceExchangePairingKeyProcedure {
				if cfg.LoginLimiter != nil && !cfg.LoginLimiter.Allow(ClientIPFromContext(ctx)) {
					return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many authentication requests, please retry later"))
				}
			}

			// 若调用 RefreshToken 时携带了受限 MFA 票据（mfa_enroll / mfa_verify），按硬隔离红线直接拒绝；
			// full 与 client 作用域令牌均允许进入 RefreshToken（client_grant 吊销态在服务层核验）。
			if proc == hubv1connect.AuthServiceRefreshTokenProcedure {
				if token, hasBearer := extractBearerToken(req.Header().Get("Authorization")); hasBearer && cfg.Signer != nil {
					if claims, err := cfg.Signer.VerifyAccessToken(token); err == nil &&
						(claims.Scope == contracts.TokenScopeMfaEnroll || claims.Scope == contracts.TokenScopeMfaVerify) {
						return nil, connect.NewError(connect.CodePermissionDenied, contracts.ErrPermissionDenied)
					}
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

			// 严格实施四态 JWT scope 白名单硬隔离：受限票据与 client 授权绝不允许越权调用管理 RPC。
			if !isProcedureAllowedForScope(proc, claims.Scope) {
				return nil, connect.NewError(connect.CodePermissionDenied, contracts.ErrPermissionDenied)
			}

			// 若为一次性配对签发的客户端会话令牌（scope=client），实时核验所属 client_grant 尚未被吊销。
			if claims.Scope == contracts.TokenScopeClient {
				if cfg.GrantVerifier == nil {
					return nil, connect.NewError(connect.CodeUnauthenticated, contracts.ErrTokenRevoked)
				}
				active, gErr := cfg.GrantVerifier.IsClientGrantActive(ctx, claims.GrantID)
				if gErr != nil {
					return nil, mapDomainError(gErr)
				}
				if !active {
					return nil, connect.NewError(connect.CodeUnauthenticated, contracts.ErrTokenRevoked)
				}
			}

			// 对 MFA 验证与绑定确认接口实施客户端 IP + 账号 ID 双维度防爆破令牌桶限流。
			if isMfaRateLimitedProcedure(proc) && cfg.MfaLimiter != nil {
				ipKey := "ip:" + ClientIPFromContext(ctx)
				userKey := "user:" + claims.UserID
				if !cfg.MfaLimiter.Allow(ipKey) || !cfg.MfaLimiter.Allow(userKey) {
					return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many mfa verification requests, please retry later"))
				}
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
// 私有公开路由表、Scope 白名单与领域错误映射
// ==============================

func isPublicProcedure(procedure string) bool {
	switch procedure {
	case hubv1connect.AuthServiceGetServerPolicyProcedure,
		hubv1connect.AuthServiceRegisterProcedure,
		hubv1connect.AuthServiceLoginProcedure,
		hubv1connect.AuthServiceRefreshTokenProcedure,
		hubv1connect.AuthServiceLogoutProcedure,
		hubv1connect.ClientPairingServiceExchangePairingKeyProcedure:
		return true
	default:
		return false
	}
}

func isProcedureAllowedForScope(procedure string, scope contracts.TokenScope) bool {
	switch scope {
	case contracts.TokenScopeFull:
		return true
	case contracts.TokenScopeClient:
		switch procedure {
		case hubv1connect.NodeDirectoryServiceListMyNodesProcedure,
			hubv1connect.NodeDirectoryServiceOpenRelaySessionProcedure:
			return true
		default:
			return false
		}
	case contracts.TokenScopeMfaEnroll:
		switch procedure {
		case hubv1connect.MfaServiceGetMfaStatusProcedure,
			hubv1connect.MfaServiceBeginTotpEnrollProcedure,
			hubv1connect.MfaServiceConfirmTotpEnrollProcedure,
			hubv1connect.MfaServiceBeginPasskeyRegisterProcedure,
			hubv1connect.MfaServiceFinishPasskeyRegisterProcedure:
			return true
		default:
			return false
		}
	case contracts.TokenScopeMfaVerify:
		switch procedure {
		case hubv1connect.MfaServiceGetMfaStatusProcedure,
			hubv1connect.MfaServiceVerifyTotpProcedure,
			hubv1connect.MfaServiceBeginPasskeyLoginProcedure,
			hubv1connect.MfaServiceFinishPasskeyLoginProcedure,
			hubv1connect.MfaServiceVerifyRecoveryCodeProcedure:
			return true
		default:
			return false
		}
	default:
		return false
	}
}

func isMfaRateLimitedProcedure(procedure string) bool {
	switch procedure {
	case hubv1connect.MfaServiceVerifyTotpProcedure,
		hubv1connect.MfaServiceVerifyRecoveryCodeProcedure,
		hubv1connect.MfaServiceFinishPasskeyLoginProcedure,
		hubv1connect.MfaServiceConfirmTotpEnrollProcedure,
		hubv1connect.MfaServiceFinishPasskeyRegisterProcedure:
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
	case errors.Is(err, contracts.ErrMfaTokenInvalidated):
		return connect.NewError(connect.CodeUnauthenticated, contracts.ErrMfaTokenInvalidated)
	case errors.Is(err, contracts.ErrMfaChallengeExpired):
		return connect.NewError(connect.CodeUnauthenticated, contracts.ErrMfaChallengeExpired)
	case errors.Is(err, contracts.ErrMfaCodeInvalid):
		return connect.NewError(connect.CodeUnauthenticated, contracts.ErrMfaCodeInvalid)
	case errors.Is(err, contracts.ErrUnauthorized):
		return connect.NewError(connect.CodeUnauthenticated, contracts.ErrUnauthorized)
	case errors.Is(err, contracts.ErrNotFound):
		return connect.NewError(connect.CodeNotFound, contracts.ErrNotFound)
	case errors.Is(err, contracts.ErrConflict):
		return connect.NewError(connect.CodeAlreadyExists, contracts.ErrConflict)
	case errors.Is(err, contracts.ErrLastMfaFactor):
		return connect.NewError(connect.CodeFailedPrecondition, contracts.ErrLastMfaFactor)
	case errors.Is(err, contracts.ErrPasskeyUnavailable):
		return connect.NewError(connect.CodeFailedPrecondition, contracts.ErrPasskeyUnavailable)
	case errors.Is(err, contracts.ErrFailedPrecondition):
		return connect.NewError(connect.CodeFailedPrecondition, contracts.ErrFailedPrecondition)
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
