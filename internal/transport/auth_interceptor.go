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

// InterceptorConfig 聚合鉴权校验器、OAuth2 授权核验器、节点长期令牌校验器与限流器依赖。
type InterceptorConfig struct {
	Signer        contracts.TokenSigner        // HS256 JWT 签发与校验器
	OAuthVerifier contracts.OAuthGrantVerifier // OAuth2 控制端授权活跃态核验器
	RelayVerifier contracts.RelayTokenVerifier // 长期 vhub_ 节点令牌核验器
	Users         contracts.UserRepository     // 账号状态查询仓储
	LoginLimiter  *KeyedLimiter                // 按源 IP 的登录/注册/配对兑换限流器
	MfaLimiter    *KeyedLimiter                // 按 IP + user_id 双维度的 MFA 防爆破限流器
	RelayLimiter  *KeyedLimiter                // 按 user_id 的 OpenRelaySession 票据防洪泛限流器
}

// NewAuthAndRateLimitInterceptor 创建统一处理公开路由放行、IP 限流、JWT/vhub_ 验签、
// 四态 scope 硬隔离与账号频控的 Connect 拦截器（依据 design/0033 §三.2 权限收口矩阵）。
func NewAuthAndRateLimitInterceptor(cfg InterceptorConfig) connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			proc := req.Spec().Procedure

			// 对登录、注册与节点临时配对码兑换接口实施基于客户端 IP 的暴力破解防护。
			if proc == hubv1connect.AuthServiceLoginProcedure ||
				proc == hubv1connect.AuthServiceRegisterProcedure ||
				proc == hubv1connect.DaemonPairingServiceExchangeDaemonPairingKeyProcedure {
				if cfg.LoginLimiter != nil && !cfg.LoginLimiter.Allow(ClientIPFromContext(ctx)) {
					return nil, connect.NewError(connect.CodeResourceExhausted, errors.New("too many authentication requests, please retry later"))
				}
			}

			// 若调用 RefreshToken 时携带了受限 MFA 票据（mfa_enroll / mfa_verify）或 vhub_ 节点令牌，按硬隔离红线直接拒绝；
			// full 与 oauth 作用域令牌均允许进入 RefreshToken（oauth_grant 吊销态在服务层核验）。
			if proc == hubv1connect.AuthServiceRefreshTokenProcedure {
				if token, hasBearer := extractBearerToken(req.Header().Get("Authorization")); hasBearer {
					if strings.HasPrefix(token, contracts.RelayTokenPrefix) {
						return nil, connect.NewError(connect.CodePermissionDenied, contracts.ErrPermissionDenied)
					}
					if cfg.Signer != nil {
						if claims, err := cfg.Signer.VerifyAccessToken(token); err == nil &&
							(claims.Scope == contracts.TokenScopeMfaEnroll || claims.Scope == contracts.TokenScopeMfaVerify) {
							return nil, connect.NewError(connect.CodePermissionDenied, contracts.ErrPermissionDenied)
						}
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

			var (
				claims *contracts.AuthClaims
				err    error
			)
			if strings.HasPrefix(token, contracts.RelayTokenPrefix) {
				// 宿主机凭证直连：同一把长期 vhub_ 节点令牌仅允许读取节点目录与开启中继会话，严禁管理 RPC。
				if !isRelayTokenAllowedProcedure(proc) {
					return nil, connect.NewError(connect.CodePermissionDenied, contracts.ErrPermissionDenied)
				}
				if cfg.RelayVerifier == nil || cfg.Users == nil {
					return nil, connect.NewError(connect.CodeInternal, errors.New("relay token verifier unavailable"))
				}
				rt, rErr := cfg.RelayVerifier.VerifyRelayToken(ctx, token)
				if rErr != nil {
					return nil, mapDomainError(rErr)
				}
				user, uErr := cfg.Users.GetUserByID(ctx, rt.UserID)
				if uErr != nil {
					if errors.Is(uErr, contracts.ErrNotFound) {
						return nil, connect.NewError(connect.CodeUnauthenticated, contracts.ErrUnauthorized)
					}
					return nil, mapDomainError(uErr)
				}
				if user.Disabled {
					return nil, connect.NewError(connect.CodePermissionDenied, contracts.ErrPermissionDenied)
				}
				claims = &contracts.AuthClaims{
					UserID:      user.ID,
					Username:    user.Username,
					Role:        user.Role,
					TokenID:     rt.ID,
					IsRelayAuth: true,
				}
			} else {
				if cfg.Signer == nil {
					return nil, connect.NewError(connect.CodeInternal, errors.New("token signer unavailable"))
				}
				claims, err = cfg.Signer.VerifyAccessToken(token)
				if err != nil {
					return nil, mapDomainError(err)
				}

				// 严格实施四态 JWT scope 白名单硬隔离：受限票据与 oauth 控制端绝不允许越权调用管理 RPC。
				if !isProcedureAllowedForScope(proc, claims.Scope) {
					return nil, connect.NewError(connect.CodePermissionDenied, contracts.ErrPermissionDenied)
				}

				// 若为 OAuth2 控制端会话令牌（scope=oauth），实时核验所属 oauth_grant 尚未被吊销。
				if claims.Scope == contracts.TokenScopeOAuth {
					if cfg.OAuthVerifier == nil {
						return nil, connect.NewError(connect.CodeUnauthenticated, contracts.ErrTokenRevoked)
					}
					active, gErr := cfg.OAuthVerifier.IsOAuthGrantActive(ctx, claims.GrantID)
					if gErr != nil {
						return nil, mapDomainError(gErr)
					}
					if !active {
						return nil, connect.NewError(connect.CodeUnauthenticated, contracts.ErrTokenRevoked)
					}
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
		hubv1connect.DaemonPairingServiceExchangeDaemonPairingKeyProcedure:
		return true
	default:
		return false
	}
}

func isRelayTokenAllowedProcedure(procedure string) bool {
	switch procedure {
	case hubv1connect.NodeDirectoryServiceListMyNodesProcedure,
		hubv1connect.NodeDirectoryServiceOpenRelaySessionProcedure:
		return true
	default:
		return false
	}
}

func isProcedureAllowedForScope(procedure string, scope contracts.TokenScope) bool {
	switch scope {
	case contracts.TokenScopeFull:
		return true
	case contracts.TokenScopeOAuth:
		return isRelayTokenAllowedProcedure(procedure)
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
