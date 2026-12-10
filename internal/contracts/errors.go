package contracts

import "errors"

// ==============================
// 导出领域哨兵错误定义
// ==============================

// 领域语义哨兵错误集合（依据 design/0004 与 design/0033 边界，由 transport 层映射为 Connect/gRPC 与 OAuth2 状态码）。
var (
	// ErrNotFound 表示请求的账号、令牌、节点或票据不存在。
	ErrNotFound = errors.New("verdor hub: resource not found")
	// ErrConflict 表示资源违反唯一性约束（如重复用户名或唯一主账号已存在）。
	ErrConflict = errors.New("verdor hub: resource conflict")
	// ErrUnauthorized 表示凭证缺失、格式非法、密码错误或令牌无效/已过期。
	ErrUnauthorized = errors.New("verdor hub: unauthorized")
	// ErrPermissionDenied 表示当前策略或角色不允许执行目标操作。
	ErrPermissionDenied = errors.New("verdor hub: permission denied")
	// ErrForbidden 是 ErrPermissionDenied 的语义别名，表示因安全策略或作用域前提不满足被拒绝（映射到 PERMISSION_DENIED）。
	ErrForbidden = ErrPermissionDenied
	// ErrInvalidArgument 表示调用方传入的参数不满足字段格式或边界约束。
	ErrInvalidArgument = errors.New("verdor hub: invalid argument")
	// ErrNodeOffline 表示目标 Daemon 节点当前未持有活跃的控制连接。
	ErrNodeOffline = errors.New("verdor hub: target daemon node is offline")
	// ErrTunnelQuotaExceeded 表示当前账号已达到最大并发中继隧道数上限。
	ErrTunnelQuotaExceeded = errors.New("verdor hub: concurrent relay tunnel quota exceeded")
	// ErrTokenRevoked 表示使用的 Relay 中心令牌或 Refresh Token 已被吊销。
	ErrTokenRevoked = errors.New("verdor hub: token revoked")
	// ErrRegistrationClosed 表示 Hub 当前处于唯一账号模式，禁止公开注册。
	ErrRegistrationClosed = errors.New("verdor hub: registration is closed in single-owner mode")
	// ErrRefreshTokenReused 表示检测到已吊销的 Refresh Token 被重放，已触发整族吊销。
	ErrRefreshTokenReused = errors.New("verdor hub: refresh token reuse detected")
	// ErrPairTimeout 表示中继盲转发一侧连入后超过配对窗口仍未等到对端到达。
	ErrPairTimeout = errors.New("verdor hub: relay pair timeout")
	// ErrConfigInvalid 表示配置文件或环境变量参数存在非法值或缺失必填项。
	ErrConfigInvalid = errors.New("verdor hub: invalid configuration")
	// ErrSymlinkForbidden 表示目标路径或其父目录为符号链接，被安全红线拒绝。
	ErrSymlinkForbidden = errors.New("verdor hub: symlink path is forbidden")
	// ErrFailedPrecondition 表示当前账号或实例状态不满足执行目标操作的前置条件。
	ErrFailedPrecondition = errors.New("verdor hub: failed precondition")
	// ErrLastMfaFactor 表示在强制 MFA 策略下禁止移除账号名下最后一个活跃二次验证因子。
	ErrLastMfaFactor = errors.New("verdor hub: cannot remove the last active MFA factor while MFA is required")
	// ErrPasskeyUnavailable 表示服务端未配置 WebAuthn RP 参数，当前不可使用 Passkey。
	ErrPasskeyUnavailable = errors.New("verdor hub: passkey authentication is not configured on this server")
	// ErrMfaCodeInvalid 表示提交的动态验证码、恢复码或 WebAuthn 响应无效或已被重放使用。
	ErrMfaCodeInvalid = errors.New("verdor hub: invalid or already used verification code")
	// ErrMfaTokenInvalidated 表示受限 MFA 票据因验证失败次数过多或已被消费而作废。
	ErrMfaTokenInvalidated = errors.New("verdor hub: mfa token invalidated")
	// ErrMfaChallengeExpired 表示 WebAuthn 挑战已过期、不存在或已被一次性消费。
	ErrMfaChallengeExpired = errors.New("verdor hub: mfa challenge expired or invalid")
)
