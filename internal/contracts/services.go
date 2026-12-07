package contracts

import (
	"context"
	"time"
)

// ==============================
// 导出跨层业务与中继协同接口
// ==============================

// TokenSigner 抽象短期 JWT Access Token 与受限 MFA 票据的签发、校验与作废能力。
type TokenSigner interface {
	// SignAccessToken 为指定账号签发正式（scope=full）短期 JWT Access Token。
	SignAccessToken(user User) (token string, expiresAtMs int64, err error)
	// SignOAuthToken 为纯控制端 OAuth2（scope=oauth）签发绑定 grant_id 的短期 JWT Access Token。
	SignOAuthToken(user User, grantID string) (token string, expiresAtMs int64, err error)
	// SignScopedToken 为指定账号按给定作用域与有效期签发 JWT（如 mfa_verify / mfa_enroll）。
	SignScopedToken(user User, scope TokenScope, ttl time.Duration) (token string, expiresAtMs int64, err error)
	// VerifyAccessToken 校验 JWT 签名、时效与作废状态并解析出含作用域的 [AuthClaims]。
	VerifyAccessToken(token string) (*AuthClaims, error)
	// RecordMfaFailure 记录受限 MFA 票据的一次验证失败；达到阈值时自动作废该票据并返回 true。
	RecordMfaFailure(tokenID string, expiresAtMs int64) (invalidated bool)
	// TryConsumeMfaToken 原子裁决并一次性消费受限 MFA 票据（jti）：
	// 仅当该票据尚未作废、尚未消费、未超过失败上限且未过期时标记已消费并返回 true，否则返回 false。
	TryConsumeMfaToken(tokenID string, expiresAtMs int64) (consumed bool)
	// InvalidateToken 主动将指定 jti 标记为已作废（用于一次性消费或安全吊销）。
	InvalidateToken(tokenID string, expiresAtMs int64)
}

// RelayTokenVerifier 供控制面 WebSocket 握手校验 Daemon 提交的 vhub_* 令牌。
type RelayTokenVerifier interface {
	// VerifyRelayToken 核验明文 Relay 中心令牌是否有效、未吊销且未过期，返回对应脱敏记录。
	VerifyRelayToken(ctx context.Context, plaintext string) (*RelayToken, error)
}

// RelayControlNotifier 供令牌吊销与节点解绑逻辑即时通知中继控制面踢下线。
type RelayControlNotifier interface {
	// DisconnectByTokenID 向所有使用指定令牌在线的 Daemon 发送 RevokeNotice 并关闭控制连接及关联隧道。
	DisconnectByTokenID(tokenID string, reason RevokeReason) int
	// DisconnectNode 向指定账号下的目标 Daemon 发送 RevokeNotice 并关闭控制连接及关联隧道。
	DisconnectNode(userID, daemonID string, reason RevokeReason) bool
}

// OnlineNodeRegistry 提供内存活跃节点只读快照查询能力。
type OnlineNodeRegistry interface {
	// GetOnlineNode 返回指定节点当前的实时在线快照；离线时返回 (zero, false)。
	GetOnlineNode(userID, daemonID string) (OnlineNodeSnapshot, bool)
	// ListOnlineNodesByUser 返回指定账号当前所有在线节点映射（键为 daemon_id）。
	ListOnlineNodesByUser(userID string) map[string]OnlineNodeSnapshot
}

// RelaySessionOpener 抽象向在线 Daemon 发起一次性中继票据调度与建连的能力。
type RelaySessionOpener interface {
	// OpenSession 为指定在线节点签发双侧一次性票据，并通过控制连接向 Daemon 推送 ConnectRequest。
	// 若节点离线返回 [ErrNodeOffline]，若账号并发隧道超限返回 [ErrTunnelQuotaExceeded]。
	OpenSession(ctx context.Context, userID, daemonID string) (RelaySessionInfo, error)
}

// AuthService 定义账号策略、注册、登录、刷新与改密业务接口。
type AuthService interface {
	// GetServerPolicy 返回当前实例注册策略、主账号初始化状态、MFA 策略、Passkey 开关与版本号。
	GetServerPolicy(ctx context.Context) (ServerPolicy, error)
	// InitOwner 在首次部署时创建唯一主账号（仅限 CLI 或启动引导调用）。
	InitOwner(ctx context.Context, username, password string) (User, error)
	// Register 按当前注册策略注册新账号；在非强制 MFA 模式下返回双令牌，
	// 在强制 MFA 模式下仅创建账号并返回 nil（要求随后走 Login 进入 mfa_setup_required 绑定流）。
	Register(ctx context.Context, username, password string) (*AuthTokenPair, error)
	// Login 核验用户名与密码，按 MFA 策略与绑定状态返回正式双令牌或受限 MFA 临时票据。
	Login(ctx context.Context, username, password string) (LoginResult, error)
	// RefreshToken 轮换有效 Refresh Token；若检测到重放则整族吊销并返回 [ErrRefreshTokenReused]。
	RefreshToken(ctx context.Context, refreshToken string) (AuthTokenPair, error)
	// Logout 吊销单条 Refresh Token。
	Logout(ctx context.Context, refreshToken string) error
	// ChangePassword 校验旧密码后更新新密码，并吊销该账号全部历史 Refresh Token。
	ChangePassword(ctx context.Context, userID, currentPassword, newPassword string) error
}

// MfaService 定义二次验证（TOTP、WebAuthn Passkey 与一次性恢复码）绑定、验证与管理业务接口。
type MfaService interface {
	// GetMfaStatus 查询当前账号的 MFA 绑定状态、已注册 Passkey 列表、剩余恢复码数与可用方式。
	GetMfaStatus(ctx context.Context, userID string) (MfaStatus, error)
	// BeginTotpEnroll 为账号生成新的加密 TOTP 种子并返回一次性 Base32 密钥与 otpauth URI。
	BeginTotpEnroll(ctx context.Context, userID string) (TotpEnrollment, error)
	// ConfirmTotpEnroll 校验 6 位 TOTP 动态码完成绑定；首次启用时签发 10 组恢复码，
	// 若由 mfa_enroll 令牌触发则同步签发正式会话令牌并作废原受限票据。
	ConfirmTotpEnroll(ctx context.Context, claims AuthClaims, code string) (ConfirmTotpResult, error)
	// DisableTotp 在核验二次确认凭证后关闭 TOTP；强制策略下若无其它活跃因子则返回 [ErrLastMfaFactor]。
	DisableTotp(ctx context.Context, userID, currentPassword, totpCode string) error
	// VerifyTotp 校验 6 位动态码（含防重放推进），通过后签发正式会话令牌并作废原 mfa_verify 票据。
	VerifyTotp(ctx context.Context, claims AuthClaims, code string) (AuthTokenPair, error)
	// VerifyRecoveryCode 原子消费一次性恢复码，通过后签发正式会话令牌并作废原 mfa_verify 票据。
	VerifyRecoveryCode(ctx context.Context, claims AuthClaims, code string) (AuthTokenPair, error)
	// BeginPasskeyRegister 启动 WebAuthn Passkey 注册并返回一次性挑战 ID 与标准 CreationOptions JSON。
	BeginPasskeyRegister(ctx context.Context, userID, label string) (PasskeyChallenge, error)
	// FinishPasskeyRegister 核验 WebAuthn 注册响应并持久化公钥凭据；
	// 首次启用时签发恢复码，若由 mfa_enroll 令牌触发则同步签发正式会话令牌。
	FinishPasskeyRegister(ctx context.Context, claims AuthClaims, challengeID, label, credentialJSON string) (FinishPasskeyRegisterResult, error)
	// BeginPasskeyLogin 启动 WebAuthn Passkey 登录验证并返回一次性挑战 ID 与标准 RequestOptions JSON。
	BeginPasskeyLogin(ctx context.Context, claims AuthClaims) (PasskeyChallenge, error)
	// FinishPasskeyLogin 核验 WebAuthn 断言与 SignCount 后更新计数，签发正式会话令牌并作废原 mfa_verify 票据。
	FinishPasskeyLogin(ctx context.Context, claims AuthClaims, challengeID, credentialJSON string) (AuthTokenPair, error)
	// DeletePasskey 移除账号名下指定 Passkey；强制策略下若为最后一个活跃因子则返回 [ErrLastMfaFactor]。
	DeletePasskey(ctx context.Context, userID, passkeyID string) error
	// RegenerateRecoveryCodes 在核验二次确认凭证后覆盖签发 10 组新的一次性恢复码。
	RegenerateRecoveryCodes(ctx context.Context, userID, currentPassword, totpCode string) ([]string, error)
}

// RelayTokenService 定义长期 vhub_ 节点令牌的列表查询与吊销业务接口（签发统一走 DaemonPairingService）。
type RelayTokenService interface {
	RelayTokenVerifier
	// ListRelayTokens 列出指定账号名下全部令牌的脱敏元数据。
	ListRelayTokens(ctx context.Context, userID string) ([]RelayToken, error)
	// RevokeRelayToken 吊销归属指定账号的令牌并即时踢下线关联在线 Daemon。
	RevokeRelayToken(ctx context.Context, userID, tokenID string) error
	// RevokeRelayTokenByID 离线 CLI 按令牌 ID 吊销令牌。
	RevokeRelayTokenByID(ctx context.Context, tokenID string) error
}

// NodeDirectoryService 定义账号名下节点目录与中继接入业务接口。
type NodeDirectoryService interface {
	// ListMyNodes 融合持久化目录与内存实时在线态，列出当前账号名下所有节点。
	ListMyNodes(ctx context.Context, userID string) ([]NodeView, error)
	// RemoveMyNode 解绑删除指定节点记录并立即踢下线在线控制连接。
	RemoveMyNode(ctx context.Context, userID, daemonID string) error
	// OpenRelaySession 申请接入当前账号名下指定在线节点的一次性中继会话。
	OpenRelaySession(ctx context.Context, userID, daemonID string) (RelaySessionInfo, error)
}

// DaemonPairingService 定义唯一节点令牌的临时签发与长期 vhub_ 兑换业务接口。
type DaemonPairingService interface {
	// CreateDaemonPairingLink 创建短期一次性临时节点配对码（默认 10 分钟），明文仅本次返回一次。
	CreateDaemonPairingLink(ctx context.Context, userID, label string, ttlSec int64) (CreatedDaemonPairingLink, error)
	// ListDaemonPairingLinks 列出指定账号名下全部节点临时配对链接记录。
	ListDaemonPairingLinks(ctx context.Context, userID string) ([]DaemonPairingCode, error)
	// RevokeDaemonPairingLink 主动吊销尚未兑换的临时节点配对码。
	RevokeDaemonPairingLink(ctx context.Context, userID, linkID string) error
	// ExchangeDaemonPairingKey 免前置登录原子核销临时配对码，生成并返还唯一长期 vhub_ 节点令牌。
	ExchangeDaemonPairingKey(ctx context.Context, pairingCode, daemonID, hostname, osArch, label string) (ExchangeDaemonPairingResult, error)
}

// OAuthGrantVerifier 供鉴权拦截器实时校验 scope=oauth 对应的控制端授权是否仍活跃未吊销。
type OAuthGrantVerifier interface {
	// IsOAuthGrantActive 检查指定 oauth_grant 是否存在且未被吊销。
	IsOAuthGrantActive(ctx context.Context, grantID string) (bool, error)
}

// OAuthService 定义 Hub 自建 OAuth2 + PKCE 授权中心业务接口（服务纯控制机与手机端）。
type OAuthService interface {
	OAuthGrantVerifier
	// ValidateAuthorizeRequest 校验 OAuth2 公开 client_id、PKCE S256 与允许的 redirect_uri 白名单。
	ValidateAuthorizeRequest(clientID, redirectURI, codeChallenge, codeChallengeMethod string) error
	// CreateOAuthAuthorizationCode 为已登录网页管理端签发 120 秒一次性 OAuth2 授权码与完整安全 redirect_to。
	CreateOAuthAuthorizationCode(
		ctx context.Context,
		userID, clientID, redirectURI, codeChallenge, codeChallengeMethod, state, scope, deviceName string,
	) (CreatedOAuthAuthCode, error)
	// ExchangeOAuthAuthorizationCode 核验 PKCE code_verifier 并一次性消费授权码，建 oauth_grants 后签发 scope=oauth 双令牌。
	ExchangeOAuthAuthorizationCode(
		ctx context.Context,
		clientID, code, redirectURI, codeVerifier, platform string,
	) (OAuthTokenExchangeResult, error)
	// ListOAuthGrants 列出指定账号名下全部已授权控制端设备列表。
	ListOAuthGrants(ctx context.Context, userID string) ([]OAuthGrant, error)
	// RevokeOAuthGrant 吊销归属指定账号的 OAuth2 控制端授权并连带作废全部关联 Refresh Token。
	RevokeOAuthGrant(ctx context.Context, userID, grantID string) error
}
