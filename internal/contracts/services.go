package contracts

import "context"

// ==============================
// 导出跨层业务与中继协同接口
// ==============================

// TokenSigner 抽象短期 JWT Access Token 的签发与校验能力。
type TokenSigner interface {
	// SignAccessToken 为指定账号签发短期 JWT Access Token，返回签名串与过期 Unix 毫秒时间戳。
	SignAccessToken(user User) (token string, expiresAtMs int64, err error)
	// VerifyAccessToken 校验 JWT 签名与时效并解析出 [AuthClaims]。
	VerifyAccessToken(token string) (*AuthClaims, error)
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
	// GetServerPolicy 返回当前实例注册策略、是否已初始化主账号与版本号。
	GetServerPolicy(ctx context.Context) (ServerPolicy, error)
	// InitOwner 在首次部署时创建唯一主账号（仅限 CLI 或启动引导调用）。
	InitOwner(ctx context.Context, username, password string) (User, error)
	// Register 按当前注册策略注册新账号并返回双令牌。
	Register(ctx context.Context, username, password string) (AuthTokenPair, error)
	// Login 核验用户名与密码并签发双令牌。
	Login(ctx context.Context, username, password string) (AuthTokenPair, error)
	// RefreshToken 轮换有效 Refresh Token；若检测到重放则整族吊销并返回 [ErrRefreshTokenReused]。
	RefreshToken(ctx context.Context, refreshToken string) (AuthTokenPair, error)
	// Logout 吊销单条 Refresh Token。
	Logout(ctx context.Context, refreshToken string) error
	// ChangePassword 校验旧密码后更新新密码，并吊销该账号全部历史 Refresh Token。
	ChangePassword(ctx context.Context, userID, currentPassword, newPassword string) error
}

// RelayTokenService 定义 Relay 中心令牌管理业务接口。
type RelayTokenService interface {
	RelayTokenVerifier
	// CreateRelayToken 为指定账号签发新的 vhub_* 令牌，明文仅本次返回。
	CreateRelayToken(ctx context.Context, userID, label string, expiresInSec int64) (CreatedRelayToken, error)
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
