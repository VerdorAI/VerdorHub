package contracts

import "context"

// ==============================
// 导出持久化仓储接口契约
// ==============================

// UserRepository 定义账号表的持久化访问接口。
type UserRepository interface {
	// CreateUser 创建新账号记录；用户名冲突时返回 [ErrConflict]。
	CreateUser(ctx context.Context, user User) error
	// GetUserByID 按账号 ID 查询账号；不存在时返回 [ErrNotFound]。
	GetUserByID(ctx context.Context, userID string) (*User, error)
	// GetUserByUsername 按归一化用户名查询账号；不存在时返回 [ErrNotFound]。
	GetUserByUsername(ctx context.Context, username string) (*User, error)
	// CountUsers 返回当前已存在的账号总数。
	CountUsers(ctx context.Context) (int64, error)
	// UpdateUserPassword 原子更新指定账号的密码哈希与更新时间。
	UpdateUserPassword(ctx context.Context, userID, passwordHash string, updatedAtMs int64) error
}

// RefreshTokenRepository 定义可轮换刷新令牌表的持久化访问接口。
type RefreshTokenRepository interface {
	// CreateRefreshToken 写入一条新的刷新令牌哈希记录。
	CreateRefreshToken(ctx context.Context, token RefreshToken) error
	// GetRefreshTokenByHash 按 SHA-256 哈希查询刷新令牌；不存在时返回 [ErrNotFound]。
	GetRefreshTokenByHash(ctx context.Context, tokenHash string) (*RefreshToken, error)
	// RotateRefreshToken 在单事务中将旧刷新令牌标记吊销并写入新刷新令牌。
	// 若旧令牌不存在返回 [ErrNotFound]，若旧令牌已被吊销返回 [ErrRefreshTokenReused]。
	RotateRefreshToken(ctx context.Context, oldTokenID string, revokedAtMs int64, next RefreshToken) error
	// RevokeRefreshTokenByHash 按哈希吊销单条刷新令牌（幂等，若已吊销或不存在不报错）。
	RevokeRefreshTokenByHash(ctx context.Context, tokenHash string, revokedAtMs int64) error
	// RevokeRefreshTokenFamily 吊销同一轮换族下的全部未吊销刷新令牌。
	RevokeRefreshTokenFamily(ctx context.Context, familyID string, revokedAtMs int64) error
	// RevokeAllUserRefreshTokens 吊销指定账号名下全部未吊销刷新令牌（改密时调用）。
	RevokeAllUserRefreshTokens(ctx context.Context, userID string, revokedAtMs int64) error
}

// RelayTokenRepository 定义 Relay 中心令牌表的持久化访问接口。
type RelayTokenRepository interface {
	// CreateRelayToken 写入一条新的 Relay 中心令牌脱敏记录。
	CreateRelayToken(ctx context.Context, token RelayToken) error
	// GetRelayTokenByHash 按 SHA-256 哈希查询令牌；不存在时返回 [ErrNotFound]。
	GetRelayTokenByHash(ctx context.Context, tokenHash string) (*RelayToken, error)
	// ListRelayTokensByUser 按创建时间倒序列出指定账号名下全部令牌记录。
	ListRelayTokensByUser(ctx context.Context, userID string) ([]RelayToken, error)
	// RevokeRelayToken 仅当令牌归属 userID 时标记吊销时间；不存在或不属于该用户返回 [ErrNotFound]。
	RevokeRelayToken(ctx context.Context, userID, tokenID string, revokedAtMs int64) error
	// RevokeRelayTokenByID 按令牌 ID 直接吊销（供本机离线 CLI 使用），返回所属 userID；不存在返回 [ErrNotFound]。
	RevokeRelayTokenByID(ctx context.Context, tokenID string, revokedAtMs int64) (string, error)
	// TouchRelayTokenLastUsed 更新指定令牌最近使用时间戳。
	TouchRelayTokenLastUsed(ctx context.Context, tokenID string, usedAtMs int64) error
}

// NodeRepository 定义节点目录表的持久化访问接口。
type NodeRepository interface {
	// UpsertNode 按联合主键 (user_id, daemon_id) 写入或更新节点元数据、公钥与最后活跃时间。
	UpsertNode(ctx context.Context, node NodeRecord) error
	// UpsertNodeAndRotateToken 在单事务中写入或更新节点元数据；
	// 若同一 (user_id, daemon_id) 原先绑定了其他 relay_token_id 且同账号下已无其他节点引用该旧令牌，
	// 则原子吊销该旧令牌并返回被作废的旧令牌 ID。
	UpsertNodeAndRotateToken(ctx context.Context, node NodeRecord) (supersededTokenID string, err error)
	// GetNode 查询指定账号名下的单个节点；不存在返回 [ErrNotFound]。
	GetNode(ctx context.Context, userID, daemonID string) (*NodeRecord, error)
	// ListNodesByUser 列出指定账号名下全部登记节点（按最后活跃时间倒序）。
	ListNodesByUser(ctx context.Context, userID string) ([]NodeRecord, error)
	// DeleteNode 删除指定账号名下的节点记录；不存在返回 [ErrNotFound]。
	DeleteNode(ctx context.Context, userID, daemonID string) error
	// DeleteNodeAndRevokeToken 在单事务中删除指定账号名下的节点记录；
	// 若其关联令牌在同账号下已无其他节点引用，则原子吊销该令牌并返回其 ID（供上层级联断连）。
	DeleteNodeAndRevokeToken(ctx context.Context, userID, daemonID string, revokedAtMs int64) (revokedTokenID string, err error)
	// UpdateNodeLastSeen 更新指定节点的最后活跃时间。
	UpdateNodeLastSeen(ctx context.Context, userID, daemonID string, lastSeenAtMs int64) error
}

// MfaRepository 定义 TOTP、WebAuthn Passkey 与一次性恢复码的持久化访问接口。
type MfaRepository interface {
	// UpsertTotpFactor 写入或覆盖指定账号尚未启用的加密 TOTP 种子；若账号已启用 TOTP 则返回 [ErrConflict]。
	UpsertTotpFactor(ctx context.Context, factor UserTotpFactor) error
	// GetTotpFactor 查询指定账号的 TOTP 因子；不存在时返回 [ErrNotFound]。
	GetTotpFactor(ctx context.Context, userID string) (*UserTotpFactor, error)
	// EnableTotpFactor 在单事务中校验 pending 种子 secret_nonce 一致性（及可选的零活跃因子前提）后原子启用 TOTP。
	// 当 requireNoActiveFactors 为 true 且账号已存在任意活跃因子（已启用 TOTP 或任意 Passkey）时返回 [ErrForbidden]；
	// 当因子不存在返回 [ErrNotFound]，已启用（非 requireNoActiveFactors）返回 [ErrConflict]，
	// 若 pending 种子已被并发替换（secret_nonce 不匹配）返回 [ErrFailedPrecondition]。
	EnableTotpFactor(ctx context.Context, userID string, expectedNonce []byte, verifiedAtMs, lastUsedStep int64, requireNoActiveFactors bool) error
	// AdvanceTotpLastUsedStep 在因子已启用且 step > last_used_step 时原子推进步长；
	// 因子不存在返回 [ErrNotFound]，步长未前进（同窗口重放）返回 [ErrMfaCodeInvalid]。
	AdvanceTotpLastUsedStep(ctx context.Context, userID string, step int64) error
	// DisableTotpFactor 在单事务中按 user_id 串行校验剩余活跃因子数并删除 TOTP：
	// 当 mfaRequired 为 true 且移除后无其它活跃因子时返回 [ErrLastMfaFactor]；
	// 当 mfaRequired 为 false 且移除后活跃因子数归 0 时，在同一事务内清空全部历史恢复码。
	DisableTotpFactor(ctx context.Context, userID string, mfaRequired bool) error
	// DeleteTotpFactor 幂等删除指定账号的 TOTP 因子。
	DeleteTotpFactor(ctx context.Context, userID string) error

	// CreatePasskey 持久化新注册的 WebAuthn Passkey；credential_id 冲突时返回 [ErrConflict]。
	CreatePasskey(ctx context.Context, passkey UserPasskey) error
	// CreatePasskeyIfNoActiveMfa 在单事务中确认账号当前无任何活跃 MFA 因子（TOTP 未启用且 Passkey 数为 0）后写入首个 Passkey；
	// 若已存在任意活跃因子则返回 [ErrForbidden]，credential_id 冲突时返回 [ErrConflict]。
	CreatePasskeyIfNoActiveMfa(ctx context.Context, passkey UserPasskey) error
	// ListPasskeysByUser 按创建时间正序列出指定账号名下全部 Passkey。
	ListPasskeysByUser(ctx context.Context, userID string) ([]UserPasskey, error)
	// UpdatePasskeyUsage 单调更新指定 Passkey 的签名计数、备份状态与最近使用时间；
	// 检测到 sign_count 倒退或非零计数停滞时拒绝更新并返回 [ErrUnauthorized]。
	UpdatePasskeyUsage(ctx context.Context, passkeyID string, signCount uint32, backupState bool, lastUsedAtMs int64) error
	// DeletePasskeyFactor 在单事务中按 user_id 串行校验归属与剩余活跃因子数并删除 Passkey：
	// 不存在或不属于该用户返回 [ErrNotFound]；当 mfaRequired 为 true 且移除后无其它活跃因子时返回 [ErrLastMfaFactor]；
	// 当 mfaRequired 为 false 且移除后活跃因子数归 0 时，在同一事务内清空全部历史恢复码。
	DeletePasskeyFactor(ctx context.Context, userID, passkeyID string, mfaRequired bool) error
	// DeletePasskey 仅当 Passkey 归属 userID 时删除；不存在或不属于该用户返回 [ErrNotFound]。
	DeletePasskey(ctx context.Context, userID, passkeyID string) error

	// ReplaceRecoveryCodes 在单事务中清空账号旧恢复码并写入新签发的一批恢复码哈希。
	ReplaceRecoveryCodes(ctx context.Context, userID string, codes []UserRecoveryCode) error
	// ConsumeRecoveryCode 原子消费指定账号匹配的未使用恢复码（写入 used_at）；
	// 无匹配或已使用时返回 [ErrMfaCodeInvalid]。
	ConsumeRecoveryCode(ctx context.Context, userID, codeHash string, usedAtMs int64) error
	// CountUnusedRecoveryCodes 统计指定账号当前剩余未使用的恢复码数量。
	CountUnusedRecoveryCodes(ctx context.Context, userID string) (int32, error)

	// ResetUserMFA 在单事务中清空指定账号的全部 TOTP、Passkey 与恢复码（供应急 CLI 使用）。
	ResetUserMFA(ctx context.Context, userID string) error
}

// DaemonPairingRepository 定义节点临时配对码及兑换长期 vhub_ 令牌的持久化访问接口。
type DaemonPairingRepository interface {
	// CreateDaemonPairingCode 写入一条新的守护端临时配对码脱敏记录。
	CreateDaemonPairingCode(ctx context.Context, code DaemonPairingCode) error
	// ListDaemonPairingCodesByUser 按创建时间倒序列出指定账号名下全部临时配对记录。
	ListDaemonPairingCodesByUser(ctx context.Context, userID string) ([]DaemonPairingCode, error)
	// RevokeDaemonPairingCode 仅当临时码归属 userID 且尚未兑换时标记吊销；不存在或不属于该用户返回 [ErrNotFound]。
	RevokeDaemonPairingCode(ctx context.Context, userID, linkID string, revokedAtMs int64) error
	// ConsumeDaemonPairingAndCreateRelayToken 在单事务内原子核销有效的临时配对码并写入长期 vhub_ 节点令牌。
	ConsumeDaemonPairingAndCreateRelayToken(
		ctx context.Context,
		codeHash string,
		nowMs int64,
		buildToken func(link DaemonPairingCode) (RelayToken, error),
	) (*User, *RelayToken, error)
}

// OAuthRepository 定义 Hub 自建 OAuth2 + PKCE 授权码与控制端授权记录持久化接口。
type OAuthRepository interface {
	// CreateOAuthAuthCode 写入一条短期一次性 OAuth2 授权码记录。
	CreateOAuthAuthCode(ctx context.Context, authCode OAuthAuthCode) error
	// ConsumeOAuthCodeAndCreateGrant 在单事务内原子消费未过期、未消费且匹配 client_id/redirect_uri 的授权码，
	// 同步创建 oauth_grants 与首条 scope=oauth 刷新令牌（允许调用方传入 verifyChallenge 回调完成 PKCE S256 常量时间比对）。
	ConsumeOAuthCodeAndCreateGrant(
		ctx context.Context,
		codeHash string,
		clientID string,
		redirectURI string,
		nowMs int64,
		verifyChallenge func(storedChallenge, method string) error,
		buildGrantAndRefresh func(authCode OAuthAuthCode) (OAuthGrant, RefreshToken, error),
	) (*User, *OAuthGrant, error)
	// GetOAuthGrantByID 按 ID 查询 OAuth 控制端授权记录；不存在时返回 [ErrNotFound]。
	GetOAuthGrantByID(ctx context.Context, grantID string) (*OAuthGrant, error)
	// ListOAuthGrantsByUser 按创建时间倒序列出指定账号名下全部 OAuth 控制端授权记录。
	ListOAuthGrantsByUser(ctx context.Context, userID string) ([]OAuthGrant, error)
	// RevokeOAuthGrant 在单事务内吊销归属 userID 的 OAuth 控制端授权并作废全部关联 Refresh Token。
	RevokeOAuthGrant(ctx context.Context, userID, grantID string, revokedAtMs int64) error
	// TouchOAuthGrantLastUsed 更新 OAuth 控制端授权最近活跃时间。
	TouchOAuthGrantLastUsed(ctx context.Context, grantID string, usedAtMs int64) error
}

// Store 聚合 VerdorHub 全部持久化仓储能力与生命周期管理。
type Store interface {
	UserRepository
	RefreshTokenRepository
	RelayTokenRepository
	NodeRepository
	MfaRepository
	DaemonPairingRepository
	OAuthRepository
	// Driver 返回当前底层驱动名称（"sqlite" 或 "postgres"）。
	Driver() string
	// Close 优雅关闭底层数据库连接池。
	Close() error
}
