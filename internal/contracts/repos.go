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
	// GetNode 查询指定账号名下的单个节点；不存在返回 [ErrNotFound]。
	GetNode(ctx context.Context, userID, daemonID string) (*NodeRecord, error)
	// ListNodesByUser 列出指定账号名下全部登记节点（按最后活跃时间倒序）。
	ListNodesByUser(ctx context.Context, userID string) ([]NodeRecord, error)
	// DeleteNode 删除指定账号名下的节点记录；不存在返回 [ErrNotFound]。
	DeleteNode(ctx context.Context, userID, daemonID string) error
	// UpdateNodeLastSeen 更新指定节点的最后活跃时间。
	UpdateNodeLastSeen(ctx context.Context, userID, daemonID string, lastSeenAtMs int64) error
}

// Store 聚合 VerdorHub 全部持久化仓储能力与生命周期管理。
type Store interface {
	UserRepository
	RefreshTokenRepository
	RelayTokenRepository
	NodeRepository
	// Driver 返回当前底层驱动名称（"sqlite" 或 "postgres"）。
	Driver() string
	// Close 优雅关闭底层数据库连接池。
	Close() error
}
