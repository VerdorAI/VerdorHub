package contracts

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// ==============================
// 导出常量、枚举与领域实体类型
// ==============================

// 固定协议路径、令牌前缀与密码学长度常量。
const (
	// RelayTokenPrefix 锁定 Relay 中心令牌明文前缀（符合 spec/0004 品牌标识规范）。
	RelayTokenPrefix = "vhub_"
	// RefreshTokenPrefix 锁定用户 Refresh Token 明文前缀。
	RefreshTokenPrefix = "vhr_"
	// Curve25519PubKeyLen 锁定 Noise NK 使用的 Curve25519 公钥精确字节长度。
	Curve25519PubKeyLen = 32
	// RelayClientWSPath 锁定客户端盲转发 WebSocket 固定路径。
	RelayClientWSPath = "/bridge/v1/relay/client"
	// RelayDaemonDataWSPath 锁定 Daemon 盲转发数据 WebSocket 固定路径。
	RelayDaemonDataWSPath = "/bridge/v1/relay/daemon/data"
	// RelayDaemonControlWSPath 锁定 Daemon 常驻控制 WebSocket 固定路径。
	RelayDaemonControlWSPath = "/bridge/v1/relay/daemon/control"
	// WSCloseCodePairTimeout 锁定半开配对超时专用 WebSocket 关闭码。
	WSCloseCodePairTimeout = 4408
)

// RegistrationMode 描述 Hub 实例的账号注册开放模式。
type RegistrationMode string

const (
	// RegistrationModeClosedSingleOwner 仅允许部署者初始化唯一主账号，关闭公开注册（默认推荐）。
	RegistrationModeClosedSingleOwner RegistrationMode = "closed_single_owner"
	// RegistrationModeOpen 允许外部用户自助注册独立账号，各账号资源按 user_id 隔离。
	RegistrationModeOpen RegistrationMode = "open"
)

// Valid 校验注册模式是否为受支持的枚举值。
func (m RegistrationMode) Valid() bool {
	return m == RegistrationModeClosedSingleOwner || m == RegistrationModeOpen
}

// UserRole 表示账号在 Hub 内的角色定位。
type UserRole string

const (
	// UserRoleOwner 表示部署者主账号角色。
	UserRoleOwner UserRole = "owner"
	// UserRoleUser 表示开放注册模式下的普通独立账号角色。
	UserRoleUser UserRole = "user"
)

// RevokeReason 表示 Hub 主动断开 Daemon 控制连接的原因码。
type RevokeReason string

const (
	// RevokeReasonTokenRevoked 表示该控制连接所使用的 Relay 中心令牌已被吊销。
	RevokeReasonTokenRevoked RevokeReason = "token_revoked"
	// RevokeReasonNodeRemoved 表示该节点已被账号持有者解绑删除。
	RevokeReasonNodeRemoved RevokeReason = "node_removed"
	// RevokeReasonReplacedByNewConnection 表示同一节点建立了更高 conn_gen 的新控制连接。
	RevokeReasonReplacedByNewConnection RevokeReason = "replaced_by_new_connection"
)

// RelaySide 区分 1:1 盲转发会话的两端角色。
type RelaySide string

const (
	// RelaySideClient 表示发起远控接入的客户端一侧。
	RelaySideClient RelaySide = "client"
	// RelaySideDaemon 表示响应调度反向拨入的 Daemon 一侧。
	RelaySideDaemon RelaySide = "daemon"
)

// User 对应数据库 users 表中的账号实体（不含明文密码）。
type User struct {
	ID           string   // 账号唯一 UUID
	Username     string   // 归一化（小写去首尾空白）的唯一用户名
	PasswordHash string   // Argon2id PHC 编码密码哈希
	Role         UserRole // 账号角色（owner / user）
	Disabled     bool     // 是否被禁用
	CreatedAtMs  int64    // 创建时间（Unix 毫秒）
	UpdatedAtMs  int64    // 最近更新时间（Unix 毫秒）
}

// RefreshToken 对应数据库 refresh_tokens 表中的可轮换刷新令牌记录。
type RefreshToken struct {
	ID          string // 刷新令牌记录 UUID
	UserID      string // 所属账号 ID
	FamilyID    string // 同一次登录派生出的轮换族 ID（重放检测整族吊销）
	TokenHash   string // 明文 Refresh Token 的 SHA-256 十六进制哈希
	ExpiresAtMs int64  // 绝对过期时间（Unix 毫秒）
	RevokedAtMs int64  // 吊销时间（Unix 毫秒，0 表示未吊销）
	CreatedAtMs int64  // 创建时间（Unix 毫秒）
}

// RelayToken 对应数据库 relay_tokens 表中的 Relay 中心令牌脱敏记录。
type RelayToken struct {
	ID           string // 令牌唯一 UUID
	UserID       string // 所属账号 ID
	Label        string // 用户可读备注名（如 mac-studio）
	TokenPrefix  string // 脱敏展示前缀（如 vhub_Ab12Cd34）
	TokenHash    string // 明文令牌的 SHA-256 十六进制哈希
	ExpiresAtMs  int64  // 过期时间（Unix 毫秒，0 表示永不过期）
	RevokedAtMs  int64  // 吊销时间（Unix 毫秒，0 表示未吊销）
	LastUsedAtMs int64  // 最近一次用于控制连接认证的时间（Unix 毫秒）
	CreatedAtMs  int64  // 创建时间（Unix 毫秒）
}

// CreatedRelayToken 封装令牌创建成功后的返回值，PlaintextToken 仅此一次返回。
type CreatedRelayToken struct {
	Token          RelayToken // 已落盘的脱敏令牌记录
	PlaintextToken string     // 完整 vhub_* 明文令牌（仅创建时返回）
}

// NodeKey 作为多租户场景下定位一台受控节点的联合逻辑主键。
type NodeKey struct {
	UserID   string // 所属账号 ID
	DaemonID string // 节点稳定标识
}

// NodeRecord 对应数据库 nodes 表中的持久化节点目录条目。
type NodeRecord struct {
	UserID             string // 所属账号 ID
	DaemonID           string // 节点唯一标识（在账号内唯一）
	RelayTokenID       string // 最近一次上线所使用的 Relay 中心令牌 ID
	Hostname           string // 宿主机名
	OSArch             string // 操作系统与架构（如 darwin/arm64）
	DaemonStaticPubKey []byte // 严格 32 字节 Curve25519 静态公钥
	LastSeenAtMs       int64  // 最近一次上线/心跳时间（Unix 毫秒）
	CreatedAtMs        int64  // 首次登记时间（Unix 毫秒）
	UpdatedAtMs        int64  // 最近更新时间（Unix 毫秒）
}

// OnlineNodeSnapshot 描述内存 DaemonControlHub 中某个在线节点的实时快照。
type OnlineNodeSnapshot struct {
	UserID             string // 所属账号 ID
	DaemonID           string // 节点标识
	RelayTokenID       string // 当前控制连接绑定的令牌 ID
	Hostname           string // 上报的宿主机名
	OSArch             string // 上报的系统架构
	DaemonStaticPubKey []byte // 32 字节 Curve25519 公钥
	ConnGen            uint64 // 当前生效控制连接的单调代际号
	LastSeenAtMs       int64  // 最近心跳活跃时间（Unix 毫秒）
}

// NodeView 是面向 RPC 与 CLI 展示的融合节点视图（持久化记录 + 实时在线态）。
type NodeView struct {
	DaemonID           string // 节点标识
	Hostname           string // 宿主机名
	OSArch             string // 操作系统与架构
	DaemonStaticPubKey []byte // 32 字节 Curve25519 静态公钥
	PubKeyFingerprint  string // 8 位人类可读短指纹（XXXX-XXXX）
	Online             bool   // 当前是否持有活跃控制连接
	LastSeenAtMs       int64  // 最近活跃时间（Unix 毫秒）
	RelayTokenID       string // 关联的 Relay 中心令牌 ID
}

// ServerPolicy 描述对外暴露的 Hub 实例策略摘要。
type ServerPolicy struct {
	RegistrationMode RegistrationMode // 注册模式
	OwnerInitialized bool             // 是否已存在至少一个账号（含唯一主账号）
	HubVersion       string           // 当前服务版本号
}

// AuthClaims 描述经 JWT 验签后注入请求上下文的账号身份声明。
type AuthClaims struct {
	UserID   string   // 账号 UUID
	Username string   // 归一化用户名
	Role     UserRole // 账号角色
	TokenID  string   // JWT ID（jti）
}

// AuthTokenPair 描述登录、注册或刷新后签发的双令牌结果。
type AuthTokenPair struct {
	AccessToken      string // 短期 JWT Access Token
	AccessExpiresMs  int64  // Access Token 过期时间（Unix 毫秒）
	RefreshToken     string // 可轮换 vhr_* Refresh Token 明文
	RefreshExpiresMs int64  // Refresh Token 过期时间（Unix 毫秒）
	User             User   // 对应账号基础信息（调用方不得外泄 PasswordHash）
}

// RelaySessionTicket 是 TicketBroker 签发的一次性双侧配对票据。
type RelaySessionTicket struct {
	SessionID    string // 本次中继会话 UUID
	UserID       string // 所属账号 ID
	DaemonID     string // 目标节点 ID
	RelayTokenID string // 目标节点控制连接关联令牌 ID
	ClientTicket string // 客户端接入 /bridge/v1/relay/client 使用的一次性票据
	DaemonTicket string // Daemon 接入 /bridge/v1/relay/daemon/data 使用的一次性票据
	ExpiresAtMs  int64  // 票据绝对过期时间（Unix 毫秒）
}

// RelaySessionInfo 是 OpenRelaySession 返回给客户端的中继接入指引。
type RelaySessionInfo struct {
	SessionID          string // 中继会话 ID
	ClientTicket       string // 客户端一次性票据
	DaemonStaticPubKey []byte // 目标节点 32 字节 Curve25519 公钥
	PubKeyFingerprint  string // 8 位人类可读短指纹（XXXX-XXXX）
	RelayWSPath        string // 客户端盲转发路径（固定 /bridge/v1/relay/client）
	ExpiresAtMs        int64  // 票据过期时间（Unix 毫秒）
}

// ==============================
// 导出公共归一化与指纹计算纯函数
// ==============================

// NormalizeUsername 对输入用户名执行去首尾空白并转小写归一化。
func NormalizeUsername(raw string) string {
	return strings.ToLower(strings.TrimSpace(raw))
}

// ValidatePubKey 校验 Curve25519 静态公钥长度是否严格为 32 字节。
func ValidatePubKey(pub []byte) error {
	if len(pub) != Curve25519PubKeyLen {
		return fmt.Errorf("%w: daemon_static_pubkey must be %d bytes, got %d", ErrInvalidArgument, Curve25519PubKeyLen, len(pub))
	}
	return nil
}

// FormatPubKeyFingerprint 计算 32 字节公钥的 8 位大写短指纹（格式 "XXXX-XXXX"，取 SHA-256 前 4 字节）。
// 若公钥为空则返回空字符串。
func FormatPubKeyFingerprint(pub []byte) string {
	if len(pub) == 0 {
		return ""
	}
	sum := sha256.Sum256(pub)
	encoded := strings.ToUpper(hex.EncodeToString(sum[:4]))
	return encoded[:4] + "-" + encoded[4:]
}
