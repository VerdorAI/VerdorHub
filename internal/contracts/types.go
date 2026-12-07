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
	// PairingCodePrefix 锁定客户端一次性配对码明文前缀。
	PairingCodePrefix = "vhubp_"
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

// TokenScope 描述 JWT 令牌的作用域级别，用于服务端拦截器实施权限硬隔离。
type TokenScope string

const (
	// TokenScopeFull 表示已完成全部认证（含必要 MFA）的正式管理与业务会话令牌。
	TokenScopeFull TokenScope = "full"
	// TokenScopeClient 表示通过一次性配对链接兑换的受限客户端接入令牌（仅允许节点目录与中继建连）。
	TokenScopeClient TokenScope = "client"
	// TokenScopeMfaVerify 表示仅通过密码验证、待完成二次验证的受限临时票据。
	TokenScopeMfaVerify TokenScope = "mfa_verify"
	// TokenScopeMfaEnroll 表示强制 MFA 模式下尚未绑定因子、仅允许完成首次绑定的受限临时票据。
	TokenScopeMfaEnroll TokenScope = "mfa_enroll"
)

// Valid 校验 JWT 作用域是否为受支持的枚举值。
func (s TokenScope) Valid() bool {
	return s == TokenScopeFull || s == TokenScopeClient || s == TokenScopeMfaVerify || s == TokenScopeMfaEnroll
}

// MfaPolicy 描述 Hub 实例的二次验证强制策略。
type MfaPolicy string

const (
	// MfaPolicyOptional 表示允许未绑定 MFA 的账号仅凭密码登录（已绑定者仍执行二步验证）。
	MfaPolicyOptional MfaPolicy = "optional"
	// MfaPolicyRequired 表示强制开启二次验证，未绑定账号须先引导绑定且禁止删空最后一个活跃因子。
	MfaPolicyRequired MfaPolicy = "required"
)

// MfaMethod 描述账号支持或可用于当前步骤的二次验证方式。
type MfaMethod string

const (
	// MfaMethodTotp 表示基于 RFC 6238 的 6 位动态验证码。
	MfaMethodTotp MfaMethod = "totp"
	// MfaMethodPasskey 表示基于 FIDO2/WebAuthn 的生物识别或安全密钥通行密钥。
	MfaMethodPasskey MfaMethod = "passkey"
	// MfaMethodRecoveryCode 表示一次性 8 位高熵恢复码。
	MfaMethodRecoveryCode MfaMethod = "recovery_code"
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
	ID            string     // 刷新令牌记录 UUID
	UserID        string     // 所属账号 ID
	FamilyID      string     // 同一次登录派生出的轮换族 ID（重放检测整族吊销）
	ClientGrantID string     // 若归属客户端配对会话则为对应 grant ID；管理员登录为空
	Scope         TokenScope // 刷新签发的作用域（full / client）
	TokenHash     string     // 明文 Refresh Token 的 SHA-256 十六进制哈希
	ExpiresAtMs   int64      // 绝对过期时间（Unix 毫秒）
	RevokedAtMs   int64      // 吊销时间（Unix 毫秒，0 表示未吊销）
	CreatedAtMs   int64      // 创建时间（Unix 毫秒）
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
	MfaPolicy        MfaPolicy        // 二次验证强制策略（required / optional）
	PasskeyEnabled   bool             // 服务端是否已配置有效 WebAuthn RP 参数
	WebAuthnRPID     string           // 已配置的 WebAuthn RP ID（未启用时为空）
}

// AuthClaims 描述经 JWT 验签后注入请求上下文的账号身份与作用域声明。
type AuthClaims struct {
	UserID      string     // 账号 UUID
	Username    string     // 归一化用户名
	Role        UserRole   // 账号角色
	TokenID     string     // JWT ID（jti）
	Scope       TokenScope // 令牌作用域（full / client / mfa_verify / mfa_enroll）
	GrantID     string     // 当 scope=client 时对应的 client_grant ID
	ExpiresAtMs int64      // 令牌过期时间（Unix 毫秒）
}

// ClientPairingCode 对应数据库 client_pairing_codes 表中的一次性客户端配对码脱敏记录。
type ClientPairingCode struct {
	ID          string // 配对请求 UUID
	UserID      string // 所属账号 ID
	Label       string // 用户备注名（如 macbook-pro）
	CodePrefix  string // 脱敏展示前缀（如 vhubp_Ab12Cd34）
	CodeHash    string // 明文配对码的 SHA-256 十六进制哈希
	ExpiresAtMs int64  // 过期时间（Unix 毫秒）
	ConsumedAtMs int64 // 消费时间（Unix 毫秒，0 表示尚未消费）
	RevokedAtMs int64  // 主动吊销时间（Unix 毫秒，0 表示未吊销）
	CreatedAtMs int64  // 创建时间（Unix 毫秒）
}

// CreatedPairingLink 封装配对码创建成功后的返回值，PlaintextCode 仅此一次返回。
type CreatedPairingLink struct {
	Link          ClientPairingCode // 已落盘的脱敏配对码记录
	PlaintextCode string            // 完整 vhubp_* 明文配对码（仅创建时返回一次）
}

// ClientGrant 对应数据库 client_grants 表中已通过配对链接接入的客户端授权会话。
type ClientGrant struct {
	ID            string     // 客户端授权 UUID
	UserID        string     // 所属账号 ID
	PairingCodeID string     // 派生该授权的一次性配对码 ID（可空）
	ClientName    string     // 客户端上报的设备展示名
	Platform      string     // 客户端上报的系统与平台（如 darwin/arm64）
	TokenScope    TokenScope // 固定为 client
	LastUsedAtMs  int64      // 最近一次刷新或业务活跃时间（Unix 毫秒）
	RevokedAtMs   int64      // 吊销时间（Unix 毫秒，0 表示有效）
	CreatedAtMs   int64      // 配对签发时间（Unix 毫秒）
}

// ExchangePairingResult 封装一次性配对码原子消费兑换后的返回结果。
type ExchangePairingResult struct {
	Tokens     AuthTokenPair // scope=client 的双令牌
	Grant      ClientGrant   // 新创建的客户端授权记录
	HubVersion string        // 服务端版本号
}

// AuthTokenPair 描述登录、注册、MFA 验证通过或刷新后签发的双令牌结果。
type AuthTokenPair struct {
	AccessToken      string // 短期 JWT Access Token（scope=full）
	AccessExpiresMs  int64  // Access Token 过期时间（Unix 毫秒）
	RefreshToken     string // 可轮换 vhr_* Refresh Token 明文
	RefreshExpiresMs int64  // Refresh Token 过期时间（Unix 毫秒）
	User             User   // 对应账号基础信息（调用方不得外泄 PasswordHash）
}

// LoginResult 封装密码校验后的登录结果：免 MFA 时返回 Tokens，否则返回受限 MfaToken。
type LoginResult struct {
	Tokens           *AuthTokenPair // 仅免 MFA 放行时非空；需 MFA 验证或绑定时恒为 nil
	MfaRequired      bool           // 账号已绑定 MFA，需持 MfaToken 完成二次验证
	MfaSetupRequired bool           // 实例强制 MFA 且账号尚未绑定因子，需持 MfaToken 完成绑定
	MfaToken         string         // 短期受限 JWT（scope=mfa_verify 或 mfa_enroll）
	MfaExpiresMs     int64          // MfaToken 过期时间（Unix 毫秒）
	AvailableMethods []MfaMethod    // 当前账号可用（或可绑定）的验证方式列表
}

// UserTotpFactor 对应数据库 user_totp_factors 表中的加密 TOTP 种子与防重放状态。
type UserTotpFactor struct {
	UserID           string // 所属账号 ID（主键）
	SecretCiphertext []byte // AES-256-GCM 加密后的 TOTP 共享密钥密文
	SecretNonce      []byte // AES-256-GCM 随机 12 字节 Nonce
	Enabled          bool   // 是否已完成首次动态码确认并生效
	LastUsedStep     int64  // 最近一次成功验证的 30 秒时间步长（防同窗口重放）
	CreatedAtMs      int64  // 创建时间（Unix 毫秒）
	VerifiedAtMs     int64  // 首次验证启用时间（Unix 毫秒，0 表示尚未启用）
}

// UserPasskey 对应数据库 user_passkeys 表中的 FIDO2/WebAuthn 公钥凭据记录。
type UserPasskey struct {
	ID             string   // Passkey 记录 UUID
	UserID         string   // 所属账号 ID
	Label          string   // 用户可读设备命名（如 MacBook Touch ID）
	CredentialID   []byte   // WebAuthn 唯一凭据 ID
	PublicKey      []byte   // COSE 编码公钥字节
	AAGUID         []byte   // 认证器 AAGUID（可选）
	SignCount      uint32   // 单调签名计数器（用于克隆检测）
	Transports     []string // 支持的传输通道列表（internal/usb/nfc/ble/hybrid）
	BackupEligible bool     // 凭据是否支持云端同步备份（BE 标志）
	BackupState    bool     // 凭据当前是否已同步备份（BS 标志）
	CreatedAtMs    int64    // 注册时间（Unix 毫秒）
	LastUsedAtMs   int64    // 最近使用时间（Unix 毫秒，0 表示尚未使用）
}

// PasskeySummary 是对外展示的 Passkey 脱敏摘要信息。
type PasskeySummary struct {
	ID           string // Passkey 记录 UUID
	Label        string // 设备命名
	CreatedAtMs  int64  // 注册时间（Unix 毫秒）
	LastUsedAtMs int64  // 最近使用时间（Unix 毫秒）
}

// UserRecoveryCode 对应数据库 user_recovery_codes 表中的一次性恢复码哈希记录。
type UserRecoveryCode struct {
	ID          string // 恢复码记录 UUID
	UserID      string // 所属账号 ID
	CodeHash    string // 归一化恢复码的 SHA-256 十六进制哈希
	UsedAtMs    int64  // 消费时间（Unix 毫秒，0 表示尚未使用）
	CreatedAtMs int64  // 生成时间（Unix 毫秒）
}

// MfaStatus 描述指定账号当前的二次验证绑定状态与可用验证方式。
type MfaStatus struct {
	MfaPolicy              MfaPolicy        // 当前实例 MFA 强制策略
	TotpEnabled            bool             // 账号是否已启用 TOTP
	PasskeyEnabled         bool             // 服务端是否已配置并启用 Passkey（WebAuthn）能力
	Passkeys               []PasskeySummary // 账号名下已绑定的 Passkey 摘要列表
	RecoveryCodesRemaining int32            // 剩余未使用的一次性恢复码数量
	AvailableMethods       []MfaMethod      // 当前可用的二次验证方式列表
}

// TotpEnrollment 封装启动 TOTP 绑定时一次性返回给用户的密钥与 otpauth URI。
type TotpEnrollment struct {
	SecretBase32 string // 无填充大写 Base32 密钥（便于手动录入验证器）
	OtpauthURI   string // 标准 otpauth://totp/... 二维码内容
	Issuer       string // 验证器展示的发行方名称
	AccountName  string // 验证器展示的账号名
}

// ConfirmTotpResult 封装确认 TOTP 绑定后的结果。
type ConfirmTotpResult struct {
	Tokens        *AuthTokenPair // 当由 mfa_enroll 令牌完成首次绑定时非空；已登录态增绑时为 nil
	RecoveryCodes []string       // 首次启用 MFA 时一次性签发的 10 组明文恢复码
}

// PasskeyChallenge 封装启动 WebAuthn 注册或登录时返回的挑战标识与标准选项 JSON。
type PasskeyChallenge struct {
	ChallengeID string // 服务端一次性挑战会话 ID
	OptionsJSON string // W3C WebAuthn CreationOptions 或 RequestOptions JSON 文本
}

// FinishPasskeyRegisterResult 封装完成 Passkey 注册后的结果。
type FinishPasskeyRegisterResult struct {
	Passkey       PasskeySummary // 新注册成功的 Passkey 摘要
	Tokens        *AuthTokenPair // 当由 mfa_enroll 令牌完成首次绑定时非空；已登录态增绑时为 nil
	RecoveryCodes []string       // 首次启用 MFA 时一次性签发的 10 组明文恢复码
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
