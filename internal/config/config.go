package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"time"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出配置结构体与默认安全基线
// ==============================

// 安全权限与默认运行参数常量（依据 design/0004、design/0033、design/0085 与 runbook/0001 基线锁定）。
const (
	DirPerm  = 0o700 // 私有数据目录访问权限
	FilePerm = 0o600 // 敏感配置与密钥文件访问权限

	DefaultListenAddr           = "127.0.0.1:8787"    // 默认仅绑定本地回环监听地址
	DefaultAccessTokenTTL       = 15 * time.Minute    // Access Token 默认有效期（15 分钟）
	DefaultRefreshTokenTTL      = 30 * 24 * time.Hour // Refresh Token 默认有效期（30 天）
	DefaultMfaVerifyTTL         = 5 * time.Minute     // 登录二次验证受限票据有效期（5 分钟）
	DefaultMfaEnrollTTL         = 10 * time.Minute    // 强制首次 MFA 绑定票据有效期（10 分钟）
	DefaultMfaRequired          = true                // 默认开启强制二次验证策略
	DefaultWebAuthnRPName       = "VerdorHub"         // 默认 WebAuthn 依赖方展示名
	DefaultTicketTTL            = 30 * time.Second    // 一次性中继票据默认绝对有效期（30 秒）
	DefaultPairTimeout          = 15 * time.Second    // 中继半开配对超时窗口（15 秒，触发关闭码 4408）
	DefaultControlRegisterWait  = 10 * time.Second    // 控制连接首包 register_control 最大等待窗口（10 秒）
	DefaultHeartbeatInterval    = 20 * time.Second    // 控制面与数据面 WebSocket 心跳保活间隔（20 秒）
	DefaultControlReadTimeout   = 60 * time.Second    // 控制连接允许的最大静默读超时（60 秒）
	DefaultMaxTunnelsPerAccount = 32                  // 单账号最大并发活跃中继隧道配额（按 design/0085 由 16 扩容至 32）
	DefaultMaxFrameBytes        = 4 * 1024 * 1024     // 数据面单条二进制帧最大字节上限（4 MiB）
	DefaultLoginRatePerMinute   = 20                  // 每 IP 每分钟认证接口限流阈值
	DefaultLoginBurst           = 10                  // 每 IP 认证接口突发令牌桶容量
	DefaultRelayRatePerSecond   = 5                   // 每账号每秒 OpenRelaySession 限流阈值
	DefaultRelayBurst           = 10                  // 每账号 OpenRelaySession 突发令牌桶容量
	DefaultVersion              = "0.1.0-dev"         // 未注入构建 ldflags 时的默认版本号
)

// Config 描述 VerdorHub 完整运行时配置（JSON 字段统一使用 snake_case）。
type Config struct {
	DataDir  string         `json:"data_dir,omitempty"` // 私有数据根目录（默认 ~/.verdor/hub）
	Server   ServerConfig   `json:"server"`             // HTTP/h2c 与可选原生 TLS 服务端配置
	Storage  StorageConfig  `json:"storage"`            // SQLite/PostgreSQL 双驱动存储配置
	Auth     AuthConfig     `json:"auth"`               // 账号策略、MFA 与 JWT 签名配置
	WebAuthn WebAuthnConfig `json:"webauthn"`           // WebAuthn Passkey 依赖方配置
	Relay    RelayConfig    `json:"relay"`              // 控制连接保活、票据超时与配额配置
	Security SecurityConfig `json:"security"`           // 可信反代、CORS 白名单与限流阈值配置
}

// ServerConfig 控制单端口 HTTP/h2c 与可选原生 TLS 监听行为。
type ServerConfig struct {
	ListenAddr  string `json:"listen_addr,omitempty"`   // TCP 监听地址（默认 127.0.0.1:8787）
	TLSCertFile string `json:"tls_cert_file,omitempty"` // 可选原生 TLS 证书文件路径
	TLSKeyFile  string `json:"tls_key_file,omitempty"`  // 可选原生 TLS 私钥文件路径
	Version     string `json:"-"`                       // 运行时注入的构建版本号，不序列化进配置文件
}

// StorageConfig 控制 SQLite（默认）与 PostgreSQL（可选）双驱动持久化参数。
type StorageConfig struct {
	Driver          string `json:"driver,omitempty"`            // "sqlite"（默认）或 "postgres"
	SQLitePath      string `json:"sqlite_path,omitempty"`       // SQLite 文件路径（为空时默认 <data_dir>/hub.sqlite3）
	PostgresDSN     string `json:"postgres_dsn,omitempty"`      // PostgreSQL 连接串（driver=postgres 时必填）
	MaxOpenConns    int    `json:"max_open_conns,omitempty"`    // Postgres 最大打开连接数（默认 16）
	MaxIdleConns    int    `json:"max_idle_conns,omitempty"`    // Postgres 最大空闲连接数（默认 4）
	ConnMaxLifeSecs int    `json:"conn_max_life_sec,omitempty"` // Postgres 连接最大生命周期（秒，默认 1800）
}

// AuthConfig 控制账号注册策略、强制 MFA 开关、JWT 签名密钥与令牌有效期。
type AuthConfig struct {
	RegistrationMode   contracts.RegistrationMode `json:"registration_mode,omitempty"`     // 注册模式（closed_single_owner / open）
	MfaRequired        bool                       `json:"mfa_required"`                    // 是否强制开启二次验证（默认 true）
	JWTSecret          string                     `json:"jwt_secret,omitempty"`            // 可选内联密钥（>= 32 字节）
	JWTSecretFile      string                     `json:"jwt_secret_file,omitempty"`       // 默认 <data_dir>/jwt.key（0600 自动生成）
	AccessTokenTTLSec  int64                      `json:"access_token_ttl_sec,omitempty"`  // Access Token 有效期（秒，默认 900）
	RefreshTokenTTLSec int64                      `json:"refresh_token_ttl_sec,omitempty"` // Refresh Token 有效期（秒，默认 2592000）
	BootstrapOwnerUser string                     `json:"-"`                               // 仅允许通过环境变量注入，不写配置文件
	BootstrapOwnerPass string                     `json:"-"`                               // 仅允许通过环境变量注入，不写配置文件
}

// WebAuthnConfig 控制 Passkey（WebAuthn / FIDO2）依赖方参数；RPID 为空时停用 Passkey。
type WebAuthnConfig struct {
	RPID      string   `json:"rp_id,omitempty"`      // 依赖方域名（如 hub.example.com 或 example.com）
	RPName    string   `json:"rp_name,omitempty"`    // 展示名称（默认 VerdorHub）
	RPOrigins []string `json:"rp_origins,omitempty"` // 允许的完整 Origin 白名单列表
}

// Enabled 返回当前配置是否启用了 WebAuthn Passkey 能力。
func (w WebAuthnConfig) Enabled() bool {
	return strings.TrimSpace(w.RPID) != ""
}

// RelayConfig 控制控制通道保活、票据过期、配对超时与并发隧道配额。
type RelayConfig struct {
	TicketTTLSec          int64 `json:"ticket_ttl_sec,omitempty"`           // 默认 30 秒
	PairTimeoutSec        int64 `json:"pair_timeout_sec,omitempty"`         // 默认 15 秒
	ControlRegisterSec    int64 `json:"control_register_sec,omitempty"`     // 默认 10 秒
	HeartbeatIntervalSec  int64 `json:"heartbeat_interval_sec,omitempty"`   // 默认 20 秒
	ControlReadTimeoutSec int64 `json:"control_read_timeout_sec,omitempty"` // 默认 60 秒
	MaxTunnelsPerAccount  int   `json:"max_tunnels_per_account,omitempty"`  // 默认 32
	MaxFrameBytes         int64 `json:"max_frame_bytes,omitempty"`          // 默认 4 MiB
}

// SecurityConfig 控制反向代理白名单、CORS 跨域白名单与接口限流阈值。
type SecurityConfig struct {
	TrustedProxies     []string `json:"trusted_proxies,omitempty"`       // 可信反代 CIDR 列表，默认空（仅信任 RemoteAddr）
	CORSAllowedOrigins []string `json:"cors_allowed_origins,omitempty"`  // 独立 Web 跨域 Origin 精确白名单，默认空（仅同源）
	LoginRatePerMinute int      `json:"login_rate_per_minute,omitempty"` // 每 IP 每分钟登录/注册配额
	LoginBurst         int      `json:"login_burst,omitempty"`           // 每 IP 登录/注册突发配额
	RelayRatePerSecond int      `json:"relay_rate_per_second,omitempty"` // 每账号每秒 OpenRelaySession 配额
	RelayBurst         int      `json:"relay_burst,omitempty"`           // 每账号 OpenRelaySession 突发配额
}

// DefaultConfig 返回符合安全基线的默认配置（尚未解析本地路径）。
func DefaultConfig(dataDir string) *Config {
	return &Config{
		DataDir: dataDir,
		Server: ServerConfig{
			ListenAddr: DefaultListenAddr,
			Version:    DefaultVersion,
		},
		Storage: StorageConfig{
			Driver:          "sqlite",
			MaxOpenConns:    16,
			MaxIdleConns:    4,
			ConnMaxLifeSecs: 1800,
		},
		Auth: AuthConfig{
			RegistrationMode:   contracts.RegistrationModeClosedSingleOwner,
			MfaRequired:        DefaultMfaRequired,
			AccessTokenTTLSec:  int64(DefaultAccessTokenTTL.Seconds()),
			RefreshTokenTTLSec: int64(DefaultRefreshTokenTTL.Seconds()),
		},
		WebAuthn: WebAuthnConfig{
			RPName: DefaultWebAuthnRPName,
		},
		Relay: RelayConfig{
			TicketTTLSec:          int64(DefaultTicketTTL.Seconds()),
			PairTimeoutSec:        int64(DefaultPairTimeout.Seconds()),
			ControlRegisterSec:    int64(DefaultControlRegisterWait.Seconds()),
			HeartbeatIntervalSec:  int64(DefaultHeartbeatInterval.Seconds()),
			ControlReadTimeoutSec: int64(DefaultControlReadTimeout.Seconds()),
			MaxTunnelsPerAccount:  DefaultMaxTunnelsPerAccount,
			MaxFrameBytes:         DefaultMaxFrameBytes,
		},
		Security: SecurityConfig{
			LoginRatePerMinute: DefaultLoginRatePerMinute,
			LoginBurst:         DefaultLoginBurst,
			RelayRatePerSecond: DefaultRelayRatePerSecond,
			RelayBurst:         DefaultRelayBurst,
		},
	}
}

// AccessTokenTTL 返回归一化后的 Access Token 有效期。
func (c *Config) AccessTokenTTL() time.Duration {
	if c.Auth.AccessTokenTTLSec <= 0 {
		return DefaultAccessTokenTTL
	}
	return time.Duration(c.Auth.AccessTokenTTLSec) * time.Second
}

// RefreshTokenTTL 返回归一化后的 Refresh Token 有效期。
func (c *Config) RefreshTokenTTL() time.Duration {
	if c.Auth.RefreshTokenTTLSec <= 0 {
		return DefaultRefreshTokenTTL
	}
	return time.Duration(c.Auth.RefreshTokenTTLSec) * time.Second
}

// TicketTTL 返回一次性中继票据绝对有效期。
func (c *Config) TicketTTL() time.Duration {
	if c.Relay.TicketTTLSec <= 0 {
		return DefaultTicketTTL
	}
	return time.Duration(c.Relay.TicketTTLSec) * time.Second
}

// PairTimeout 返回中继一侧先到达后的半开配对超时窗口。
func (c *Config) PairTimeout() time.Duration {
	if c.Relay.PairTimeoutSec <= 0 {
		return DefaultPairTimeout
	}
	return time.Duration(c.Relay.PairTimeoutSec) * time.Second
}

// ControlRegisterTimeout 返回控制连接建连后必须送达 RegisterControl 首包的超时时间。
func (c *Config) ControlRegisterTimeout() time.Duration {
	if c.Relay.ControlRegisterSec <= 0 {
		return DefaultControlRegisterWait
	}
	return time.Duration(c.Relay.ControlRegisterSec) * time.Second
}

// HeartbeatInterval 返回控制与数据 WebSocket 心跳 Ping 发送间隔。
func (c *Config) HeartbeatInterval() time.Duration {
	if c.Relay.HeartbeatIntervalSec <= 0 {
		return DefaultHeartbeatInterval
	}
	return time.Duration(c.Relay.HeartbeatIntervalSec) * time.Second
}

// ControlReadTimeout 返回控制连接允许的最大静默读超时。
func (c *Config) ControlReadTimeout() time.Duration {
	if c.Relay.ControlReadTimeoutSec <= 0 {
		return DefaultControlReadTimeout
	}
	return time.Duration(c.Relay.ControlReadTimeoutSec) * time.Second
}

// NormalizeAndValidate 补全派生默认路径并对配置项执行严格合法性校验。
func (c *Config) NormalizeAndValidate() error {
	if c == nil {
		return fmt.Errorf("%w: config cannot be nil", contracts.ErrConfigInvalid)
	}
	c.DataDir = strings.TrimSpace(c.DataDir)
	if c.DataDir == "" {
		return fmt.Errorf("%w: data_dir cannot be empty", contracts.ErrConfigInvalid)
	}
	c.Server.ListenAddr = strings.TrimSpace(c.Server.ListenAddr)
	if c.Server.ListenAddr == "" {
		c.Server.ListenAddr = DefaultListenAddr
	}
	if strings.TrimSpace(c.Server.Version) == "" {
		c.Server.Version = DefaultVersion
	}
	hasCert := strings.TrimSpace(c.Server.TLSCertFile) != ""
	hasKey := strings.TrimSpace(c.Server.TLSKeyFile) != ""
	if hasCert != hasKey {
		return fmt.Errorf("%w: tls_cert_file and tls_key_file must both be set or both empty", contracts.ErrConfigInvalid)
	}

	c.Storage.Driver = strings.ToLower(strings.TrimSpace(c.Storage.Driver))
	if c.Storage.Driver == "" {
		c.Storage.Driver = "sqlite"
	}
	switch c.Storage.Driver {
	case "sqlite":
		if strings.TrimSpace(c.Storage.SQLitePath) == "" {
			c.Storage.SQLitePath = filepath.Join(c.DataDir, "hub.sqlite3")
		}
	case "postgres":
		if strings.TrimSpace(c.Storage.PostgresDSN) == "" {
			return fmt.Errorf("%w: storage.postgres_dsn is required when driver is postgres", contracts.ErrConfigInvalid)
		}
		if c.Storage.MaxOpenConns <= 0 {
			c.Storage.MaxOpenConns = 16
		}
		if c.Storage.MaxIdleConns <= 0 {
			c.Storage.MaxIdleConns = 4
		}
		if c.Storage.ConnMaxLifeSecs <= 0 {
			c.Storage.ConnMaxLifeSecs = 1800
		}
	default:
		return fmt.Errorf("%w: unsupported storage driver %q (expected sqlite or postgres)", contracts.ErrConfigInvalid, c.Storage.Driver)
	}

	if c.Auth.RegistrationMode == "" {
		c.Auth.RegistrationMode = contracts.RegistrationModeClosedSingleOwner
	}
	if !c.Auth.RegistrationMode.Valid() {
		return fmt.Errorf("%w: unsupported registration_mode %q", contracts.ErrConfigInvalid, c.Auth.RegistrationMode)
	}
	if strings.TrimSpace(c.Auth.JWTSecretFile) == "" {
		c.Auth.JWTSecretFile = filepath.Join(c.DataDir, "jwt.key")
	}
	if c.Auth.AccessTokenTTLSec <= 0 {
		c.Auth.AccessTokenTTLSec = int64(DefaultAccessTokenTTL.Seconds())
	}
	if c.Auth.RefreshTokenTTLSec <= 0 {
		c.Auth.RefreshTokenTTLSec = int64(DefaultRefreshTokenTTL.Seconds())
	}
	if c.Auth.JWTSecret != "" && len(c.Auth.JWTSecret) < 32 {
		return fmt.Errorf("%w: auth.jwt_secret must be at least 32 bytes", contracts.ErrConfigInvalid)
	}

	c.WebAuthn.RPID = strings.TrimSpace(c.WebAuthn.RPID)
	c.WebAuthn.RPName = strings.TrimSpace(c.WebAuthn.RPName)
	if c.WebAuthn.RPName == "" {
		c.WebAuthn.RPName = DefaultWebAuthnRPName
	}
	normalizedRPOrigins, err := normalizeAndValidateOrigins("webauthn.rp_origins", c.WebAuthn.RPOrigins)
	if err != nil {
		return err
	}
	if c.WebAuthn.RPID != "" && len(normalizedRPOrigins) == 0 {
		if strings.Contains(c.WebAuthn.RPID, "://") || strings.ContainsAny(c.WebAuthn.RPID, "/\\ \t") {
			return fmt.Errorf("%w: webauthn.rp_id must be a valid domain without scheme or path: %q", contracts.ErrConfigInvalid, c.WebAuthn.RPID)
		}
		normalizedRPOrigins = []string{"https://" + c.WebAuthn.RPID}
	}
	c.WebAuthn.RPOrigins = normalizedRPOrigins

	if c.Relay.TicketTTLSec <= 0 {
		c.Relay.TicketTTLSec = int64(DefaultTicketTTL.Seconds())
	}
	if c.Relay.PairTimeoutSec <= 0 {
		c.Relay.PairTimeoutSec = int64(DefaultPairTimeout.Seconds())
	}
	if c.Relay.ControlRegisterSec <= 0 {
		c.Relay.ControlRegisterSec = int64(DefaultControlRegisterWait.Seconds())
	}
	if c.Relay.HeartbeatIntervalSec <= 0 {
		c.Relay.HeartbeatIntervalSec = int64(DefaultHeartbeatInterval.Seconds())
	}
	if c.Relay.ControlReadTimeoutSec <= 0 {
		c.Relay.ControlReadTimeoutSec = int64(DefaultControlReadTimeout.Seconds())
	}
	if c.Relay.MaxTunnelsPerAccount <= 0 {
		c.Relay.MaxTunnelsPerAccount = DefaultMaxTunnelsPerAccount
	}
	if c.Relay.MaxFrameBytes <= 0 {
		c.Relay.MaxFrameBytes = DefaultMaxFrameBytes
	}

	if c.Security.LoginRatePerMinute <= 0 {
		c.Security.LoginRatePerMinute = DefaultLoginRatePerMinute
	}
	if c.Security.LoginBurst <= 0 {
		c.Security.LoginBurst = DefaultLoginBurst
	}
	if c.Security.RelayRatePerSecond <= 0 {
		c.Security.RelayRatePerSecond = DefaultRelayRatePerSecond
	}
	if c.Security.RelayBurst <= 0 {
		c.Security.RelayBurst = DefaultRelayBurst
	}
	for _, raw := range c.Security.TrustedProxies {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			if _, err := netip.ParsePrefix(entry); err != nil {
				return fmt.Errorf("%w: invalid trusted_proxies cidr %q: %v", contracts.ErrConfigInvalid, entry, err)
			}
		} else if _, err := netip.ParseAddr(entry); err != nil {
			return fmt.Errorf("%w: invalid trusted_proxies ip %q: %v", contracts.ErrConfigInvalid, entry, err)
		}
	}
	normalizedCORSOrigins, err := normalizeAndValidateOrigins("security.cors_allowed_origins", c.Security.CORSAllowedOrigins)
	if err != nil {
		return err
	}
	c.Security.CORSAllowedOrigins = normalizedCORSOrigins
	return nil
}

// ==============================
// 私有 Origin 归一化与合法性校验
// ==============================

func normalizeAndValidateOrigins(field string, origins []string) ([]string, error) {
	if len(origins) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(origins))
	seen := make(map[string]struct{}, len(origins))
	for _, raw := range origins {
		entry := strings.TrimRight(strings.TrimSpace(raw), "/")
		if entry == "" {
			continue
		}
		if entry == "*" {
			return nil, fmt.Errorf("%w: %s does not allow wildcard \"*\"", contracts.ErrConfigInvalid, field)
		}
		parsed, err := url.Parse(entry)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid %s origin %q: %v", contracts.ErrConfigInvalid, field, raw, err)
		}
		scheme := strings.ToLower(parsed.Scheme)
		if (scheme != "http" && scheme != "https") || parsed.Host == "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.User != nil {
			return nil, fmt.Errorf("%w: %s origin %q must be scheme://host[:port] without path or query", contracts.ErrConfigInvalid, field, raw)
		}
		canonical := scheme + "://" + strings.ToLower(parsed.Host)
		if _, dup := seen[canonical]; dup {
			continue
		}
		seen[canonical] = struct{}{}
		out = append(out, canonical)
	}
	return out, nil
}
