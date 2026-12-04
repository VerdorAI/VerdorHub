package config

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出配置结构体与默认安全基线
// ==============================

// 安全权限与默认运行参数常量。
const (
	DirPerm  = 0o700 // 私有数据目录访问权限
	FilePerm = 0o600 // 敏感配置与密钥文件访问权限

	DefaultListenAddr           = "127.0.0.1:8787"
	DefaultAccessTokenTTL       = 15 * time.Minute
	DefaultRefreshTokenTTL      = 30 * 24 * time.Hour
	DefaultTicketTTL            = 30 * time.Second
	DefaultPairTimeout          = 15 * time.Second
	DefaultControlRegisterWait  = 10 * time.Second
	DefaultHeartbeatInterval    = 20 * time.Second
	DefaultControlReadTimeout   = 60 * time.Second
	DefaultMaxTunnelsPerAccount = 16
	DefaultMaxFrameBytes        = 4 * 1024 * 1024 // 4 MiB
	DefaultLoginRatePerMinute   = 20
	DefaultLoginBurst           = 10
	DefaultRelayRatePerSecond   = 5
	DefaultRelayBurst           = 10
	DefaultVersion              = "0.1.0-dev"
)

// Config 描述 VerdorHub 完整运行时配置（JSON 字段统一使用 snake_case）。
type Config struct {
	DataDir  string         `json:"data_dir,omitempty"`
	Server   ServerConfig   `json:"server"`
	Storage  StorageConfig  `json:"storage"`
	Auth     AuthConfig     `json:"auth"`
	Relay    RelayConfig    `json:"relay"`
	Security SecurityConfig `json:"security"`
}

// ServerConfig 控制单端口 HTTP/h2c 与可选原生 TLS 监听行为。
type ServerConfig struct {
	ListenAddr  string `json:"listen_addr,omitempty"`
	TLSCertFile string `json:"tls_cert_file,omitempty"`
	TLSKeyFile  string `json:"tls_key_file,omitempty"`
	Version     string `json:"-"` // 运行时注入的构建版本号，不序列化进配置文件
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

// AuthConfig 控制账号注册策略、JWT 签名密钥与令牌有效期。
type AuthConfig struct {
	RegistrationMode   contracts.RegistrationMode `json:"registration_mode,omitempty"`
	JWTSecret          string                     `json:"jwt_secret,omitempty"`            // 可选内联密钥（>= 32 字节）
	JWTSecretFile      string                     `json:"jwt_secret_file,omitempty"`       // 默认 <data_dir>/jwt.key（0600 自动生成）
	AccessTokenTTLSec  int64                      `json:"access_token_ttl_sec,omitempty"`  // 默认 900 秒
	RefreshTokenTTLSec int64                      `json:"refresh_token_ttl_sec,omitempty"` // 默认 2592000 秒
	BootstrapOwnerUser string                     `json:"-"`                               // 仅允许通过环境变量注入，不写配置文件
	BootstrapOwnerPass string                     `json:"-"`                               // 仅允许通过环境变量注入，不写配置文件
}

// RelayConfig 控制控制通道保活、票据过期、配对超时与并发隧道配额。
type RelayConfig struct {
	TicketTTLSec          int64 `json:"ticket_ttl_sec,omitempty"`           // 默认 30 秒
	PairTimeoutSec        int64 `json:"pair_timeout_sec,omitempty"`         // 默认 15 秒
	ControlRegisterSec    int64 `json:"control_register_sec,omitempty"`     // 默认 10 秒
	HeartbeatIntervalSec  int64 `json:"heartbeat_interval_sec,omitempty"`   // 默认 20 秒
	ControlReadTimeoutSec int64 `json:"control_read_timeout_sec,omitempty"` // 默认 60 秒
	MaxTunnelsPerAccount  int   `json:"max_tunnels_per_account,omitempty"`  // 默认 16
	MaxFrameBytes         int64 `json:"max_frame_bytes,omitempty"`          // 默认 4 MiB
}

// SecurityConfig 控制反向代理白名单与接口限流阈值。
type SecurityConfig struct {
	TrustedProxies     []string `json:"trusted_proxies,omitempty"`       // 可信反代 CIDR 列表，默认空（仅信任 RemoteAddr）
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
			AccessTokenTTLSec:  int64(DefaultAccessTokenTTL.Seconds()),
			RefreshTokenTTLSec: int64(DefaultRefreshTokenTTL.Seconds()),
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
	return nil
}
