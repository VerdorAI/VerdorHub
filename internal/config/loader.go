package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出配置加载选项与加载入口
// ==============================

// LoadOptions 控制 [Load] 的配置文件路径与命令行覆盖参数。
type LoadOptions struct {
	ConfigPath string // 可选显式 JSON 配置文件路径
	DataDir    string // 可选覆盖数据目录（优先级高于环境变量与配置文件）
	ListenAddr string // 可选覆盖监听地址（优先级高于环境变量与配置文件）
	Version    string // 构建版本号
}

// DefaultDataDir 返回当前用户主目录下的默认 VerdorHub 数据目录（~/.verdor/hub）。
func DefaultDataDir() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve user home dir: %w", err)
	}
	return filepath.Join(home, ".verdor", "hub"), nil
}

// Load 按「命令行选项 > VERDOR_HUB_* 环境变量 > JSON 配置文件 > 安全默认值」顺序加载并校验配置
// （参见 design/0004 §二.5 与 runbook/0001 §2.4）。
// 若显式传入的 ConfigPath 不存在则返回错误；默认路径下的配置文件不存在时静默回退到安全默认值。
func Load(opts LoadOptions) (*Config, error) {
	defaultDir, err := DefaultDataDir()
	if err != nil {
		return nil, err
	}
	cfg := DefaultConfig(defaultDir)

	cfgPath := strings.TrimSpace(opts.ConfigPath)
	explicitPath := cfgPath != ""
	if !explicitPath {
		if envCfg := strings.TrimSpace(os.Getenv("VERDOR_HUB_CONFIG")); envCfg != "" {
			cfgPath = envCfg
			explicitPath = true
		} else {
			baseDir := defaultDir
			if envDir := strings.TrimSpace(os.Getenv("VERDOR_HUB_DATA_DIR")); envDir != "" {
				baseDir = envDir
			}
			if flagDir := strings.TrimSpace(opts.DataDir); flagDir != "" {
				baseDir = flagDir
			}
			cfgPath = filepath.Join(baseDir, "config.json")
		}
	}

	if err := readJSONConfigFile(cfgPath, explicitPath, cfg); err != nil {
		return nil, err
	}

	if err := applyEnvOverrides(cfg); err != nil {
		return nil, err
	}

	if v := strings.TrimSpace(opts.DataDir); v != "" {
		cfg.DataDir = v
	}
	if v := strings.TrimSpace(opts.ListenAddr); v != "" {
		cfg.Server.ListenAddr = v
	}
	if v := strings.TrimSpace(opts.Version); v != "" {
		cfg.Server.Version = v
	}

	if err := cfg.NormalizeAndValidate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// ==============================
// 私有文件读取与环境变量覆盖实现
// ==============================

func readJSONConfigFile(path string, required bool, dst *Config) error {
	if err := RejectSymlink(path); err != nil {
		return err
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !required {
			return nil
		}
		return fmt.Errorf("%w: read config file %s: %v", contracts.ErrConfigInvalid, path, err)
	}
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return fmt.Errorf("%w: parse config file %s: %v", contracts.ErrConfigInvalid, path, err)
	}
	return nil
}

func applyEnvOverrides(cfg *Config) error {
	if v := strings.TrimSpace(os.Getenv("VERDOR_HUB_DATA_DIR")); v != "" {
		cfg.DataDir = v
	}
	if v := strings.TrimSpace(os.Getenv("VERDOR_HUB_LISTEN_ADDR")); v != "" {
		cfg.Server.ListenAddr = v
	}
	if v := strings.TrimSpace(os.Getenv("VERDOR_HUB_TLS_CERT_FILE")); v != "" {
		cfg.Server.TLSCertFile = v
	}
	if v := strings.TrimSpace(os.Getenv("VERDOR_HUB_TLS_KEY_FILE")); v != "" {
		cfg.Server.TLSKeyFile = v
	}
	if v := strings.TrimSpace(os.Getenv("VERDOR_HUB_STORAGE_DRIVER")); v != "" {
		cfg.Storage.Driver = v
	}
	if v := strings.TrimSpace(os.Getenv("VERDOR_HUB_SQLITE_PATH")); v != "" {
		cfg.Storage.SQLitePath = v
	}
	if v := strings.TrimSpace(os.Getenv("VERDOR_HUB_POSTGRES_DSN")); v != "" {
		cfg.Storage.PostgresDSN = v
	}
	if v := strings.TrimSpace(os.Getenv("VERDOR_HUB_REGISTRATION_MODE")); v != "" {
		cfg.Auth.RegistrationMode = contracts.RegistrationMode(v)
	}
	if err := overrideBoolEnv("VERDOR_HUB_MFA_REQUIRED", &cfg.Auth.MfaRequired); err != nil {
		return err
	}
	if v := strings.TrimSpace(os.Getenv("VERDOR_HUB_JWT_SECRET")); v != "" {
		cfg.Auth.JWTSecret = v
	}
	if v := strings.TrimSpace(os.Getenv("VERDOR_HUB_JWT_SECRET_FILE")); v != "" {
		cfg.Auth.JWTSecretFile = v
	}
	if v := strings.TrimSpace(os.Getenv("VERDOR_HUB_OWNER_USERNAME")); v != "" {
		cfg.Auth.BootstrapOwnerUser = v
	}
	if v := os.Getenv("VERDOR_HUB_OWNER_PASSWORD"); v != "" {
		cfg.Auth.BootstrapOwnerPass = v
	}
	if v := strings.TrimSpace(os.Getenv("VERDOR_HUB_WEBAUTHN_RP_ID")); v != "" {
		cfg.WebAuthn.RPID = v
	}
	if v := strings.TrimSpace(os.Getenv("VERDOR_HUB_WEBAUTHN_RP_NAME")); v != "" {
		cfg.WebAuthn.RPName = v
	}
	if v := strings.TrimSpace(os.Getenv("VERDOR_HUB_WEBAUTHN_RP_ORIGINS")); v != "" {
		cfg.WebAuthn.RPOrigins = parseCSV(v)
	}
	if v := strings.TrimSpace(os.Getenv("VERDOR_HUB_TRUSTED_PROXIES")); v != "" {
		cfg.Security.TrustedProxies = parseCSV(v)
	}
	if v := strings.TrimSpace(os.Getenv("VERDOR_HUB_CORS_ALLOWED_ORIGINS")); v != "" {
		cfg.Security.CORSAllowedOrigins = parseCSV(v)
	}
	if err := overrideIntEnv("VERDOR_HUB_MAX_TUNNELS_PER_ACCOUNT", &cfg.Relay.MaxTunnelsPerAccount); err != nil {
		return err
	}
	if err := overrideInt64Env("VERDOR_HUB_MAX_FRAME_BYTES", &cfg.Relay.MaxFrameBytes); err != nil {
		return err
	}
	if err := overrideInt64Env("VERDOR_HUB_TICKET_TTL_SEC", &cfg.Relay.TicketTTLSec); err != nil {
		return err
	}
	if err := overrideInt64Env("VERDOR_HUB_PAIR_TIMEOUT_SEC", &cfg.Relay.PairTimeoutSec); err != nil {
		return err
	}
	return nil
}

func overrideIntEnv(key string, target *int) error {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil
	}
	val, err := strconv.Atoi(raw)
	if err != nil {
		return fmt.Errorf("%w: invalid integer env %s: %v", contracts.ErrConfigInvalid, key, err)
	}
	*target = val
	return nil
}

func overrideInt64Env(key string, target *int64) error {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil
	}
	val, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		return fmt.Errorf("%w: invalid int64 env %s: %v", contracts.ErrConfigInvalid, key, err)
	}
	*target = val
	return nil
}

func overrideBoolEnv(key string, target *bool) error {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return nil
	}
	val, err := strconv.ParseBool(raw)
	if err != nil {
		return fmt.Errorf("%w: invalid boolean env %s: %v", contracts.ErrConfigInvalid, key, err)
	}
	*target = val
	return nil
}

func parseCSV(raw string) []string {
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}
