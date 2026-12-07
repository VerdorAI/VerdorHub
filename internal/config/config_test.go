package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 配置加载优先级与安全默认值测试
// ==============================

func TestLoadPriorityOrder(t *testing.T) {
	// 1. 仅默认安全值（未提供配置文件、环境变量与 CLI 覆盖）。
	t.Run("defaults", func(t *testing.T) {
		defaultDataDir := filepath.Join(t.TempDir(), "default-hub")
		cfg, err := Load(LoadOptions{DataDir: defaultDataDir})
		if err != nil {
			t.Fatalf("Load defaults failed: %v", err)
		}
		if cfg.Server.ListenAddr != DefaultListenAddr {
			t.Fatalf("expected default listen_addr %q, got %q", DefaultListenAddr, cfg.Server.ListenAddr)
		}
		if cfg.Storage.Driver != "sqlite" {
			t.Fatalf("expected default driver sqlite, got %q", cfg.Storage.Driver)
		}
		if cfg.Storage.SQLitePath != filepath.Join(defaultDataDir, "hub.sqlite3") {
			t.Fatalf("unexpected default sqlite_path: %q", cfg.Storage.SQLitePath)
		}
		if cfg.Auth.RegistrationMode != contracts.RegistrationModeClosedSingleOwner {
			t.Fatalf("expected default registration_mode closed_single_owner, got %q", cfg.Auth.RegistrationMode)
		}
		if cfg.Auth.JWTSecretFile != filepath.Join(defaultDataDir, "jwt.key") {
			t.Fatalf("unexpected default jwt_secret_file: %q", cfg.Auth.JWTSecretFile)
		}
		if cfg.Relay.MaxTunnelsPerAccount != DefaultMaxTunnelsPerAccount {
			t.Fatalf("expected default max_tunnels_per_account %d, got %d", DefaultMaxTunnelsPerAccount, cfg.Relay.MaxTunnelsPerAccount)
		}
		if cfg.Relay.MaxFrameBytes != DefaultMaxFrameBytes {
			t.Fatalf("expected default max_frame_bytes %d, got %d", DefaultMaxFrameBytes, cfg.Relay.MaxFrameBytes)
		}
	})

	// 2. Flags > VERDOR_HUB_* > config.json > 默认值。
	t.Run("flags_over_env_over_file_over_defaults", func(t *testing.T) {
		tmp := t.TempDir()
		fileDataDir := filepath.Join(tmp, "file-data")
		envDataDir := filepath.Join(tmp, "env-data")
		flagDataDir := filepath.Join(tmp, "flag-data")
		cfgPath := filepath.Join(tmp, "config.json")

		fileCfg := map[string]any{
			"data_dir": fileDataDir,
			"server": map[string]any{
				"listen_addr": "127.0.0.1:9001",
			},
			"auth": map[string]any{
				"registration_mode": "open",
			},
			"relay": map[string]any{
				"max_tunnels_per_account": 24,
				"ticket_ttl_sec":          45,
			},
			"security": map[string]any{
				"trusted_proxies": []string{"10.0.0.0/8"},
			},
		}
		raw, err := json.Marshal(fileCfg)
		if err != nil {
			t.Fatalf("marshal config.json failed: %v", err)
		}
		if err := os.WriteFile(cfgPath, raw, FilePerm); err != nil {
			t.Fatalf("write config.json failed: %v", err)
		}

		// 仅配置文件覆盖默认值。
		cfgFromFile, err := Load(LoadOptions{ConfigPath: cfgPath})
		if err != nil {
			t.Fatalf("Load from file failed: %v", err)
		}
		if cfgFromFile.DataDir != fileDataDir ||
			cfgFromFile.Server.ListenAddr != "127.0.0.1:9001" ||
			cfgFromFile.Auth.RegistrationMode != contracts.RegistrationModeOpen ||
			cfgFromFile.Relay.MaxTunnelsPerAccount != 24 ||
			cfgFromFile.Relay.TicketTTLSec != 45 {
			t.Fatalf("unexpected cfgFromFile: %+v", cfgFromFile)
		}

		// 环境变量覆盖配置文件。
		t.Setenv("VERDOR_HUB_DATA_DIR", envDataDir)
		t.Setenv("VERDOR_HUB_LISTEN_ADDR", "127.0.0.1:9002")
		t.Setenv("VERDOR_HUB_REGISTRATION_MODE", string(contracts.RegistrationModeClosedSingleOwner))
		t.Setenv("VERDOR_HUB_MAX_TUNNELS_PER_ACCOUNT", "32")
		t.Setenv("VERDOR_HUB_TRUSTED_PROXIES", "192.168.0.0/16, 127.0.0.1")

		cfgFromEnv, err := Load(LoadOptions{ConfigPath: cfgPath})
		if err != nil {
			t.Fatalf("Load with env override failed: %v", err)
		}
		if cfgFromEnv.DataDir != envDataDir {
			t.Fatalf("expected env data_dir %q, got %q", envDataDir, cfgFromEnv.DataDir)
		}
		if cfgFromEnv.Server.ListenAddr != "127.0.0.1:9002" {
			t.Fatalf("expected env listen_addr 127.0.0.1:9002, got %q", cfgFromEnv.Server.ListenAddr)
		}
		if cfgFromEnv.Auth.RegistrationMode != contracts.RegistrationModeClosedSingleOwner {
			t.Fatalf("expected env registration_mode closed_single_owner, got %q", cfgFromEnv.Auth.RegistrationMode)
		}
		if cfgFromEnv.Relay.MaxTunnelsPerAccount != 32 {
			t.Fatalf("expected env max_tunnels_per_account 32, got %d", cfgFromEnv.Relay.MaxTunnelsPerAccount)
		}
		// 未被 env 覆盖的字段仍沿用 config.json。
		if cfgFromEnv.Relay.TicketTTLSec != 45 {
			t.Fatalf("expected file ticket_ttl_sec 45 preserved, got %d", cfgFromEnv.Relay.TicketTTLSec)
		}
		if len(cfgFromEnv.Security.TrustedProxies) != 2 || cfgFromEnv.Security.TrustedProxies[0] != "192.168.0.0/16" {
			t.Fatalf("unexpected trusted_proxies: %+v", cfgFromEnv.Security.TrustedProxies)
		}

		// CLI Flags（LoadOptions）覆盖环境变量与配置文件。
		cfgFromFlags, err := Load(LoadOptions{
			ConfigPath: cfgPath,
			DataDir:    flagDataDir,
			ListenAddr: "127.0.0.1:9003",
			Version:    "1.2.3-test",
		})
		if err != nil {
			t.Fatalf("Load with flags override failed: %v", err)
		}
		if cfgFromFlags.DataDir != flagDataDir {
			t.Fatalf("expected flag data_dir %q, got %q", flagDataDir, cfgFromFlags.DataDir)
		}
		if cfgFromFlags.Server.ListenAddr != "127.0.0.1:9003" {
			t.Fatalf("expected flag listen_addr 127.0.0.1:9003, got %q", cfgFromFlags.Server.ListenAddr)
		}
		if cfgFromFlags.Server.Version != "1.2.3-test" {
			t.Fatalf("expected flag version 1.2.3-test, got %q", cfgFromFlags.Server.Version)
		}
		// 派生 SQLitePath 与 JWTSecretFile 必须跟随最终 DataDir。
		if cfgFromFlags.Storage.SQLitePath != filepath.Join(flagDataDir, "hub.sqlite3") {
			t.Fatalf("expected sqlite_path derived from flag data_dir, got %q", cfgFromFlags.Storage.SQLitePath)
		}
	})
}

// ==============================
// 符号链接拒绝与 JWT 密钥权限测试
// ==============================

func TestRejectSymlinkConfigAndSecretFiles(t *testing.T) {
	tmp := t.TempDir()

	// 1. 配置文件本身是符号链接。
	realCfg := filepath.Join(tmp, "real-config.json")
	if err := os.WriteFile(realCfg, []byte(`{"server":{"listen_addr":"127.0.0.1:9999"}}`), FilePerm); err != nil {
		t.Fatalf("write real config failed: %v", err)
	}
	symlinkCfg := filepath.Join(tmp, "link-config.json")
	if err := os.Symlink(realCfg, symlinkCfg); err != nil {
		t.Fatalf("create symlink config failed: %v", err)
	}
	if err := RejectSymlink(symlinkCfg); !errors.Is(err, contracts.ErrSymlinkForbidden) {
		t.Fatalf("expected ErrSymlinkForbidden for symlink config, got %v", err)
	}
	if _, err := Load(LoadOptions{ConfigPath: symlinkCfg}); !errors.Is(err, contracts.ErrSymlinkForbidden) {
		t.Fatalf("Load should reject symlink config with ErrSymlinkForbidden, got %v", err)
	}

	// 2. 密钥文件本身是符号链接。
	realSecret := filepath.Join(tmp, "real.key")
	if err := os.WriteFile(realSecret, []byte(strings.Repeat("k", 48)), FilePerm); err != nil {
		t.Fatalf("write real secret failed: %v", err)
	}
	symlinkSecret := filepath.Join(tmp, "jwt.key")
	if err := os.Symlink(realSecret, symlinkSecret); err != nil {
		t.Fatalf("create symlink secret failed: %v", err)
	}
	cfg := DefaultConfig(tmp)
	cfg.Auth.JWTSecretFile = symlinkSecret
	if _, err := LoadOrCreateJWTSecret(cfg); !errors.Is(err, contracts.ErrSymlinkForbidden) {
		t.Fatalf("LoadOrCreateJWTSecret should reject symlink secret file, got %v", err)
	}

	// 3. 父目录是符号链接。
	realDir := filepath.Join(tmp, "real-dir")
	if err := os.MkdirAll(realDir, DirPerm); err != nil {
		t.Fatalf("mkdir realDir failed: %v", err)
	}
	symlinkDir := filepath.Join(tmp, "link-dir")
	if err := os.Symlink(realDir, symlinkDir); err != nil {
		t.Fatalf("create symlink dir failed: %v", err)
	}
	if err := RejectSymlink(filepath.Join(symlinkDir, "jwt.key")); !errors.Is(err, contracts.ErrSymlinkForbidden) {
		t.Fatalf("expected ErrSymlinkForbidden for symlink parent dir, got %v", err)
	}
	if err := EnsureSecureDir(symlinkDir); !errors.Is(err, contracts.ErrSymlinkForbidden) {
		t.Fatalf("EnsureSecureDir should reject symlink dir, got %v", err)
	}
}

func TestLoadOrCreateJWTSecretPermissionsAndPersistence(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "secure-hub-dir")
	secretPath := filepath.Join(dataDir, "jwt.key")

	cfg := DefaultConfig(dataDir)
	cfg.Auth.JWTSecretFile = secretPath

	// 首次调用自动创建 0700 目录与 0600 权限的 32 字节密钥文件。
	firstKey, err := LoadOrCreateJWTSecret(cfg)
	if err != nil {
		t.Fatalf("first LoadOrCreateJWTSecret failed: %v", err)
	}
	if len(firstKey) != 32 {
		t.Fatalf("expected 32-byte jwt secret, got %d bytes", len(firstKey))
	}

	dirInfo, err := os.Stat(dataDir)
	if err != nil {
		t.Fatalf("stat dataDir failed: %v", err)
	}
	if perm := dirInfo.Mode().Perm(); perm != DirPerm {
		t.Fatalf("expected directory perm %o, got %o", DirPerm, perm)
	}

	fileInfo, err := os.Stat(secretPath)
	if err != nil {
		t.Fatalf("stat secretPath failed: %v", err)
	}
	if perm := fileInfo.Mode().Perm(); perm != FilePerm {
		t.Fatalf("expected secret file perm %o, got %o", FilePerm, perm)
	}

	// 第二次调用读取同一密钥文件应返回完全一致的字节序列。
	secondKey, err := LoadOrCreateJWTSecret(cfg)
	if err != nil {
		t.Fatalf("second LoadOrCreateJWTSecret failed: %v", err)
	}
	if !bytes.Equal(firstKey, secondKey) {
		t.Fatalf("expected persisted jwt secret to match on reload")
	}

	// 内联显式密钥长度不足 32 字节须报错。
	shortCfg := DefaultConfig(dataDir)
	shortCfg.Auth.JWTSecret = "too-short-secret"
	if _, err := LoadOrCreateJWTSecret(shortCfg); !errors.Is(err, contracts.ErrConfigInvalid) {
		t.Fatalf("expected ErrConfigInvalid for short inline jwt_secret, got %v", err)
	}
}

// ==============================
// MFA、WebAuthn 与 CORS 配置默认值与校验测试
// ==============================

func TestMFAWebAuthnAndCORSConfig(t *testing.T) {
	// 1. 默认安全基线：mfa_required 默认 true，WebAuthn 默认停用，CORS 默认空。
	defCfg, err := Load(LoadOptions{DataDir: filepath.Join(t.TempDir(), "hub-mfa-def")})
	if err != nil {
		t.Fatalf("Load defaults failed: %v", err)
	}
	if !defCfg.Auth.MfaRequired {
		t.Fatalf("expected default auth.mfa_required to be true")
	}
	if defCfg.WebAuthn.Enabled() || defCfg.WebAuthn.RPName != DefaultWebAuthnRPName {
		t.Fatalf("unexpected default webauthn config: %+v", defCfg.WebAuthn)
	}
	if len(defCfg.Security.CORSAllowedOrigins) != 0 {
		t.Fatalf("expected empty default cors_allowed_origins, got %+v", defCfg.Security.CORSAllowedOrigins)
	}

	// 2. 环境变量覆盖 MFA 强制开关、WebAuthn RP 参数与 CORS 白名单。
	t.Setenv("VERDOR_HUB_MFA_REQUIRED", "false")
	t.Setenv("VERDOR_HUB_WEBAUTHN_RP_ID", "example.com")
	t.Setenv("VERDOR_HUB_WEBAUTHN_RP_NAME", "Verdor Cloud")
	t.Setenv("VERDOR_HUB_WEBAUTHN_RP_ORIGINS", "https://app.example.com/, https://hub.example.com")
	t.Setenv("VERDOR_HUB_CORS_ALLOWED_ORIGINS", "https://app.example.com/, https://admin.example.com")

	envCfg, err := Load(LoadOptions{DataDir: filepath.Join(t.TempDir(), "hub-mfa-env")})
	if err != nil {
		t.Fatalf("Load with MFA/WebAuthn/CORS env failed: %v", err)
	}
	if envCfg.Auth.MfaRequired {
		t.Fatalf("expected VERDOR_HUB_MFA_REQUIRED=false to disable mandatory MFA")
	}
	if !envCfg.WebAuthn.Enabled() || envCfg.WebAuthn.RPID != "example.com" || envCfg.WebAuthn.RPName != "Verdor Cloud" {
		t.Fatalf("unexpected webauthn env config: %+v", envCfg.WebAuthn)
	}
	if len(envCfg.WebAuthn.RPOrigins) != 2 || envCfg.WebAuthn.RPOrigins[0] != "https://app.example.com" {
		t.Fatalf("unexpected normalized rp_origins: %+v", envCfg.WebAuthn.RPOrigins)
	}
	if len(envCfg.Security.CORSAllowedOrigins) != 2 || envCfg.Security.CORSAllowedOrigins[0] != "https://app.example.com" {
		t.Fatalf("unexpected normalized cors_allowed_origins: %+v", envCfg.Security.CORSAllowedOrigins)
	}

	// 3. 通配符 CORS Origin 与非法布尔环境变量必须报错。
	badCORS := DefaultConfig(t.TempDir())
	badCORS.Security.CORSAllowedOrigins = []string{"*"}
	if err := badCORS.NormalizeAndValidate(); !errors.Is(err, contracts.ErrConfigInvalid) {
		t.Fatalf("expected ErrConfigInvalid for wildcard CORS origin, got %v", err)
	}

	t.Setenv("VERDOR_HUB_MFA_REQUIRED", "not-a-bool")
	if _, err := Load(LoadOptions{DataDir: t.TempDir()}); !errors.Is(err, contracts.ErrConfigInvalid) {
		t.Fatalf("expected ErrConfigInvalid for invalid VERDOR_HUB_MFA_REQUIRED, got %v", err)
	}
}
