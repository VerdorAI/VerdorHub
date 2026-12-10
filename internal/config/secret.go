package config

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出安全目录、符号链接校验与 JWT 密钥加载
// ==============================

// EnsureSecureDir 校验目标目录及其直接父目录不是符号链接，并以 0700 权限创建或收紧目录权限
// （依据 design/0004 与 runbook/0001 §5.1 安全权限基线）。
func EnsureSecureDir(dir string) error {
	cleaned := filepath.Clean(strings.TrimSpace(dir))
	if cleaned == "" || cleaned == "." {
		return fmt.Errorf("%w: directory path cannot be empty", contracts.ErrConfigInvalid)
	}
	if err := RejectSymlink(cleaned); err != nil {
		return err
	}
	if err := os.MkdirAll(cleaned, DirPerm); err != nil {
		return fmt.Errorf("create secure directory %s: %w", cleaned, err)
	}
	if err := RejectSymlink(cleaned); err != nil {
		return err
	}
	if err := os.Chmod(cleaned, DirPerm); err != nil {
		return fmt.Errorf("chmod secure directory %s: %w", cleaned, err)
	}
	return nil
}

// RejectSymlink 检查目标路径及其直接父目录（若存在）是否为符号链接；命中时返回 [contracts.ErrSymlinkForbidden]。
func RejectSymlink(path string) error {
	cleaned := filepath.Clean(strings.TrimSpace(path))
	if cleaned == "" {
		return nil
	}
	for _, candidate := range []string{filepath.Dir(cleaned), cleaned} {
		info, err := os.Lstat(candidate)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return fmt.Errorf("lstat %s: %w", candidate, err)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", contracts.ErrSymlinkForbidden, candidate)
		}
	}
	return nil
}

// LoadOrCreateJWTSecret 返回用于签发与校验 Access Token 的高熵签名密钥（>= 32 字节，参见 design/0004 §二.3）。
// 若 cfg.Auth.JWTSecret 已显式配置则直接使用；否则从 cfg.Auth.JWTSecretFile 读取，
// 若文件不存在则以 0600 权限原子生成并持久化 32 字节密码学随机密钥。
func LoadOrCreateJWTSecret(cfg *Config) ([]byte, error) {
	if cfg == nil {
		return nil, fmt.Errorf("%w: config cannot be nil", contracts.ErrConfigInvalid)
	}
	if cfg.Auth.JWTSecret != "" {
		if len(cfg.Auth.JWTSecret) < 32 {
			return nil, fmt.Errorf("%w: jwt_secret must be at least 32 bytes", contracts.ErrConfigInvalid)
		}
		return []byte(cfg.Auth.JWTSecret), nil
	}

	secretFile := strings.TrimSpace(cfg.Auth.JWTSecretFile)
	if secretFile == "" {
		secretFile = filepath.Join(cfg.DataDir, "jwt.key")
	}
	if err := EnsureSecureDir(filepath.Dir(secretFile)); err != nil {
		return nil, err
	}
	if err := RejectSymlink(secretFile); err != nil {
		return nil, err
	}

	if raw, err := os.ReadFile(secretFile); err == nil {
		trimmed := strings.TrimSpace(string(raw))
		decoded, decErr := base64.RawURLEncoding.DecodeString(trimmed)
		if decErr == nil && len(decoded) >= 32 {
			_ = os.Chmod(secretFile, FilePerm)
			return decoded, nil
		}
		if len(trimmed) >= 32 {
			_ = os.Chmod(secretFile, FilePerm)
			return []byte(trimmed), nil
		}
		return nil, fmt.Errorf("%w: jwt secret file %s is shorter than 32 bytes", contracts.ErrConfigInvalid, secretFile)
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read jwt secret file %s: %w", secretFile, err)
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate random jwt secret: %w", err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(key) + "\n"
	if err := writeFileAtomic0600(secretFile, []byte(encoded)); err != nil {
		return nil, err
	}
	return key, nil
}

// ==============================
// 私有原子文件写入助手
// ==============================

func writeFileAtomic0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".verdor-hub-secret-*")
	if err != nil {
		return fmt.Errorf("create temp secret file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(FilePerm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp secret file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp secret file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp secret file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp secret file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename temp secret file to %s: %w", path, err)
	}
	cleanup = false
	return nil
}
