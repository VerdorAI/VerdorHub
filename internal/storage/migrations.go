package storage

import (
	"context"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出版本化迁移执行与方言 DDL 生成
// ==============================

const createSchemaMigrationsSQL = `CREATE TABLE IF NOT EXISTS schema_migrations (
	version INTEGER PRIMARY KEY,
	applied_at BIGINT NOT NULL
)`

type migrationStep struct {
	version int
	build   func(driver string) ([]string, error)
}

var migrations = []migrationStep{
	{
		version: 1,
		build:   buildV1MigrationSQL,
	},
	{
		version: 2,
		build:   buildV2MigrationSQL,
	},
	{
		version: 3,
		build:   buildV3MigrationSQL,
	},
	{
		version: 4,
		build:   buildV4MigrationSQL,
	},
}

// MigrationSQL 返回指定驱动（"sqlite" 或 "postgres"）的全部版本（v1..v4）DDL 语句列表，
// 供迁移执行与跨驱动方言单测核验（依据 design/0004 §三.1 与 design/0033 §三.1）。
func MigrationSQL(driver string) ([]string, error) {
	var all []string
	for _, step := range migrations {
		stmts, err := step.build(driver)
		if err != nil {
			return nil, err
		}
		all = append(all, stmts...)
	}
	return all, nil
}

// Migrate 按版本顺序幂等执行全部尚未应用的数据库结构迁移（依据 design/0004 §三.1 与 spec/0014）。
//
// 严格通过 schema_migrations 追踪已落盘版本，严禁调用 GORM AutoMigrate 隐式改表。
// 说明：v1 中 refresh_tokens.revoked_at 与 relay_tokens.expires_at/revoked_at/last_used_at
// 采用 BIGINT NOT NULL DEFAULT 0（以 0 作为未设置/永不过期哨兵值），对应 hub.proto 与领域实体约定。
func (s *DBStore) Migrate(ctx context.Context) error {
	if s == nil || s.db == nil {
		return fmt.Errorf("%w: storage is not initialized", contracts.ErrConfigInvalid)
	}
	if ctx == nil {
		ctx = context.Background()
	}

	return s.withWriteLock(func() error {
		if err := s.db.WithContext(ctx).Exec(createSchemaMigrationsSQL).Error; err != nil {
			return fmt.Errorf("create schema_migrations table: %w", err)
		}

		for _, step := range migrations {
			stmts, err := step.build(s.driver)
			if err != nil {
				return fmt.Errorf("build migration v%d for %s: %w", step.version, s.driver, err)
			}

			if err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
				var count int64
				row := tx.Raw("SELECT COUNT(1) FROM schema_migrations WHERE version = ?", step.version).Row()
				if err := row.Scan(&count); err != nil {
					return fmt.Errorf("check migration v%d status: %w", step.version, err)
				}
				if count > 0 {
					return nil
				}

				for idx, stmt := range stmts {
					if err := tx.Exec(stmt).Error; err != nil {
						return fmt.Errorf("execute migration v%d statement #%d: %w", step.version, idx+1, err)
					}
				}

				appliedAt := time.Now().UTC().UnixMilli()
				if err := tx.Exec(
					"INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
					step.version,
					appliedAt,
				).Error; err != nil {
					return fmt.Errorf("record migration v%d: %w", step.version, err)
				}
				return nil
			}); err != nil {
				return err
			}
		}
		return nil
	})
}

// ==============================
// 私有各版本 DDL 构造器
// ==============================

func resolveBinaryColumnType(driver string) (string, error) {
	normalized := strings.ToLower(strings.TrimSpace(driver))
	if normalized == "" {
		normalized = DriverSQLite
	}
	switch normalized {
	case DriverSQLite:
		return "BLOB", nil
	case DriverPostgres:
		return "BYTEA", nil
	default:
		return "", fmt.Errorf("%w: unsupported migration driver %q", contracts.ErrConfigInvalid, driver)
	}
}

func buildV1MigrationSQL(driver string) ([]string, error) {
	binaryType, err := resolveBinaryColumnType(driver)
	if err != nil {
		return nil, err
	}

	return []string{
		`CREATE TABLE IF NOT EXISTS users (
			id TEXT PRIMARY KEY,
			username TEXT NOT NULL UNIQUE,
			password_hash TEXT NOT NULL,
			role TEXT NOT NULL,
			disabled INTEGER NOT NULL DEFAULT 0,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL
		)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS ux_users_username ON users (username)`,
		`CREATE TABLE IF NOT EXISTS refresh_tokens (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			family_id TEXT NOT NULL,
			token_hash TEXT NOT NULL UNIQUE,
			expires_at BIGINT NOT NULL,
			revoked_at BIGINT NOT NULL DEFAULT 0,
			created_at BIGINT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS ix_refresh_tokens_user_id ON refresh_tokens (user_id)`,
		`CREATE INDEX IF NOT EXISTS ix_refresh_tokens_family_id ON refresh_tokens (family_id)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS ux_refresh_tokens_token_hash ON refresh_tokens (token_hash)`,
		`CREATE TABLE IF NOT EXISTS relay_tokens (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			label TEXT NOT NULL,
			token_prefix TEXT NOT NULL,
			token_hash TEXT NOT NULL UNIQUE,
			expires_at BIGINT NOT NULL DEFAULT 0,
			revoked_at BIGINT NOT NULL DEFAULT 0,
			last_used_at BIGINT NOT NULL DEFAULT 0,
			created_at BIGINT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS ix_relay_tokens_user_id ON relay_tokens (user_id)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS ux_relay_tokens_token_hash ON relay_tokens (token_hash)`,
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS nodes (
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			daemon_id TEXT NOT NULL,
			relay_token_id TEXT NOT NULL REFERENCES relay_tokens(id),
			hostname TEXT NOT NULL,
			os_arch TEXT NOT NULL,
			daemon_static_pubkey %s NOT NULL,
			last_seen_at BIGINT NOT NULL,
			created_at BIGINT NOT NULL,
			updated_at BIGINT NOT NULL,
			PRIMARY KEY (user_id, daemon_id)
		)`, binaryType),
		`CREATE INDEX IF NOT EXISTS ix_nodes_relay_token_id ON nodes (relay_token_id)`,
		`CREATE INDEX IF NOT EXISTS ix_nodes_user_last_seen ON nodes (user_id, last_seen_at DESC)`,
	}, nil
}

func buildV2MigrationSQL(driver string) ([]string, error) {
	binaryType, err := resolveBinaryColumnType(driver)
	if err != nil {
		return nil, err
	}

	return []string{
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS user_totp_factors (
			user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
			secret_ciphertext %s NOT NULL,
			secret_nonce %s NOT NULL,
			enabled BOOLEAN NOT NULL DEFAULT FALSE,
			last_used_step BIGINT NOT NULL DEFAULT 0,
			created_at BIGINT NOT NULL,
			verified_at BIGINT
		)`, binaryType, binaryType),
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS user_passkeys (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			label TEXT NOT NULL,
			credential_id %s NOT NULL UNIQUE,
			public_key %s NOT NULL,
			aaguid %s,
			sign_count BIGINT NOT NULL DEFAULT 0,
			transports TEXT NOT NULL DEFAULT '',
			backup_eligible BOOLEAN NOT NULL DEFAULT FALSE,
			backup_state BOOLEAN NOT NULL DEFAULT FALSE,
			created_at BIGINT NOT NULL,
			last_used_at BIGINT
		)`, binaryType, binaryType, binaryType),
		`CREATE INDEX IF NOT EXISTS ix_user_passkeys_user_id ON user_passkeys (user_id)`,
		`CREATE TABLE IF NOT EXISTS user_recovery_codes (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			code_hash TEXT NOT NULL,
			used_at BIGINT,
			created_at BIGINT NOT NULL,
			UNIQUE (user_id, code_hash)
		)`,
		`CREATE INDEX IF NOT EXISTS ix_user_recovery_codes_user_id ON user_recovery_codes (user_id)`,
	}, nil
}

func buildV3MigrationSQL(driver string) ([]string, error) {
	if _, err := resolveBinaryColumnType(driver); err != nil {
		return nil, err
	}

	return []string{
		`CREATE TABLE IF NOT EXISTS client_pairing_codes (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			label TEXT NOT NULL,
			code_prefix TEXT NOT NULL,
			code_hash TEXT NOT NULL UNIQUE,
			expires_at BIGINT NOT NULL,
			consumed_at BIGINT NOT NULL DEFAULT 0,
			revoked_at BIGINT NOT NULL DEFAULT 0,
			created_at BIGINT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS ix_client_pairing_codes_user_id ON client_pairing_codes (user_id)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS ux_client_pairing_codes_code_hash ON client_pairing_codes (code_hash)`,
		`CREATE TABLE IF NOT EXISTS client_grants (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			pairing_code_id TEXT NOT NULL DEFAULT '',
			client_name TEXT NOT NULL,
			platform TEXT NOT NULL,
			token_scope TEXT NOT NULL DEFAULT 'client',
			last_used_at BIGINT NOT NULL DEFAULT 0,
			revoked_at BIGINT NOT NULL DEFAULT 0,
			created_at BIGINT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS ix_client_grants_user_id ON client_grants (user_id)`,
		`ALTER TABLE refresh_tokens ADD COLUMN client_grant_id TEXT NOT NULL DEFAULT ''`,
		`ALTER TABLE refresh_tokens ADD COLUMN scope TEXT NOT NULL DEFAULT 'full'`,
		`CREATE INDEX IF NOT EXISTS ix_refresh_tokens_client_grant_id ON refresh_tokens (client_grant_id)`,
	}, nil
}

func buildV4MigrationSQL(driver string) ([]string, error) {
	if _, err := resolveBinaryColumnType(driver); err != nil {
		return nil, err
	}

	return []string{
		`CREATE TABLE IF NOT EXISTS daemon_pairing_codes (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			label TEXT NOT NULL,
			code_prefix TEXT NOT NULL,
			code_hash TEXT NOT NULL UNIQUE,
			expires_at BIGINT NOT NULL,
			consumed_at BIGINT NOT NULL DEFAULT 0,
			revoked_at BIGINT NOT NULL DEFAULT 0,
			issued_token_id TEXT NOT NULL DEFAULT '',
			created_at BIGINT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS ix_daemon_pairing_codes_user_id ON daemon_pairing_codes (user_id)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS ux_daemon_pairing_codes_code_hash ON daemon_pairing_codes (code_hash)`,
		`CREATE TABLE IF NOT EXISTS oauth_grants (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			client_id TEXT NOT NULL,
			device_name TEXT NOT NULL,
			platform TEXT NOT NULL,
			scope TEXT NOT NULL DEFAULT 'relay',
			last_used_at BIGINT NOT NULL DEFAULT 0,
			revoked_at BIGINT NOT NULL DEFAULT 0,
			created_at BIGINT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS ix_oauth_grants_user_id ON oauth_grants (user_id)`,
		`CREATE TABLE IF NOT EXISTS oauth_auth_codes (
			id TEXT PRIMARY KEY,
			user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
			client_id TEXT NOT NULL,
			redirect_uri TEXT NOT NULL,
			code_hash TEXT NOT NULL UNIQUE,
			code_challenge TEXT NOT NULL,
			code_challenge_method TEXT NOT NULL,
			scope TEXT NOT NULL DEFAULT 'relay',
			device_name TEXT NOT NULL DEFAULT '',
			expires_at BIGINT NOT NULL,
			consumed_at BIGINT NOT NULL DEFAULT 0,
			created_at BIGINT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS ix_oauth_auth_codes_user_id ON oauth_auth_codes (user_id)`,
		`CREATE UNIQUE INDEX IF NOT EXISTS ux_oauth_auth_codes_code_hash ON oauth_auth_codes (code_hash)`,
		`ALTER TABLE refresh_tokens ADD COLUMN oauth_grant_id TEXT NOT NULL DEFAULT ''`,
		`CREATE INDEX IF NOT EXISTS ix_refresh_tokens_oauth_grant_id ON refresh_tokens (oauth_grant_id)`,
		`UPDATE refresh_tokens SET revoked_at = 1, client_grant_id = '' WHERE scope = 'client' AND revoked_at = 0`,
		`DROP TABLE IF EXISTS client_pairing_codes`,
		`DROP TABLE IF EXISTS client_grants`,
	}, nil
}
