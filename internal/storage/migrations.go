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
}

// MigrationSQL 返回指定驱动（"sqlite" 或 "postgres"）的完整 v1 初始化 DDL 语句列表，
// 供迁移执行与跨驱动方言单测核验。
func MigrationSQL(driver string) ([]string, error) {
	return buildV1MigrationSQL(driver)
}

// Migrate 按版本顺序幂等执行全部尚未应用的数据库结构迁移。
//
// 严格通过 schema_migrations 追踪已落盘版本，严禁调用 GORM AutoMigrate 隐式改表。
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

func buildV1MigrationSQL(driver string) ([]string, error) {
	normalized := strings.ToLower(strings.TrimSpace(driver))
	if normalized == "" {
		normalized = DriverSQLite
	}

	var binaryType string
	switch normalized {
	case DriverSQLite:
		binaryType = "BLOB"
	case DriverPostgres:
		binaryType = "BYTEA"
	default:
		return nil, fmt.Errorf("%w: unsupported migration driver %q", contracts.ErrConfigInvalid, driver)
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
