package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	bamboopg "github.com/bamboo-services/bamboo-base-go/plugins/database/adapter/postgres/v2"
	bamboosqlite "github.com/bamboo-services/bamboo-base-go/plugins/database/adapter/sqlite/v2"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"github.com/VerdorAI/VerdorHub/internal/config"
	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出存储结构体与初始化入口
// ==============================

// 支持的底层数据库驱动名称常量（对应 spec/0014 双纯 Go 驱动基线）。
const (
	DriverSQLite   = "sqlite"   // 默认纯 Go SQLite 驱动标识
	DriverPostgres = "postgres" // 可选纯 Go PostgreSQL (pgx/v5) 驱动标识
)

// 编译期验证 DBStore 完整实现 contracts.Store 契约。
var _ contracts.Store = (*DBStore)(nil)

// DBStore 封装 VerdorHub 的双驱动数据库连接与全部持久化仓储实现。
type DBStore struct {
	db      *gorm.DB   // 底层 GORM 数据库句柄
	sqlDB   *sql.DB    // 标准库连接池句柄（用于生命周期与连接数控制）
	driver  string     // 当前启用的存储驱动名（"sqlite" 或 "postgres"）
	writeMu sync.Mutex // SQLite 模式下串行化写入操作的进程内互斥锁
}

// Open 按给定存储配置打开底层 SQLite 或 PostgreSQL 连接池，并自动执行幂等版本化迁移
// （依据 design/0004 §三.1 与 spec/0014 纯 Go 双驱动基线）。
//
// 在 SQLite 模式下：
//   - 非内存路径会先以 0700 权限创建/收紧父目录，拒绝符号链接，并将数据文件权限收敛至 0600；
//   - 强制单连接池、开启 WAL（磁盘库）、foreign_keys=ON 与 busy_timeout=5000；
//   - 全部写入与写事务由内部互斥锁串行化，避免 SQLITE_BUSY 竞争。
//
// 在 PostgreSQL 模式下：
//   - 使用纯 Go pgx/v5 适配器并按配置设置连接池上限与生命周期。
func Open(cfg config.StorageConfig) (*DBStore, error) {
	driver := strings.ToLower(strings.TrimSpace(cfg.Driver))
	if driver == "" {
		driver = DriverSQLite
	}

	switch driver {
	case DriverSQLite:
		return openSQLite(cfg)
	case DriverPostgres:
		return openPostgres(cfg)
	default:
		return nil, fmt.Errorf("%w: unsupported storage driver %q (expected sqlite or postgres)", contracts.ErrConfigInvalid, driver)
	}
}

// Driver 返回当前存储实例所使用的底层数据库驱动名称（"sqlite" 或 "postgres"）。
func (s *DBStore) Driver() string {
	if s == nil {
		return ""
	}
	return s.driver
}

// Close 优雅关闭底层数据库连接池。
func (s *DBStore) Close() error {
	if s == nil || s.sqlDB == nil {
		return nil
	}
	return s.sqlDB.Close()
}

// ==============================
// 私有驱动装配与错误映射助手
// ==============================

func openSQLite(cfg config.StorageConfig) (*DBStore, error) {
	rawPath := strings.TrimSpace(cfg.SQLitePath)
	if rawPath == "" {
		rawPath = ":memory:"
	}

	isMemory := isSQLiteMemoryPath(rawPath)
	filePath := extractSQLiteFilePath(rawPath)

	if !isMemory && filePath != "" {
		if err := config.EnsureSecureDir(filepath.Dir(filePath)); err != nil {
			return nil, fmt.Errorf("prepare sqlite directory: %w", err)
		}
		if err := config.RejectSymlink(filePath); err != nil {
			return nil, fmt.Errorf("validate sqlite file path: %w", err)
		}
	}

	dialector, appErr := bamboosqlite.New(rawPath).Open()
	if appErr != nil {
		return nil, fmt.Errorf("%w: open sqlite adapter: %v", contracts.ErrConfigInvalid, appErr)
	}

	gormDB, err := gorm.Open(dialector, &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		return nil, fmt.Errorf("open sqlite database: %w", err)
	}

	sqlDB, err := gormDB.DB()
	if err != nil {
		return nil, fmt.Errorf("obtain sqlite sql.DB: %w", err)
	}

	sqlDB.SetMaxOpenConns(1)
	sqlDB.SetMaxIdleConns(1)
	sqlDB.SetConnMaxLifetime(0)

	if !isMemory {
		if err := gormDB.Exec("PRAGMA journal_mode=WAL;").Error; err != nil {
			_ = sqlDB.Close()
			return nil, fmt.Errorf("enable sqlite WAL mode: %w", err)
		}
	}
	if err := gormDB.Exec("PRAGMA foreign_keys=ON;").Error; err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("enable sqlite foreign_keys: %w", err)
	}
	if err := gormDB.Exec("PRAGMA busy_timeout=5000;").Error; err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("set sqlite busy_timeout: %w", err)
	}

	if !isMemory && filePath != "" {
		if err := config.RejectSymlink(filePath); err != nil {
			_ = sqlDB.Close()
			return nil, fmt.Errorf("re-validate sqlite file path: %w", err)
		}
		if _, statErr := os.Lstat(filePath); statErr == nil {
			if err := os.Chmod(filePath, config.FilePerm); err != nil {
				_ = sqlDB.Close()
				return nil, fmt.Errorf("chmod sqlite database file %s: %w", filePath, err)
			}
		}
	}

	store := &DBStore{
		db:     gormDB,
		sqlDB:  sqlDB,
		driver: DriverSQLite,
	}
	if err := store.Migrate(context.Background()); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("run sqlite migrations: %w", err)
	}
	if !isMemory && filePath != "" {
		if _, statErr := os.Lstat(filePath); statErr == nil {
			if err := os.Chmod(filePath, config.FilePerm); err != nil {
				_ = sqlDB.Close()
				return nil, fmt.Errorf("chmod sqlite database file %s after migrate: %w", filePath, err)
			}
		}
	}
	return store, nil
}

func openPostgres(cfg config.StorageConfig) (*DBStore, error) {
	dsn := strings.TrimSpace(cfg.PostgresDSN)
	if dsn == "" {
		return nil, fmt.Errorf("%w: storage.postgres_dsn is required when driver is postgres", contracts.ErrConfigInvalid)
	}

	dialector, appErr := bamboopg.New(dsn).Open()
	if appErr != nil {
		return nil, fmt.Errorf("%w: open postgres adapter: %v", contracts.ErrConfigInvalid, appErr)
	}

	gormDB, err := gorm.Open(dialector, &gorm.Config{
		Logger: logger.Default.LogMode(logger.Silent),
	})
	if err != nil {
		return nil, fmt.Errorf("open postgres database: %w", err)
	}

	sqlDB, err := gormDB.DB()
	if err != nil {
		return nil, fmt.Errorf("obtain postgres sql.DB: %w", err)
	}

	maxOpen := cfg.MaxOpenConns
	if maxOpen <= 0 {
		maxOpen = 16
	}
	maxIdle := cfg.MaxIdleConns
	if maxIdle <= 0 {
		maxIdle = 4
	}
	connMaxLife := cfg.ConnMaxLifeSecs
	if connMaxLife <= 0 {
		connMaxLife = 1800
	}
	sqlDB.SetMaxOpenConns(maxOpen)
	sqlDB.SetMaxIdleConns(maxIdle)
	sqlDB.SetConnMaxLifetime(time.Duration(connMaxLife) * time.Second)

	if err := sqlDB.Ping(); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("ping postgres database: %w", err)
	}

	store := &DBStore{
		db:     gormDB,
		sqlDB:  sqlDB,
		driver: DriverPostgres,
	}
	if err := store.Migrate(context.Background()); err != nil {
		_ = sqlDB.Close()
		return nil, fmt.Errorf("run postgres migrations: %w", err)
	}
	return store, nil
}

func (s *DBStore) withWriteLock(fn func() error) error {
	if s.driver == DriverSQLite {
		s.writeMu.Lock()
		defer s.writeMu.Unlock()
	}
	return fn()
}

func isSQLiteMemoryPath(dsn string) bool {
	lower := strings.ToLower(strings.TrimSpace(dsn))
	return lower == ":memory:" ||
		strings.HasPrefix(lower, "file::memory:") ||
		strings.Contains(lower, "mode=memory")
}

func extractSQLiteFilePath(dsn string) string {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" || isSQLiteMemoryPath(trimmed) {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "file:") {
		if parsed, err := url.Parse(trimmed); err == nil {
			if parsed.Path != "" {
				return parsed.Path
			}
			if parsed.Opaque != "" {
				return parsed.Opaque
			}
		}
		rest := trimmed[len("file:"):]
		if idx := strings.IndexByte(rest, '?'); idx >= 0 {
			rest = rest[:idx]
		}
		return rest
	}
	if idx := strings.IndexByte(trimmed, '?'); idx >= 0 {
		return trimmed[:idx]
	}
	return trimmed
}

func mapQueryErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, sql.ErrNoRows) || errors.Is(err, gorm.ErrRecordNotFound) {
		return contracts.ErrNotFound
	}
	return err
}

func mapWriteErr(err error) error {
	if err == nil {
		return nil
	}
	if isUniqueConstraintErr(err) {
		return fmt.Errorf("%w: %v", contracts.ErrConflict, err)
	}
	return err
}

type sqlStateError interface {
	SQLState() string
}

func isUniqueConstraintErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return true
	}
	var pgState sqlStateError
	if errors.As(err, &pgState) && pgState.SQLState() == "23505" {
		return true
	}
	msg := err.Error()
	return strings.Contains(msg, "UNIQUE constraint failed") ||
		strings.Contains(msg, "PRIMARY KEY constraint failed") ||
		strings.Contains(msg, "constraint failed: UNIQUE") ||
		strings.Contains(msg, "duplicate key value violates unique constraint") ||
		strings.Contains(msg, "SQLSTATE 23505")
}

func boolToInt(v bool) int {
	if v {
		return 1
	}
	return 0
}
