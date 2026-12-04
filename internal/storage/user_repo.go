package storage

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出账号仓储持久化实现
// ==============================

// CreateUser 创建新账号记录；用户名冲突时返回 [contracts.ErrConflict]。
func (s *DBStore) CreateUser(ctx context.Context, user contracts.User) error {
	normalizedUsername := contracts.NormalizeUsername(user.Username)
	if strings.TrimSpace(user.ID) == "" || normalizedUsername == "" || strings.TrimSpace(user.PasswordHash) == "" || user.Role == "" {
		return fmt.Errorf("%w: user id, username, password_hash and role are required", contracts.ErrInvalidArgument)
	}

	return s.withWriteLock(func() error {
		err := s.db.WithContext(ctx).Exec(
			`INSERT INTO users (id, username, password_hash, role, disabled, created_at, updated_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?)`,
			user.ID,
			normalizedUsername,
			user.PasswordHash,
			string(user.Role),
			boolToInt(user.Disabled),
			user.CreatedAtMs,
			user.UpdatedAtMs,
		).Error
		return mapWriteErr(err)
	})
}

// GetUserByID 按账号 ID 查询账号；不存在时返回 [contracts.ErrNotFound]。
func (s *DBStore) GetUserByID(ctx context.Context, userID string) (*contracts.User, error) {
	row := s.db.WithContext(ctx).Raw(
		`SELECT id, username, password_hash, role, disabled, created_at, updated_at
		 FROM users WHERE id = ?`,
		userID,
	).Row()
	return scanUserRow(row)
}

// GetUserByUsername 按归一化用户名查询账号；不存在时返回 [contracts.ErrNotFound]。
func (s *DBStore) GetUserByUsername(ctx context.Context, username string) (*contracts.User, error) {
	normalized := contracts.NormalizeUsername(username)
	row := s.db.WithContext(ctx).Raw(
		`SELECT id, username, password_hash, role, disabled, created_at, updated_at
		 FROM users WHERE username = ?`,
		normalized,
	).Row()
	return scanUserRow(row)
}

// CountUsers 返回当前已存在的账号总数。
func (s *DBStore) CountUsers(ctx context.Context) (int64, error) {
	var count int64
	row := s.db.WithContext(ctx).Raw(`SELECT COUNT(1) FROM users`).Row()
	if err := row.Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}

// UpdateUserPassword 原子更新指定账号的密码哈希与更新时间；账号不存在时返回 [contracts.ErrNotFound]。
func (s *DBStore) UpdateUserPassword(ctx context.Context, userID, passwordHash string, updatedAtMs int64) error {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(passwordHash) == "" {
		return fmt.Errorf("%w: user_id and password_hash are required", contracts.ErrInvalidArgument)
	}

	return s.withWriteLock(func() error {
		res := s.db.WithContext(ctx).Exec(
			`UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?`,
			passwordHash,
			updatedAtMs,
			userID,
		)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return contracts.ErrNotFound
		}
		return nil
	})
}

// ==============================
// 私有账号行扫描助手
// ==============================

func scanUserRow(row *sql.Row) (*contracts.User, error) {
	var (
		user     contracts.User
		role     string
		disabled int
	)
	if err := row.Scan(
		&user.ID,
		&user.Username,
		&user.PasswordHash,
		&role,
		&disabled,
		&user.CreatedAtMs,
		&user.UpdatedAtMs,
	); err != nil {
		return nil, mapQueryErr(err)
	}
	user.Role = contracts.UserRole(role)
	user.Disabled = disabled != 0
	return &user, nil
}
