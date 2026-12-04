package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"gorm.io/gorm"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出 Relay 中心令牌仓储持久化实现
// ==============================

// CreateRelayToken 写入一条新的 Relay 中心令牌脱敏记录。
func (s *DBStore) CreateRelayToken(ctx context.Context, token contracts.RelayToken) error {
	if strings.TrimSpace(token.ID) == "" ||
		strings.TrimSpace(token.UserID) == "" ||
		strings.TrimSpace(token.Label) == "" ||
		strings.TrimSpace(token.TokenPrefix) == "" ||
		strings.TrimSpace(token.TokenHash) == "" {
		return fmt.Errorf("%w: relay token id, user_id, label, token_prefix and token_hash are required", contracts.ErrInvalidArgument)
	}

	return s.withWriteLock(func() error {
		err := s.db.WithContext(ctx).Exec(
			`INSERT INTO relay_tokens (
				id, user_id, label, token_prefix, token_hash,
				expires_at, revoked_at, last_used_at, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			token.ID,
			token.UserID,
			token.Label,
			token.TokenPrefix,
			token.TokenHash,
			token.ExpiresAtMs,
			token.RevokedAtMs,
			token.LastUsedAtMs,
			token.CreatedAtMs,
		).Error
		return mapWriteErr(err)
	})
}

// GetRelayTokenByHash 按 SHA-256 哈希查询令牌；不存在时返回 [contracts.ErrNotFound]。
func (s *DBStore) GetRelayTokenByHash(ctx context.Context, tokenHash string) (*contracts.RelayToken, error) {
	row := s.db.WithContext(ctx).Raw(
		`SELECT id, user_id, label, token_prefix, token_hash,
		        expires_at, revoked_at, last_used_at, created_at
		 FROM relay_tokens WHERE token_hash = ?`,
		tokenHash,
	).Row()
	return scanRelayTokenRow(row)
}

// ListRelayTokensByUser 按创建时间倒序列出指定账号名下全部令牌记录。
func (s *DBStore) ListRelayTokensByUser(ctx context.Context, userID string) ([]contracts.RelayToken, error) {
	rows, err := s.db.WithContext(ctx).Raw(
		`SELECT id, user_id, label, token_prefix, token_hash,
		        expires_at, revoked_at, last_used_at, created_at
		 FROM relay_tokens
		 WHERE user_id = ?
		 ORDER BY created_at DESC, id DESC`,
		userID,
	).Rows()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	tokens := make([]contracts.RelayToken, 0)
	for rows.Next() {
		item, err := scanRelayTokenScanner(rows)
		if err != nil {
			return nil, err
		}
		tokens = append(tokens, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return tokens, nil
}

// RevokeRelayToken 仅当令牌归属 userID 时标记吊销时间；不存在或不属于该账号返回 [contracts.ErrNotFound]。
func (s *DBStore) RevokeRelayToken(ctx context.Context, userID, tokenID string, revokedAtMs int64) error {
	return s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			var existingRevoked sql.NullInt64
			err := tx.Raw(
				`SELECT revoked_at FROM relay_tokens WHERE id = ? AND user_id = ?`,
				tokenID,
				userID,
			).Row().Scan(&existingRevoked)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return contracts.ErrNotFound
				}
				return err
			}
			if existingRevoked.Valid && existingRevoked.Int64 > 0 {
				return nil
			}
			return tx.Exec(
				`UPDATE relay_tokens SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at = 0`,
				revokedAtMs,
				tokenID,
				userID,
			).Error
		})
	})
}

// RevokeRelayTokenByID 按令牌 ID 直接吊销并返回所属账号 ID；不存在时返回 [contracts.ErrNotFound]。
func (s *DBStore) RevokeRelayTokenByID(ctx context.Context, tokenID string, revokedAtMs int64) (string, error) {
	var ownerID string
	err := s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			var existingRevoked sql.NullInt64
			err := tx.Raw(
				`SELECT user_id, revoked_at FROM relay_tokens WHERE id = ?`,
				tokenID,
			).Row().Scan(&ownerID, &existingRevoked)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return contracts.ErrNotFound
				}
				return err
			}
			if existingRevoked.Valid && existingRevoked.Int64 > 0 {
				return nil
			}
			return tx.Exec(
				`UPDATE relay_tokens SET revoked_at = ? WHERE id = ? AND revoked_at = 0`,
				revokedAtMs,
				tokenID,
			).Error
		})
	})
	if err != nil {
		return "", err
	}
	return ownerID, nil
}

// TouchRelayTokenLastUsed 更新指定令牌最近使用时间戳（仅向前推进，不倒退）。
func (s *DBStore) TouchRelayTokenLastUsed(ctx context.Context, tokenID string, usedAtMs int64) error {
	return s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Exec(
			`UPDATE relay_tokens SET last_used_at = ? WHERE id = ? AND last_used_at < ?`,
			usedAtMs,
			tokenID,
			usedAtMs,
		).Error
	})
}

// ==============================
// 私有令牌行扫描助手
// ==============================

type rowScanner interface {
	Scan(dest ...any) error
}

func scanRelayTokenRow(row *sql.Row) (*contracts.RelayToken, error) {
	item, err := scanRelayTokenScanner(row)
	if err != nil {
		return nil, mapQueryErr(err)
	}
	return &item, nil
}

func scanRelayTokenScanner(scanner rowScanner) (contracts.RelayToken, error) {
	var (
		item       contracts.RelayToken
		expiresAt  sql.NullInt64
		revokedAt  sql.NullInt64
		lastUsedAt sql.NullInt64
	)
	if err := scanner.Scan(
		&item.ID,
		&item.UserID,
		&item.Label,
		&item.TokenPrefix,
		&item.TokenHash,
		&expiresAt,
		&revokedAt,
		&lastUsedAt,
		&item.CreatedAtMs,
	); err != nil {
		return contracts.RelayToken{}, err
	}
	if expiresAt.Valid {
		item.ExpiresAtMs = expiresAt.Int64
	}
	if revokedAt.Valid {
		item.RevokedAtMs = revokedAt.Int64
	}
	if lastUsedAt.Valid {
		item.LastUsedAtMs = lastUsedAt.Int64
	}
	return item, nil
}
