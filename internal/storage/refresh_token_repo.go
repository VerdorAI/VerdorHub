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
// 导出刷新令牌仓储持久化实现
// ==============================

// CreateRefreshToken 写入一条新的刷新令牌哈希记录。
func (s *DBStore) CreateRefreshToken(ctx context.Context, token contracts.RefreshToken) error {
	if strings.TrimSpace(token.ID) == "" ||
		strings.TrimSpace(token.UserID) == "" ||
		strings.TrimSpace(token.FamilyID) == "" ||
		strings.TrimSpace(token.TokenHash) == "" {
		return fmt.Errorf("%w: refresh token id, user_id, family_id and token_hash are required", contracts.ErrInvalidArgument)
	}

	scope := token.Scope
	if scope == "" {
		if strings.TrimSpace(token.OAuthGrantID) != "" {
			scope = contracts.TokenScopeOAuth
		} else {
			scope = contracts.TokenScopeFull
		}
	}

	return s.withWriteLock(func() error {
		err := s.db.WithContext(ctx).Exec(
			`INSERT INTO refresh_tokens (id, user_id, family_id, oauth_grant_id, scope, token_hash, expires_at, revoked_at, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			token.ID,
			token.UserID,
			token.FamilyID,
			token.OAuthGrantID,
			string(scope),
			token.TokenHash,
			token.ExpiresAtMs,
			token.RevokedAtMs,
			token.CreatedAtMs,
		).Error
		return mapWriteErr(err)
	})
}

// GetRefreshTokenByHash 按 SHA-256 哈希查询刷新令牌；不存在时返回 [contracts.ErrNotFound]。
func (s *DBStore) GetRefreshTokenByHash(ctx context.Context, tokenHash string) (*contracts.RefreshToken, error) {
	row := s.db.WithContext(ctx).Raw(
		`SELECT id, user_id, family_id, oauth_grant_id, scope, token_hash, expires_at, revoked_at, created_at
		 FROM refresh_tokens WHERE token_hash = ?`,
		tokenHash,
	).Row()

	var (
		token     contracts.RefreshToken
		scopeStr  string
		revokedAt sql.NullInt64
	)
	if err := row.Scan(
		&token.ID,
		&token.UserID,
		&token.FamilyID,
		&token.OAuthGrantID,
		&scopeStr,
		&token.TokenHash,
		&token.ExpiresAtMs,
		&revokedAt,
		&token.CreatedAtMs,
	); err != nil {
		return nil, mapQueryErr(err)
	}
	if revokedAt.Valid {
		token.RevokedAtMs = revokedAt.Int64
	}
	if scopeStr != "" {
		token.Scope = contracts.TokenScope(scopeStr)
	} else {
		token.Scope = contracts.TokenScopeFull
	}
	return &token, nil
}

// RotateRefreshToken 在单事务中原子吊销旧刷新令牌并写入新刷新令牌（依据 design/0004 §二.3 轮换安全策略）。
//
// 若旧令牌不存在返回 [contracts.ErrNotFound]；若旧令牌已被吊销或并发更新受影响行数为 0，
// 则返回 [contracts.ErrRefreshTokenReused]。
func (s *DBStore) RotateRefreshToken(ctx context.Context, oldTokenID string, revokedAtMs int64, next contracts.RefreshToken) error {
	if strings.TrimSpace(oldTokenID) == "" ||
		strings.TrimSpace(next.ID) == "" ||
		strings.TrimSpace(next.UserID) == "" ||
		strings.TrimSpace(next.FamilyID) == "" ||
		strings.TrimSpace(next.TokenHash) == "" {
		return fmt.Errorf("%w: old token id and next refresh token fields are required", contracts.ErrInvalidArgument)
	}

	return s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			var existingRevoked sql.NullInt64
			err := tx.Raw(
				`SELECT revoked_at FROM refresh_tokens WHERE id = ?`,
				oldTokenID,
			).Row().Scan(&existingRevoked)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return contracts.ErrNotFound
				}
				return err
			}
			if existingRevoked.Valid && existingRevoked.Int64 > 0 {
				return contracts.ErrRefreshTokenReused
			}

			res := tx.Exec(
				`UPDATE refresh_tokens SET revoked_at = ? WHERE id = ? AND revoked_at = 0`,
				revokedAtMs,
				oldTokenID,
			)
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				return contracts.ErrRefreshTokenReused
			}

			nextScope := next.Scope
			if nextScope == "" {
				if strings.TrimSpace(next.OAuthGrantID) != "" {
					nextScope = contracts.TokenScopeOAuth
				} else {
					nextScope = contracts.TokenScopeFull
				}
			}

			if err := tx.Exec(
				`INSERT INTO refresh_tokens (id, user_id, family_id, oauth_grant_id, scope, token_hash, expires_at, revoked_at, created_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				next.ID,
				next.UserID,
				next.FamilyID,
				next.OAuthGrantID,
				string(nextScope),
				next.TokenHash,
				next.ExpiresAtMs,
				next.RevokedAtMs,
				next.CreatedAtMs,
			).Error; err != nil {
				return mapWriteErr(err)
			}
			return nil
		})
	})
}

// RevokeRefreshTokenByHash 按哈希幂等吊销单条刷新令牌。
func (s *DBStore) RevokeRefreshTokenByHash(ctx context.Context, tokenHash string, revokedAtMs int64) error {
	return s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Exec(
			`UPDATE refresh_tokens SET revoked_at = ? WHERE token_hash = ? AND revoked_at = 0`,
			revokedAtMs,
			tokenHash,
		).Error
	})
}

// RevokeRefreshTokenFamily 吊销同一轮换族下的全部未吊销刷新令牌。
func (s *DBStore) RevokeRefreshTokenFamily(ctx context.Context, familyID string, revokedAtMs int64) error {
	return s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Exec(
			`UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at = 0`,
			revokedAtMs,
			familyID,
		).Error
	})
}

// RevokeAllUserRefreshTokens 吊销指定账号名下全部未吊销刷新令牌。
func (s *DBStore) RevokeAllUserRefreshTokens(ctx context.Context, userID string, revokedAtMs int64) error {
	return s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Exec(
			`UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at = 0`,
			revokedAtMs,
			userID,
		).Error
	})
}

// CountRefreshTokensByUser 统计指定账号名下（或 userID 为空时全表）的刷新令牌记录总数。
func (s *DBStore) CountRefreshTokensByUser(ctx context.Context, userID string) (int64, error) {
	var count int64
	var row *sql.Row
	if strings.TrimSpace(userID) == "" {
		row = s.db.WithContext(ctx).Raw(`SELECT COUNT(1) FROM refresh_tokens`).Row()
	} else {
		row = s.db.WithContext(ctx).Raw(`SELECT COUNT(1) FROM refresh_tokens WHERE user_id = ?`, userID).Row()
	}
	if err := row.Scan(&count); err != nil {
		return 0, err
	}
	return count, nil
}
