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
// 导出客户端配对码与客户端授权仓储持久化实现
// ==============================

// CreatePairingCode 写入一条新的一次性客户端配对码脱敏记录。
func (s *DBStore) CreatePairingCode(ctx context.Context, code contracts.ClientPairingCode) error {
	if strings.TrimSpace(code.ID) == "" ||
		strings.TrimSpace(code.UserID) == "" ||
		strings.TrimSpace(code.Label) == "" ||
		strings.TrimSpace(code.CodePrefix) == "" ||
		strings.TrimSpace(code.CodeHash) == "" ||
		code.ExpiresAtMs <= 0 {
		return fmt.Errorf("%w: pairing code id, user_id, label, prefix, hash and expires_at are required", contracts.ErrInvalidArgument)
	}

	return s.withWriteLock(func() error {
		err := s.db.WithContext(ctx).Exec(
			`INSERT INTO client_pairing_codes (
				id, user_id, label, code_prefix, code_hash,
				expires_at, consumed_at, revoked_at, created_at
			) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			code.ID,
			code.UserID,
			code.Label,
			code.CodePrefix,
			code.CodeHash,
			code.ExpiresAtMs,
			code.ConsumedAtMs,
			code.RevokedAtMs,
			code.CreatedAtMs,
		).Error
		return mapWriteErr(err)
	})
}

// ListPairingCodesByUser 按创建时间倒序列出指定账号名下全部配对码记录。
func (s *DBStore) ListPairingCodesByUser(ctx context.Context, userID string) ([]contracts.ClientPairingCode, error) {
	rows, err := s.db.WithContext(ctx).Raw(
		`SELECT id, user_id, label, code_prefix, code_hash,
		        expires_at, consumed_at, revoked_at, created_at
		 FROM client_pairing_codes
		 WHERE user_id = ?
		 ORDER BY created_at DESC, id DESC`,
		userID,
	).Rows()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	items := make([]contracts.ClientPairingCode, 0)
	for rows.Next() {
		item, err := scanPairingCodeScanner(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, *item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

// RevokePairingCode 仅当配对码归属 userID 且尚未消费时标记吊销；不存在或不属于该用户返回 [contracts.ErrNotFound]。
func (s *DBStore) RevokePairingCode(ctx context.Context, userID, linkID string, revokedAtMs int64) error {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(linkID) == "" {
		return fmt.Errorf("%w: user_id and link_id are required", contracts.ErrInvalidArgument)
	}

	return s.withWriteLock(func() error {
		res := s.db.WithContext(ctx).Exec(
			`UPDATE client_pairing_codes
			 SET revoked_at = ?
			 WHERE id = ? AND user_id = ? AND consumed_at = 0 AND revoked_at = 0`,
			revokedAtMs,
			linkID,
			userID,
		)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected > 0 {
			return nil
		}

		var existingConsumed int64
		err := s.db.WithContext(ctx).Raw(
			`SELECT consumed_at FROM client_pairing_codes WHERE id = ? AND user_id = ?`,
			linkID,
			userID,
		).Row().Scan(&existingConsumed)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return contracts.ErrNotFound
			}
			return err
		}
		if existingConsumed > 0 {
			return fmt.Errorf("%w: pairing link already consumed", contracts.ErrFailedPrecondition)
		}
		return nil
	})
}

// ConsumePairingAndCreateGrant 在单事务内原子核销一次性配对码并创建客户端授权及首条 Refresh Token。
func (s *DBStore) ConsumePairingAndCreateGrant(
	ctx context.Context,
	codeHash string,
	nowMs int64,
	grant contracts.ClientGrant,
	refreshToken contracts.RefreshToken,
) (*contracts.User, *contracts.ClientGrant, error) {
	if strings.TrimSpace(codeHash) == "" ||
		strings.TrimSpace(grant.ID) == "" ||
		strings.TrimSpace(refreshToken.ID) == "" ||
		strings.TrimSpace(refreshToken.FamilyID) == "" ||
		strings.TrimSpace(refreshToken.TokenHash) == "" {
		return nil, nil, fmt.Errorf("%w: pairing code hash, grant and refresh token are required", contracts.ErrInvalidArgument)
	}

	var (
		outUser  *contracts.User
		outGrant *contracts.ClientGrant
	)

	err := s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			var (
				linkID     string
				userID     string
				expiresAt  int64
				consumedAt int64
				revokedAt  int64
			)
			row := tx.Raw(
				`SELECT id, user_id, expires_at, consumed_at, revoked_at
				 FROM client_pairing_codes
				 WHERE code_hash = ?`,
				codeHash,
			).Row()
			if err := row.Scan(&linkID, &userID, &expiresAt, &consumedAt, &revokedAt); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return contracts.ErrUnauthorized
				}
				return err
			}
			if consumedAt > 0 || revokedAt > 0 || expiresAt <= nowMs {
				return fmt.Errorf("%w: pairing link has already been used, revoked, or expired", contracts.ErrFailedPrecondition)
			}

			res := tx.Exec(
				`UPDATE client_pairing_codes
				 SET consumed_at = ?
				 WHERE id = ? AND consumed_at = 0 AND revoked_at = 0 AND expires_at > ?`,
				nowMs,
				linkID,
				nowMs,
			)
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				return fmt.Errorf("%w: pairing link has already been used, revoked, or expired", contracts.ErrFailedPrecondition)
			}

			var (
				u        contracts.User
				role     string
				disabled int
			)
			uRow := tx.Raw(
				`SELECT id, username, password_hash, role, disabled, created_at, updated_at
				 FROM users WHERE id = ?`,
				userID,
			).Row()
			if err := uRow.Scan(&u.ID, &u.Username, &u.PasswordHash, &role, &disabled, &u.CreatedAtMs, &u.UpdatedAtMs); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return contracts.ErrUnauthorized
				}
				return err
			}
			u.Role = contracts.UserRole(role)
			u.Disabled = disabled != 0
			if u.Disabled {
				return contracts.ErrPermissionDenied
			}

			grant.UserID = u.ID
			grant.PairingCodeID = linkID
			grant.TokenScope = contracts.TokenScopeClient
			grant.LastUsedAtMs = nowMs
			grant.RevokedAtMs = 0
			grant.CreatedAtMs = nowMs

			if err := tx.Exec(
				`INSERT INTO client_grants (
					id, user_id, pairing_code_id, client_name, platform,
					token_scope, last_used_at, revoked_at, created_at
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				grant.ID,
				grant.UserID,
				grant.PairingCodeID,
				grant.ClientName,
				grant.Platform,
				string(grant.TokenScope),
				grant.LastUsedAtMs,
				grant.RevokedAtMs,
				grant.CreatedAtMs,
			).Error; err != nil {
				return mapWriteErr(err)
			}

			if err := tx.Exec(
				`INSERT INTO refresh_tokens (
					id, user_id, family_id, client_grant_id, scope,
					token_hash, expires_at, revoked_at, created_at
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				refreshToken.ID,
				u.ID,
				refreshToken.FamilyID,
				grant.ID,
				string(contracts.TokenScopeClient),
				refreshToken.TokenHash,
				refreshToken.ExpiresAtMs,
				0,
				nowMs,
			).Error; err != nil {
				return mapWriteErr(err)
			}

			outUser = &u
			grantCopy := grant
			outGrant = &grantCopy
			return nil
		})
	})
	if err != nil {
		return nil, nil, err
	}
	return outUser, outGrant, nil
}

// GetClientGrantByID 按 ID 查询客户端授权记录；不存在时返回 [contracts.ErrNotFound]。
func (s *DBStore) GetClientGrantByID(ctx context.Context, grantID string) (*contracts.ClientGrant, error) {
	row := s.db.WithContext(ctx).Raw(
		`SELECT id, user_id, pairing_code_id, client_name, platform,
		        token_scope, last_used_at, revoked_at, created_at
		 FROM client_grants WHERE id = ?`,
		grantID,
	).Row()
	return scanClientGrantScanner(row)
}

// ListClientGrantsByUser 按创建时间倒序列出指定账号名下全部客户端授权记录。
func (s *DBStore) ListClientGrantsByUser(ctx context.Context, userID string) ([]contracts.ClientGrant, error) {
	rows, err := s.db.WithContext(ctx).Raw(
		`SELECT id, user_id, pairing_code_id, client_name, platform,
		        token_scope, last_used_at, revoked_at, created_at
		 FROM client_grants
		 WHERE user_id = ?
		 ORDER BY created_at DESC, id DESC`,
		userID,
	).Rows()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	items := make([]contracts.ClientGrant, 0)
	for rows.Next() {
		item, err := scanClientGrantScanner(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, *item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return items, nil
}

// RevokeClientGrant 在单事务内吊销归属 userID 的客户端授权并作废全部关联 Refresh Token。
func (s *DBStore) RevokeClientGrant(ctx context.Context, userID, grantID string, revokedAtMs int64) error {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(grantID) == "" {
		return fmt.Errorf("%w: user_id and grant_id are required", contracts.ErrInvalidArgument)
	}

	return s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			var existingRevoked int64
			err := tx.Raw(
				`SELECT revoked_at FROM client_grants WHERE id = ? AND user_id = ?`,
				grantID,
				userID,
			).Row().Scan(&existingRevoked)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return contracts.ErrNotFound
				}
				return err
			}

			if existingRevoked == 0 {
				if err := tx.Exec(
					`UPDATE client_grants SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at = 0`,
					revokedAtMs,
					grantID,
					userID,
				).Error; err != nil {
					return err
				}
			}

			if err := tx.Exec(
				`UPDATE refresh_tokens SET revoked_at = ? WHERE client_grant_id = ? AND revoked_at = 0`,
				revokedAtMs,
				grantID,
			).Error; err != nil {
				return err
			}
			return nil
		})
	})
}

// TouchClientGrantLastUsed 更新客户端授权最近活跃时间戳。
func (s *DBStore) TouchClientGrantLastUsed(ctx context.Context, grantID string, usedAtMs int64) error {
	if strings.TrimSpace(grantID) == "" {
		return nil
	}
	return s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Exec(
			`UPDATE client_grants SET last_used_at = ? WHERE id = ? AND last_used_at < ?`,
			usedAtMs,
			grantID,
			usedAtMs,
		).Error
	})
}

func scanPairingCodeScanner(scanner interface{ Scan(...any) error }) (*contracts.ClientPairingCode, error) {
	var item contracts.ClientPairingCode
	if err := scanner.Scan(
		&item.ID,
		&item.UserID,
		&item.Label,
		&item.CodePrefix,
		&item.CodeHash,
		&item.ExpiresAtMs,
		&item.ConsumedAtMs,
		&item.RevokedAtMs,
		&item.CreatedAtMs,
	); err != nil {
		return nil, mapQueryErr(err)
	}
	return &item, nil
}

func scanClientGrantScanner(scanner interface{ Scan(...any) error }) (*contracts.ClientGrant, error) {
	var (
		item     contracts.ClientGrant
		scopeStr string
	)
	if err := scanner.Scan(
		&item.ID,
		&item.UserID,
		&item.PairingCodeID,
		&item.ClientName,
		&item.Platform,
		&scopeStr,
		&item.LastUsedAtMs,
		&item.RevokedAtMs,
		&item.CreatedAtMs,
	); err != nil {
		return nil, mapQueryErr(err)
	}
	if scopeStr != "" {
		item.TokenScope = contracts.TokenScope(scopeStr)
	} else {
		item.TokenScope = contracts.TokenScopeClient
	}
	return &item, nil
}
