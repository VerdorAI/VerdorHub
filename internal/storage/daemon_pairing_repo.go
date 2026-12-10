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
// 导出节点临时配对仓储实现（vhubn_ -> 长期 vhub_）
// ==============================

// 编译期验证 DBStore 完整实现 contracts.DaemonPairingRepository 契约。
var _ contracts.DaemonPairingRepository = (*DBStore)(nil)

// CreateDaemonPairingCode 写入一条新的节点一次性临时配对码脱敏记录。
func (s *DBStore) CreateDaemonPairingCode(ctx context.Context, code contracts.DaemonPairingCode) error {
	if strings.TrimSpace(code.ID) == "" ||
		strings.TrimSpace(code.UserID) == "" ||
		strings.TrimSpace(code.CodeHash) == "" {
		return fmt.Errorf("%w: pairing code id, user_id and code_hash are required", contracts.ErrInvalidArgument)
	}

	return s.withWriteLock(func() error {
		err := s.db.WithContext(ctx).Exec(
			`INSERT INTO daemon_pairing_codes (id, user_id, label, code_prefix, code_hash, expires_at, consumed_at, revoked_at, issued_token_id, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			code.ID,
			code.UserID,
			code.Label,
			code.CodePrefix,
			code.CodeHash,
			code.ExpiresAtMs,
			code.ConsumedAtMs,
			code.RevokedAtMs,
			code.IssuedTokenID,
			code.CreatedAtMs,
		).Error
		return mapWriteErr(err)
	})
}

// ListDaemonPairingCodesByUser 按创建时间倒序列出指定账号名下全部节点临时配对记录。
func (s *DBStore) ListDaemonPairingCodesByUser(ctx context.Context, userID string) ([]contracts.DaemonPairingCode, error) {
	rows, err := s.db.WithContext(ctx).Raw(
		`SELECT id, user_id, label, code_prefix, code_hash, expires_at, consumed_at, revoked_at, issued_token_id, created_at
		 FROM daemon_pairing_codes WHERE user_id = ? ORDER BY created_at DESC`,
		userID,
	).Rows()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []contracts.DaemonPairingCode
	for rows.Next() {
		var item contracts.DaemonPairingCode
		if scanErr := rows.Scan(
			&item.ID,
			&item.UserID,
			&item.Label,
			&item.CodePrefix,
			&item.CodeHash,
			&item.ExpiresAtMs,
			&item.ConsumedAtMs,
			&item.RevokedAtMs,
			&item.IssuedTokenID,
			&item.CreatedAtMs,
		); scanErr != nil {
			return nil, scanErr
		}
		out = append(out, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// RevokeDaemonPairingCode 仅当临时码归属 userID 且尚未兑换时标记吊销；不存在或已消费返回 [contracts.ErrNotFound] / [contracts.ErrFailedPrecondition]。
func (s *DBStore) RevokeDaemonPairingCode(ctx context.Context, userID, linkID string, revokedAtMs int64) error {
	return s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			var (
				ownerID    string
				consumedAt int64
				revokedAt  int64
			)
			err := tx.Raw(
				`SELECT user_id, consumed_at, revoked_at FROM daemon_pairing_codes WHERE id = ?`,
				linkID,
			).Row().Scan(&ownerID, &consumedAt, &revokedAt)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return contracts.ErrNotFound
				}
				return err
			}
			if ownerID != userID {
				return contracts.ErrNotFound
			}
			if consumedAt > 0 {
				return contracts.ErrFailedPrecondition
			}
			if revokedAt > 0 {
				return nil
			}
			return tx.Exec(
				`UPDATE daemon_pairing_codes SET revoked_at = ? WHERE id = ? AND user_id = ? AND consumed_at = 0 AND revoked_at = 0`,
				revokedAtMs,
				linkID,
				userID,
			).Error
		})
	})
}

// ConsumeDaemonPairingAndCreateRelayToken 在单事务内原子核销有效节点临时码，
// 同步签发唯一长期 vhub_ 节点令牌存入 relay_tokens（依据 design/0033 §二.2）。
func (s *DBStore) ConsumeDaemonPairingAndCreateRelayToken(
	ctx context.Context,
	codeHash string,
	nowMs int64,
	buildToken func(link contracts.DaemonPairingCode) (contracts.RelayToken, error),
) (*contracts.User, *contracts.RelayToken, error) {
	if strings.TrimSpace(codeHash) == "" || buildToken == nil {
		return nil, nil, fmt.Errorf("%w: codeHash and buildToken are required", contracts.ErrInvalidArgument)
	}

	var (
		outUser  *contracts.User
		outToken *contracts.RelayToken
	)
	err := s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			var link contracts.DaemonPairingCode
			err := tx.Raw(
				`SELECT id, user_id, label, code_prefix, code_hash, expires_at, consumed_at, revoked_at, issued_token_id, created_at
				 FROM daemon_pairing_codes WHERE code_hash = ?`,
				codeHash,
			).Row().Scan(
				&link.ID,
				&link.UserID,
				&link.Label,
				&link.CodePrefix,
				&link.CodeHash,
				&link.ExpiresAtMs,
				&link.ConsumedAtMs,
				&link.RevokedAtMs,
				&link.IssuedTokenID,
				&link.CreatedAtMs,
			)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return contracts.ErrUnauthorized
				}
				return err
			}
			if link.ConsumedAtMs > 0 || link.RevokedAtMs > 0 || link.ExpiresAtMs <= nowMs {
				return contracts.ErrFailedPrecondition
			}

			var (
				u           contracts.User
				roleStr     string
				disabledInt int
			)
			err = tx.Raw(
				`SELECT id, username, password_hash, role, disabled, created_at, updated_at FROM users WHERE id = ?`,
				link.UserID,
			).Row().Scan(
				&u.ID,
				&u.Username,
				&u.PasswordHash,
				&roleStr,
				&disabledInt,
				&u.CreatedAtMs,
				&u.UpdatedAtMs,
			)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return contracts.ErrUnauthorized
				}
				return err
			}
			u.Role = contracts.UserRole(roleStr)
			u.Disabled = disabledInt != 0
			if u.Disabled {
				return contracts.ErrPermissionDenied
			}

			tokenRec, bErr := buildToken(link)
			if bErr != nil {
				return bErr
			}

			res := tx.Exec(
				`UPDATE daemon_pairing_codes
				 SET consumed_at = ?, issued_token_id = ?
				 WHERE id = ? AND consumed_at = 0 AND revoked_at = 0 AND expires_at > ?`,
				nowMs,
				tokenRec.ID,
				link.ID,
				nowMs,
			)
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				return contracts.ErrFailedPrecondition
			}

			if err := tx.Exec(
				`INSERT INTO relay_tokens (id, user_id, label, token_prefix, token_hash, expires_at, revoked_at, last_used_at, created_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				tokenRec.ID,
				tokenRec.UserID,
				tokenRec.Label,
				tokenRec.TokenPrefix,
				tokenRec.TokenHash,
				tokenRec.ExpiresAtMs,
				tokenRec.RevokedAtMs,
				tokenRec.LastUsedAtMs,
				tokenRec.CreatedAtMs,
			).Error; err != nil {
				return mapWriteErr(err)
			}

			u.PasswordHash = ""
			outUser = &u
			tokenCopy := tokenRec
			outToken = &tokenCopy
			return nil
		})
	})
	if err != nil {
		return nil, nil, err
	}
	return outUser, outToken, nil
}
