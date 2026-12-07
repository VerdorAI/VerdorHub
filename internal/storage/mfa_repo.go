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
// 导出 TOTP 因子持久化实现
// ==============================

// UpsertTotpFactor 在单事务中写入或覆盖指定账号尚未启用的加密 TOTP 种子（用于发起或重新发起绑定）。
//
// 若该账号已存在已启用（enabled = TRUE）的 TOTP 因子，则拒绝覆盖并返回 [contracts.ErrConflict]。
func (s *DBStore) UpsertTotpFactor(ctx context.Context, factor contracts.UserTotpFactor) error {
	if strings.TrimSpace(factor.UserID) == "" || len(factor.SecretCiphertext) == 0 || len(factor.SecretNonce) == 0 {
		return fmt.Errorf("%w: user_id, secret_ciphertext and secret_nonce are required", contracts.ErrInvalidArgument)
	}

	var verifiedAt any
	if factor.VerifiedAtMs > 0 {
		verifiedAt = factor.VerifiedAtMs
	}

	return s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if err := s.lockUserRowTx(tx, factor.UserID); err != nil {
				return err
			}

			var existingEnabled bool
			err := tx.Raw(
				`SELECT enabled FROM user_totp_factors WHERE user_id = ?`,
				factor.UserID,
			).Row().Scan(&existingEnabled)
			if err == nil {
				if existingEnabled {
					return fmt.Errorf("%w: totp is already enabled", contracts.ErrConflict)
				}
				res := tx.Exec(
					`UPDATE user_totp_factors
					 SET secret_ciphertext = ?, secret_nonce = ?, enabled = ?, last_used_step = ?, created_at = ?, verified_at = ?
					 WHERE user_id = ? AND enabled = ?`,
					factor.SecretCiphertext,
					factor.SecretNonce,
					factor.Enabled,
					factor.LastUsedStep,
					factor.CreatedAtMs,
					verifiedAt,
					factor.UserID,
					false,
				)
				if res.Error != nil {
					return mapWriteErr(res.Error)
				}
				if res.RowsAffected == 0 {
					return fmt.Errorf("%w: totp is already enabled", contracts.ErrConflict)
				}
				return nil
			}
			if !errors.Is(err, sql.ErrNoRows) {
				return err
			}

			insertErr := tx.Exec(
				`INSERT INTO user_totp_factors (user_id, secret_ciphertext, secret_nonce, enabled, last_used_step, created_at, verified_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?)`,
				factor.UserID,
				factor.SecretCiphertext,
				factor.SecretNonce,
				factor.Enabled,
				factor.LastUsedStep,
				factor.CreatedAtMs,
				verifiedAt,
			).Error
			return mapWriteErr(insertErr)
		})
	})
}

// GetTotpFactor 查询指定账号的 TOTP 因子；不存在时返回 [contracts.ErrNotFound]。
func (s *DBStore) GetTotpFactor(ctx context.Context, userID string) (*contracts.UserTotpFactor, error) {
	row := s.db.WithContext(ctx).Raw(
		`SELECT user_id, secret_ciphertext, secret_nonce, enabled, last_used_step, created_at, verified_at
		 FROM user_totp_factors WHERE user_id = ?`,
		userID,
	).Row()

	var (
		factor     contracts.UserTotpFactor
		verifiedAt sql.NullInt64
	)
	if err := row.Scan(
		&factor.UserID,
		&factor.SecretCiphertext,
		&factor.SecretNonce,
		&factor.Enabled,
		&factor.LastUsedStep,
		&factor.CreatedAtMs,
		&verifiedAt,
	); err != nil {
		return nil, mapQueryErr(err)
	}
	if verifiedAt.Valid {
		factor.VerifiedAtMs = verifiedAt.Int64
	}
	return &factor, nil
}

// EnableTotpFactor 在单事务中校验 pending 种子 secret_nonce 一致性（及可选的零活跃因子前提）后原子启用 TOTP。
//
// 当 requireNoActiveFactors 为 true（mfa_enroll 首次绑定）时，须在同一事务内确认账号既无已启用 TOTP
// 也无任何已注册 Passkey，否则拒绝并返回 [contracts.ErrForbidden]；
// 若 pending 种子在验证期间已被并发替换为新的 secret_nonce，条件更新受影响行数为 0，拒绝启用并返回 [contracts.ErrFailedPrecondition]。
func (s *DBStore) EnableTotpFactor(
	ctx context.Context,
	userID string,
	expectedNonce []byte,
	verifiedAtMs, lastUsedStep int64,
	requireNoActiveFactors bool,
) error {
	if strings.TrimSpace(userID) == "" || len(expectedNonce) == 0 {
		return fmt.Errorf("%w: user_id and expected_nonce are required", contracts.ErrInvalidArgument)
	}

	return s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if err := s.lockUserRowTx(tx, userID); err != nil {
				return err
			}

			var (
				totpExists  bool
				totpEnabled bool
			)
			err := tx.Raw(
				`SELECT enabled FROM user_totp_factors WHERE user_id = ?`,
				userID,
			).Row().Scan(&totpEnabled)
			if err == nil {
				totpExists = true
			} else if !errors.Is(err, sql.ErrNoRows) {
				return err
			}

			if requireNoActiveFactors {
				var passkeyCount int64
				if err := tx.Raw(`SELECT COUNT(1) FROM user_passkeys WHERE user_id = ?`, userID).Row().Scan(&passkeyCount); err != nil {
					return err
				}
				if (totpExists && totpEnabled) || passkeyCount > 0 {
					return contracts.ErrForbidden
				}
				if !totpExists {
					return contracts.ErrNotFound
				}
			} else {
				if !totpExists {
					return contracts.ErrNotFound
				}
				if totpEnabled {
					return fmt.Errorf("%w: totp is already enabled", contracts.ErrConflict)
				}
			}

			res := tx.Exec(
				`UPDATE user_totp_factors
				 SET enabled = ?, verified_at = ?, last_used_step = ?
				 WHERE user_id = ? AND enabled = ? AND secret_nonce = ?`,
				true,
				verifiedAtMs,
				lastUsedStep,
				userID,
				false,
				expectedNonce,
			)
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				return fmt.Errorf("%w: pending totp secret was replaced or already enabled", contracts.ErrFailedPrecondition)
			}
			return nil
		})
	})
}

// AdvanceTotpLastUsedStep 在 TOTP 已启用且 step > last_used_step 时原子推进步长。
//
// 因子不存在时返回 [contracts.ErrNotFound]；未启用或 step <= last_used_step（同一 30 秒周期内重放）时返回 [contracts.ErrMfaCodeInvalid]。
func (s *DBStore) AdvanceTotpLastUsedStep(ctx context.Context, userID string, step int64) error {
	if strings.TrimSpace(userID) == "" || step <= 0 {
		return fmt.Errorf("%w: user_id and positive step are required", contracts.ErrInvalidArgument)
	}

	return s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			res := tx.Exec(
				`UPDATE user_totp_factors
				 SET last_used_step = ?
				 WHERE user_id = ? AND enabled = ? AND last_used_step < ?`,
				step,
				userID,
				true,
				step,
			)
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected > 0 {
				return nil
			}

			var count int64
			row := tx.Raw(`SELECT COUNT(1) FROM user_totp_factors WHERE user_id = ?`, userID).Row()
			if err := row.Scan(&count); err != nil {
				return err
			}
			if count == 0 {
				return contracts.ErrNotFound
			}
			return contracts.ErrMfaCodeInvalid
		})
	})
}

// DisableTotpFactor 在单事务中按 user_id 串行校验剩余活跃因子数并移除 TOTP。
//
// 当 mfaRequired 为 true 且移除后无其它活跃因子时回滚并返回 [contracts.ErrLastMfaFactor]；
// 当 mfaRequired 为 false 且移除后活跃因子数归 0 时，在同一事务内清空该账号全部历史恢复码。
func (s *DBStore) DisableTotpFactor(ctx context.Context, userID string, mfaRequired bool) error {
	if strings.TrimSpace(userID) == "" {
		return fmt.Errorf("%w: user_id is required", contracts.ErrInvalidArgument)
	}

	return s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if err := s.lockUserRowTx(tx, userID); err != nil {
				return err
			}

			var enabled bool
			err := tx.Raw(`SELECT enabled FROM user_totp_factors WHERE user_id = ?`, userID).Row().Scan(&enabled)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return fmt.Errorf("%w: totp is not enabled", contracts.ErrFailedPrecondition)
				}
				return err
			}
			if !enabled {
				return fmt.Errorf("%w: totp is not enabled", contracts.ErrFailedPrecondition)
			}

			var passkeysCount int64
			if err := tx.Raw(`SELECT COUNT(1) FROM user_passkeys WHERE user_id = ?`, userID).Row().Scan(&passkeysCount); err != nil {
				return err
			}
			if mfaRequired && passkeysCount == 0 {
				return contracts.ErrLastMfaFactor
			}

			if err := tx.Exec(`DELETE FROM user_totp_factors WHERE user_id = ?`, userID).Error; err != nil {
				return err
			}
			if !mfaRequired && passkeysCount == 0 {
				if err := tx.Exec(`DELETE FROM user_recovery_codes WHERE user_id = ?`, userID).Error; err != nil {
					return err
				}
			}
			return nil
		})
	})
}

// DeleteTotpFactor 幂等删除指定账号的 TOTP 因子。
func (s *DBStore) DeleteTotpFactor(ctx context.Context, userID string) error {
	if strings.TrimSpace(userID) == "" {
		return nil
	}
	return s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Exec(`DELETE FROM user_totp_factors WHERE user_id = ?`, userID).Error
	})
}

// ==============================
// 导出 WebAuthn Passkey 持久化实现
// ==============================

// CreatePasskey 持久化一把新注册的 WebAuthn Passkey；credential_id 冲突时返回 [contracts.ErrConflict]。
func (s *DBStore) CreatePasskey(ctx context.Context, passkey contracts.UserPasskey) error {
	if strings.TrimSpace(passkey.ID) == "" ||
		strings.TrimSpace(passkey.UserID) == "" ||
		len(passkey.CredentialID) == 0 ||
		len(passkey.PublicKey) == 0 {
		return fmt.Errorf("%w: passkey id, user_id, credential_id and public_key are required", contracts.ErrInvalidArgument)
	}

	return s.withWriteLock(func() error {
		return insertPasskeyRow(s.db.WithContext(ctx), passkey)
	})
}

// CreatePasskeyIfNoActiveMfa 在单事务中确认账号当前为零活跃 MFA 因子（TOTP 未启用且 Passkey 数为 0）后写入首个 Passkey。
//
// 若该账号已存在任意活跃因子（已启用 TOTP 或任意 Passkey），直接回滚并返回 [contracts.ErrForbidden]；
// credential_id 冲突时返回 [contracts.ErrConflict]。
func (s *DBStore) CreatePasskeyIfNoActiveMfa(ctx context.Context, passkey contracts.UserPasskey) error {
	if strings.TrimSpace(passkey.ID) == "" ||
		strings.TrimSpace(passkey.UserID) == "" ||
		len(passkey.CredentialID) == 0 ||
		len(passkey.PublicKey) == 0 {
		return fmt.Errorf("%w: passkey id, user_id, credential_id and public_key are required", contracts.ErrInvalidArgument)
	}

	return s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if err := s.lockUserRowTx(tx, passkey.UserID); err != nil {
				return err
			}

			var totpEnabledCount int64
			if err := tx.Raw(
				`SELECT COUNT(1) FROM user_totp_factors WHERE user_id = ? AND enabled = ?`,
				passkey.UserID,
				true,
			).Row().Scan(&totpEnabledCount); err != nil {
				return err
			}
			var passkeyCount int64
			if err := tx.Raw(
				`SELECT COUNT(1) FROM user_passkeys WHERE user_id = ?`,
				passkey.UserID,
			).Row().Scan(&passkeyCount); err != nil {
				return err
			}
			if totpEnabledCount > 0 || passkeyCount > 0 {
				return contracts.ErrForbidden
			}

			return insertPasskeyRow(tx, passkey)
		})
	})
}

// ListPasskeysByUser 按创建时间正序列出指定账号名下全部 Passkey。
func (s *DBStore) ListPasskeysByUser(ctx context.Context, userID string) ([]contracts.UserPasskey, error) {
	rows, err := s.db.WithContext(ctx).Raw(
		`SELECT id, user_id, label, credential_id, public_key, aaguid, sign_count, transports, backup_eligible, backup_state, created_at, last_used_at
		 FROM user_passkeys
		 WHERE user_id = ?
		 ORDER BY created_at ASC`,
		userID,
	).Rows()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []contracts.UserPasskey
	for rows.Next() {
		var (
			pk             contracts.UserPasskey
			signCount      int64
			transportsText string
			lastUsedAt     sql.NullInt64
		)
		if err := rows.Scan(
			&pk.ID,
			&pk.UserID,
			&pk.Label,
			&pk.CredentialID,
			&pk.PublicKey,
			&pk.AAGUID,
			&signCount,
			&transportsText,
			&pk.BackupEligible,
			&pk.BackupState,
			&pk.CreatedAtMs,
			&lastUsedAt,
		); err != nil {
			return nil, err
		}
		if signCount >= 0 {
			pk.SignCount = uint32(signCount)
		}
		pk.Transports = decodeTransports(transportsText)
		if lastUsedAt.Valid {
			pk.LastUsedAtMs = lastUsedAt.Int64
		}
		out = append(out, pk)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

// UpdatePasskeyUsage 单调更新指定 Passkey 的签名计数、备份状态与最近使用时间。
//
// 当 signCount > 0 时仅在库内 sign_count < signCount 时更新；
// 当 signCount == 0 时仅在库内 sign_count == 0 时更新（兼容不支持计数器的同步通行密钥设备）；
// 若记录不存在返回 [contracts.ErrNotFound]，若检测到逆序倒退或非零计数停滞则返回 [contracts.ErrUnauthorized] 且绝不覆盖库值。
func (s *DBStore) UpdatePasskeyUsage(ctx context.Context, passkeyID string, signCount uint32, backupState bool, lastUsedAtMs int64) error {
	if strings.TrimSpace(passkeyID) == "" {
		return fmt.Errorf("%w: passkey_id is required", contracts.ErrInvalidArgument)
	}

	return s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			var res *gorm.DB
			if signCount > 0 {
				res = tx.Exec(
					`UPDATE user_passkeys
					 SET sign_count = ?, backup_state = ?, last_used_at = ?
					 WHERE id = ? AND sign_count < ?`,
					int64(signCount),
					backupState,
					lastUsedAtMs,
					passkeyID,
					int64(signCount),
				)
			} else {
				res = tx.Exec(
					`UPDATE user_passkeys
					 SET sign_count = ?, backup_state = ?, last_used_at = ?
					 WHERE id = ? AND sign_count = 0`,
					int64(0),
					backupState,
					lastUsedAtMs,
					passkeyID,
				)
			}
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 1 {
				return nil
			}

			var count int64
			if err := tx.Raw(`SELECT COUNT(1) FROM user_passkeys WHERE id = ?`, passkeyID).Row().Scan(&count); err != nil {
				return err
			}
			if count == 0 {
				return contracts.ErrNotFound
			}
			return fmt.Errorf("%w: passkey sign_count regression detected", contracts.ErrUnauthorized)
		})
	})
}

// DeletePasskeyFactor 在单事务中按 user_id 串行校验归属与剩余活跃因子数并删除指定 Passkey。
//
// 不存在或不属于 userID 返回 [contracts.ErrNotFound]；
// 当 mfaRequired 为 true 且移除后活跃因子数归 0 时回滚并返回 [contracts.ErrLastMfaFactor]；
// 当 mfaRequired 为 false 且移除后活跃因子数归 0 时，在同一事务内清空该账号全部历史恢复码。
func (s *DBStore) DeletePasskeyFactor(ctx context.Context, userID, passkeyID string, mfaRequired bool) error {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(passkeyID) == "" {
		return fmt.Errorf("%w: user_id and passkey_id are required", contracts.ErrInvalidArgument)
	}

	return s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if err := s.lockUserRowTx(tx, userID); err != nil {
				return err
			}

			var ownedCount int64
			if err := tx.Raw(
				`SELECT COUNT(1) FROM user_passkeys WHERE id = ? AND user_id = ?`,
				passkeyID,
				userID,
			).Row().Scan(&ownedCount); err != nil {
				return err
			}
			if ownedCount == 0 {
				return contracts.ErrNotFound
			}

			var passkeysCount int64
			if err := tx.Raw(`SELECT COUNT(1) FROM user_passkeys WHERE user_id = ?`, userID).Row().Scan(&passkeysCount); err != nil {
				return err
			}
			var totpEnabledCount int64
			if err := tx.Raw(
				`SELECT COUNT(1) FROM user_totp_factors WHERE user_id = ? AND enabled = ?`,
				userID,
				true,
			).Row().Scan(&totpEnabledCount); err != nil {
				return err
			}

			remainingActive := totpEnabledCount + (passkeysCount - 1)
			if mfaRequired && remainingActive <= 0 {
				return contracts.ErrLastMfaFactor
			}

			res := tx.Exec(`DELETE FROM user_passkeys WHERE id = ? AND user_id = ?`, passkeyID, userID)
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				return contracts.ErrNotFound
			}

			if !mfaRequired && remainingActive <= 0 {
				if err := tx.Exec(`DELETE FROM user_recovery_codes WHERE user_id = ?`, userID).Error; err != nil {
					return err
				}
			}
			return nil
		})
	})
}

// DeletePasskey 仅当 Passkey 归属 userID 时删除；不存在或不属于该用户返回 [contracts.ErrNotFound]。
func (s *DBStore) DeletePasskey(ctx context.Context, userID, passkeyID string) error {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(passkeyID) == "" {
		return fmt.Errorf("%w: user_id and passkey_id are required", contracts.ErrInvalidArgument)
	}

	return s.withWriteLock(func() error {
		res := s.db.WithContext(ctx).Exec(
			`DELETE FROM user_passkeys WHERE id = ? AND user_id = ?`,
			passkeyID,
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
// 导出一次性恢复码与全量重置实现
// ==============================

// ReplaceRecoveryCodes 在单事务中清空账号旧恢复码并写入新签发的一批恢复码哈希。
func (s *DBStore) ReplaceRecoveryCodes(ctx context.Context, userID string, codes []contracts.UserRecoveryCode) error {
	if strings.TrimSpace(userID) == "" {
		return fmt.Errorf("%w: user_id is required", contracts.ErrInvalidArgument)
	}

	return s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if err := tx.Exec(`DELETE FROM user_recovery_codes WHERE user_id = ?`, userID).Error; err != nil {
				return err
			}
			for _, c := range codes {
				if strings.TrimSpace(c.ID) == "" || strings.TrimSpace(c.CodeHash) == "" {
					return fmt.Errorf("%w: recovery code id and hash are required", contracts.ErrInvalidArgument)
				}
				if err := tx.Exec(
					`INSERT INTO user_recovery_codes (id, user_id, code_hash, used_at, created_at)
					 VALUES (?, ?, ?, NULL, ?)`,
					c.ID,
					userID,
					c.CodeHash,
					c.CreatedAtMs,
				).Error; err != nil {
					return mapWriteErr(err)
				}
			}
			return nil
		})
	})
}

// ConsumeRecoveryCode 原子消费指定账号名下匹配的未使用恢复码（写入 used_at）。
// 无匹配或已使用时返回 [contracts.ErrMfaCodeInvalid]。
func (s *DBStore) ConsumeRecoveryCode(ctx context.Context, userID, codeHash string, usedAtMs int64) error {
	if strings.TrimSpace(userID) == "" || strings.TrimSpace(codeHash) == "" {
		return contracts.ErrMfaCodeInvalid
	}

	return s.withWriteLock(func() error {
		res := s.db.WithContext(ctx).Exec(
			`UPDATE user_recovery_codes
			 SET used_at = ?
			 WHERE user_id = ? AND code_hash = ? AND used_at IS NULL`,
			usedAtMs,
			userID,
			codeHash,
		)
		if res.Error != nil {
			return res.Error
		}
		if res.RowsAffected == 0 {
			return contracts.ErrMfaCodeInvalid
		}
		return nil
	})
}

// CountUnusedRecoveryCodes 统计指定账号当前剩余未使用的恢复码数量。
func (s *DBStore) CountUnusedRecoveryCodes(ctx context.Context, userID string) (int32, error) {
	var count int64
	row := s.db.WithContext(ctx).Raw(
		`SELECT COUNT(1) FROM user_recovery_codes WHERE user_id = ? AND used_at IS NULL`,
		userID,
	).Row()
	if err := row.Scan(&count); err != nil {
		return 0, err
	}
	return int32(count), nil
}

// ResetUserMFA 在单事务中清空指定账号的全部 TOTP、Passkey 与恢复码（供宿主机应急 CLI 使用）。
func (s *DBStore) ResetUserMFA(ctx context.Context, userID string) error {
	if strings.TrimSpace(userID) == "" {
		return fmt.Errorf("%w: user_id is required", contracts.ErrInvalidArgument)
	}

	return s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			if err := tx.Exec(`DELETE FROM user_totp_factors WHERE user_id = ?`, userID).Error; err != nil {
				return err
			}
			if err := tx.Exec(`DELETE FROM user_passkeys WHERE user_id = ?`, userID).Error; err != nil {
				return err
			}
			if err := tx.Exec(`DELETE FROM user_recovery_codes WHERE user_id = ?`, userID).Error; err != nil {
				return err
			}
			return nil
		})
	})
}

// ==============================
// 私有事务串行锁、写入与传输通道编码助手
// ==============================

func (s *DBStore) lockUserRowTx(tx *gorm.DB, userID string) error {
	if s.driver != DriverPostgres {
		return nil
	}
	var lockedID string
	err := tx.Raw(`SELECT id FROM users WHERE id = ? FOR UPDATE`, userID).Row().Scan(&lockedID)
	if err != nil {
		return mapQueryErr(err)
	}
	return nil
}

func insertPasskeyRow(db *gorm.DB, passkey contracts.UserPasskey) error {
	var lastUsed any
	if passkey.LastUsedAtMs > 0 {
		lastUsed = passkey.LastUsedAtMs
	}
	err := db.Exec(
		`INSERT INTO user_passkeys
			(id, user_id, label, credential_id, public_key, aaguid, sign_count, transports, backup_eligible, backup_state, created_at, last_used_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		passkey.ID,
		passkey.UserID,
		passkey.Label,
		passkey.CredentialID,
		passkey.PublicKey,
		passkey.AAGUID,
		int64(passkey.SignCount),
		encodeTransports(passkey.Transports),
		passkey.BackupEligible,
		passkey.BackupState,
		passkey.CreatedAtMs,
		lastUsed,
	).Error
	return mapWriteErr(err)
}

func encodeTransports(transports []string) string {
	if len(transports) == 0 {
		return ""
	}
	cleaned := make([]string, 0, len(transports))
	for _, t := range transports {
		if trimmed := strings.TrimSpace(t); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	return strings.Join(cleaned, ",")
}

func decodeTransports(raw string) []string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil
	}
	parts := strings.Split(trimmed, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}
