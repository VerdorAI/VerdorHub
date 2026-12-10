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
// 导出 Hub 自建 OAuth2 + PKCE 仓储实现
// ==============================

// 编译期验证 DBStore 完整实现 contracts.OAuthRepository 契约。
var _ contracts.OAuthRepository = (*DBStore)(nil)

// CreateOAuthAuthCode 写入一条短期一次性 OAuth2 PKCE 授权码记录。
func (s *DBStore) CreateOAuthAuthCode(ctx context.Context, authCode contracts.OAuthAuthCode) error {
	if strings.TrimSpace(authCode.ID) == "" ||
		strings.TrimSpace(authCode.UserID) == "" ||
		strings.TrimSpace(authCode.ClientID) == "" ||
		strings.TrimSpace(authCode.RedirectURI) == "" ||
		strings.TrimSpace(authCode.CodeHash) == "" {
		return fmt.Errorf("%w: oauth auth code fields are required", contracts.ErrInvalidArgument)
	}

	return s.withWriteLock(func() error {
		err := s.db.WithContext(ctx).Exec(
			`INSERT INTO oauth_auth_codes (id, user_id, client_id, redirect_uri, code_hash, code_challenge, code_challenge_method, scope, device_name, expires_at, consumed_at, created_at)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			authCode.ID,
			authCode.UserID,
			authCode.ClientID,
			authCode.RedirectURI,
			authCode.CodeHash,
			authCode.CodeChallenge,
			authCode.CodeChallengeMethod,
			authCode.Scope,
			authCode.DeviceName,
			authCode.ExpiresAtMs,
			authCode.ConsumedAtMs,
			authCode.CreatedAtMs,
		).Error
		return mapWriteErr(err)
	})
}

// ConsumeOAuthCodeAndCreateGrant 在单事务内校验、消费一次性 OAuth2 授权码并创建 oauth_grants 与 scope=oauth 刷新令牌
// （依据 design/0033 §二.3 PKCE S256 原子核销契约）。
func (s *DBStore) ConsumeOAuthCodeAndCreateGrant(
	ctx context.Context,
	codeHash string,
	clientID string,
	redirectURI string,
	nowMs int64,
	verifyChallenge func(storedChallenge, method string) error,
	buildGrantAndRefresh func(authCode contracts.OAuthAuthCode) (contracts.OAuthGrant, contracts.RefreshToken, error),
) (*contracts.User, *contracts.OAuthGrant, error) {
	if strings.TrimSpace(codeHash) == "" || verifyChallenge == nil || buildGrantAndRefresh == nil {
		return nil, nil, fmt.Errorf("%w: invalid oauth consume arguments", contracts.ErrInvalidArgument)
	}

	var (
		outUser  *contracts.User
		outGrant *contracts.OAuthGrant
	)
	err := s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			var authCode contracts.OAuthAuthCode
			err := tx.Raw(
				`SELECT id, user_id, client_id, redirect_uri, code_hash, code_challenge, code_challenge_method, scope, device_name, expires_at, consumed_at, created_at
				 FROM oauth_auth_codes WHERE code_hash = ?`,
				codeHash,
			).Row().Scan(
				&authCode.ID,
				&authCode.UserID,
				&authCode.ClientID,
				&authCode.RedirectURI,
				&authCode.CodeHash,
				&authCode.CodeChallenge,
				&authCode.CodeChallengeMethod,
				&authCode.Scope,
				&authCode.DeviceName,
				&authCode.ExpiresAtMs,
				&authCode.ConsumedAtMs,
				&authCode.CreatedAtMs,
			)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return contracts.ErrUnauthorized
				}
				return err
			}
			if authCode.ConsumedAtMs > 0 || authCode.ExpiresAtMs <= nowMs {
				return contracts.ErrFailedPrecondition
			}
			if authCode.ClientID != strings.TrimSpace(clientID) || authCode.RedirectURI != strings.TrimSpace(redirectURI) {
				return contracts.ErrUnauthorized
			}
			if vErr := verifyChallenge(authCode.CodeChallenge, authCode.CodeChallengeMethod); vErr != nil {
				return vErr
			}

			var (
				u           contracts.User
				roleStr     string
				disabledInt int
			)
			err = tx.Raw(
				`SELECT id, username, password_hash, role, disabled, created_at, updated_at FROM users WHERE id = ?`,
				authCode.UserID,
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

			grantRec, rtRec, bErr := buildGrantAndRefresh(authCode)
			if bErr != nil {
				return bErr
			}

			res := tx.Exec(
				`UPDATE oauth_auth_codes SET consumed_at = ? WHERE id = ? AND consumed_at = 0 AND expires_at > ?`,
				nowMs,
				authCode.ID,
				nowMs,
			)
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				return contracts.ErrFailedPrecondition
			}

			if err := tx.Exec(
				`INSERT INTO oauth_grants (id, user_id, client_id, device_name, platform, scope, last_used_at, revoked_at, created_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				grantRec.ID,
				grantRec.UserID,
				grantRec.ClientID,
				grantRec.DeviceName,
				grantRec.Platform,
				grantRec.Scope,
				grantRec.LastUsedAtMs,
				grantRec.RevokedAtMs,
				grantRec.CreatedAtMs,
			).Error; err != nil {
				return mapWriteErr(err)
			}

			if err := tx.Exec(
				`INSERT INTO refresh_tokens (id, user_id, family_id, oauth_grant_id, scope, token_hash, expires_at, revoked_at, created_at)
				 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				rtRec.ID,
				rtRec.UserID,
				rtRec.FamilyID,
				grantRec.ID,
				string(contracts.TokenScopeOAuth),
				rtRec.TokenHash,
				rtRec.ExpiresAtMs,
				rtRec.RevokedAtMs,
				rtRec.CreatedAtMs,
			).Error; err != nil {
				return mapWriteErr(err)
			}

			u.PasswordHash = ""
			outUser = &u
			grantCopy := grantRec
			outGrant = &grantCopy
			return nil
		})
	})
	if err != nil {
		return nil, nil, err
	}
	return outUser, outGrant, nil
}

// GetOAuthGrantByID 按 ID 查询 OAuth 控制端授权记录；不存在返回 [contracts.ErrNotFound]。
func (s *DBStore) GetOAuthGrantByID(ctx context.Context, grantID string) (*contracts.OAuthGrant, error) {
	row := s.db.WithContext(ctx).Raw(
		`SELECT id, user_id, client_id, device_name, platform, scope, last_used_at, revoked_at, created_at
		 FROM oauth_grants WHERE id = ?`,
		grantID,
	).Row()

	var item contracts.OAuthGrant
	if err := row.Scan(
		&item.ID,
		&item.UserID,
		&item.ClientID,
		&item.DeviceName,
		&item.Platform,
		&item.Scope,
		&item.LastUsedAtMs,
		&item.RevokedAtMs,
		&item.CreatedAtMs,
	); err != nil {
		return nil, mapQueryErr(err)
	}
	return &item, nil
}

// ListOAuthGrantsByUser 按创建时间倒序列出指定账号名下全部 OAuth 控制端授权记录。
func (s *DBStore) ListOAuthGrantsByUser(ctx context.Context, userID string) ([]contracts.OAuthGrant, error) {
	rows, err := s.db.WithContext(ctx).Raw(
		`SELECT id, user_id, client_id, device_name, platform, scope, last_used_at, revoked_at, created_at
		 FROM oauth_grants WHERE user_id = ? ORDER BY created_at DESC`,
		userID,
	).Rows()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	var out []contracts.OAuthGrant
	for rows.Next() {
		var item contracts.OAuthGrant
		if scanErr := rows.Scan(
			&item.ID,
			&item.UserID,
			&item.ClientID,
			&item.DeviceName,
			&item.Platform,
			&item.Scope,
			&item.LastUsedAtMs,
			&item.RevokedAtMs,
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

// RevokeOAuthGrant 在单事务内吊销归属 userID 的 OAuth 控制端授权并作废全部关联 Refresh Token。
func (s *DBStore) RevokeOAuthGrant(ctx context.Context, userID, grantID string, revokedAtMs int64) error {
	return s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			var ownerID string
			if err := tx.Raw(
				`SELECT user_id FROM oauth_grants WHERE id = ?`,
				grantID,
			).Row().Scan(&ownerID); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return contracts.ErrNotFound
				}
				return err
			}
			if ownerID != userID {
				return contracts.ErrNotFound
			}
			if err := tx.Exec(
				`UPDATE oauth_grants SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at = 0`,
				revokedAtMs,
				grantID,
				userID,
			).Error; err != nil {
				return err
			}
			return tx.Exec(
				`UPDATE refresh_tokens SET revoked_at = ? WHERE oauth_grant_id = ? AND user_id = ? AND revoked_at = 0`,
				revokedAtMs,
				grantID,
				userID,
			).Error
		})
	})
}

// TouchOAuthGrantLastUsed 更新 OAuth 控制端授权最近活跃时间。
func (s *DBStore) TouchOAuthGrantLastUsed(ctx context.Context, grantID string, usedAtMs int64) error {
	return s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Exec(
			`UPDATE oauth_grants SET last_used_at = ? WHERE id = ?`,
			usedAtMs,
			grantID,
		).Error
	})
}
