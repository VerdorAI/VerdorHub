package storage

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出节点目录仓储持久化实现
// ==============================

// UpsertNode 按联合主键 (user_id, daemon_id) 写入或更新节点元数据、32 字节 Curve25519 公钥与最近活跃时间。
func (s *DBStore) UpsertNode(ctx context.Context, node contracts.NodeRecord) error {
	pubKey, err := validateAndCopyNodePubKey(node)
	if err != nil {
		return err
	}

	return s.withWriteLock(func() error {
		return upsertNodeExec(s.db.WithContext(ctx), node, pubKey)
	})
}

// UpsertNodeAndRotateToken 在单事务中写入或更新节点元数据（依据 design/0004 §二.4 与 design/0033）；
// 若同一 (user_id, daemon_id) 此前绑定了不同令牌且同账号下已无其他节点引用该旧令牌，
// 则在同一事务内原子吊销旧令牌并返回 supersededTokenID。
func (s *DBStore) UpsertNodeAndRotateToken(ctx context.Context, node contracts.NodeRecord) (string, error) {
	pubKey, err := validateAndCopyNodePubKey(node)
	if err != nil {
		return "", err
	}

	var supersededTokenID string
	err = s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			var prevTokenID string
			if err := tx.Raw(
				`SELECT relay_token_id FROM nodes WHERE user_id = ? AND daemon_id = ?`,
				node.UserID,
				node.DaemonID,
			).Row().Scan(&prevTokenID); err != nil && !errors.Is(err, sql.ErrNoRows) {
				return err
			}

			if err := upsertNodeExec(tx, node, pubKey); err != nil {
				return err
			}

			if prevTokenID != "" && prevTokenID != node.RelayTokenID {
				var remaining int64
				if err := tx.Raw(
					`SELECT COUNT(1) FROM nodes WHERE user_id = ? AND relay_token_id = ?`,
					node.UserID,
					prevTokenID,
				).Row().Scan(&remaining); err != nil {
					return err
				}
				if remaining == 0 {
					revokedAtMs := node.UpdatedAtMs
					if revokedAtMs <= 0 {
						revokedAtMs = node.LastSeenAtMs
					}
					if revokedAtMs <= 0 {
						revokedAtMs = time.Now().UTC().UnixMilli()
					}
					if err := tx.Exec(
						`UPDATE relay_tokens SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at = 0`,
						revokedAtMs,
						prevTokenID,
						node.UserID,
					).Error; err != nil {
						return err
					}
					supersededTokenID = prevTokenID
				}
			}
			return nil
		})
	})
	if err != nil {
		return "", err
	}
	return supersededTokenID, nil
}

// GetNode 查询指定账号名下的单个节点；不存在时返回 [contracts.ErrNotFound]。
func (s *DBStore) GetNode(ctx context.Context, userID, daemonID string) (*contracts.NodeRecord, error) {
	row := s.db.WithContext(ctx).Raw(
		`SELECT user_id, daemon_id, relay_token_id, hostname, os_arch,
		        daemon_static_pubkey, last_seen_at, created_at, updated_at
		 FROM nodes WHERE user_id = ? AND daemon_id = ?`,
		userID,
		daemonID,
	).Row()
	return scanNodeRow(row)
}

// ListNodesByUser 列出指定账号名下全部登记节点（按最后活跃时间倒序）。
func (s *DBStore) ListNodesByUser(ctx context.Context, userID string) ([]contracts.NodeRecord, error) {
	rows, err := s.db.WithContext(ctx).Raw(
		`SELECT user_id, daemon_id, relay_token_id, hostname, os_arch,
		        daemon_static_pubkey, last_seen_at, created_at, updated_at
		 FROM nodes
		 WHERE user_id = ?
		 ORDER BY last_seen_at DESC, daemon_id ASC`,
		userID,
	).Rows()
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()

	nodes := make([]contracts.NodeRecord, 0)
	for rows.Next() {
		item, err := scanNodeScanner(rows)
		if err != nil {
			return nil, err
		}
		nodes = append(nodes, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return nodes, nil
}

// DeleteNode 删除指定账号名下的节点记录；不存在时返回 [contracts.ErrNotFound]。
func (s *DBStore) DeleteNode(ctx context.Context, userID, daemonID string) error {
	return s.withWriteLock(func() error {
		res := s.db.WithContext(ctx).Exec(
			`DELETE FROM nodes WHERE user_id = ? AND daemon_id = ?`,
			userID,
			daemonID,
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

// DeleteNodeAndRevokeToken 在单事务中删除指定账号名下的节点记录（依据 design/0033）；若其关联的 relay_token_id 在同账号下
// 已无其他节点引用，则原子吊销该令牌并返回该令牌 ID，供上层级联切断可能残留或等待注册的控制连接。
func (s *DBStore) DeleteNodeAndRevokeToken(ctx context.Context, userID, daemonID string, revokedAtMs int64) (string, error) {
	if revokedAtMs <= 0 {
		revokedAtMs = time.Now().UTC().UnixMilli()
	}

	var revokedTokenID string
	err := s.withWriteLock(func() error {
		return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
			var tokenID string
			err := tx.Raw(
				`SELECT relay_token_id FROM nodes WHERE user_id = ? AND daemon_id = ?`,
				userID,
				daemonID,
			).Row().Scan(&tokenID)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return contracts.ErrNotFound
				}
				return err
			}

			res := tx.Exec(
				`DELETE FROM nodes WHERE user_id = ? AND daemon_id = ?`,
				userID,
				daemonID,
			)
			if res.Error != nil {
				return res.Error
			}
			if res.RowsAffected == 0 {
				return contracts.ErrNotFound
			}

			if tokenID != "" {
				var remaining int64
				if err := tx.Raw(
					`SELECT COUNT(1) FROM nodes WHERE user_id = ? AND relay_token_id = ?`,
					userID,
					tokenID,
				).Row().Scan(&remaining); err != nil {
					return err
				}
				if remaining == 0 {
					if err := tx.Exec(
						`UPDATE relay_tokens SET revoked_at = ? WHERE id = ? AND user_id = ? AND revoked_at = 0`,
						revokedAtMs,
						tokenID,
						userID,
					).Error; err != nil {
						return err
					}
					revokedTokenID = tokenID
				}
			}
			return nil
		})
	})
	if err != nil {
		return "", err
	}
	return revokedTokenID, nil
}

// UpdateNodeLastSeen 更新指定节点的最后活跃时间；节点不存在时返回 [contracts.ErrNotFound]。
func (s *DBStore) UpdateNodeLastSeen(ctx context.Context, userID, daemonID string, lastSeenAtMs int64) error {
	return s.withWriteLock(func() error {
		res := s.db.WithContext(ctx).Exec(
			`UPDATE nodes SET last_seen_at = ?, updated_at = ? WHERE user_id = ? AND daemon_id = ?`,
			lastSeenAtMs,
			lastSeenAtMs,
			userID,
			daemonID,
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
// 私有节点校验、写入与行扫描助手
// ==============================

func validateAndCopyNodePubKey(node contracts.NodeRecord) ([]byte, error) {
	if err := contracts.ValidatePubKey(node.DaemonStaticPubKey); err != nil {
		return nil, err
	}
	if strings.TrimSpace(node.UserID) == "" ||
		strings.TrimSpace(node.DaemonID) == "" ||
		strings.TrimSpace(node.RelayTokenID) == "" {
		return nil, fmt.Errorf("%w: node user_id, daemon_id and relay_token_id are required", contracts.ErrInvalidArgument)
	}
	pubKey := make([]byte, len(node.DaemonStaticPubKey))
	copy(pubKey, node.DaemonStaticPubKey)
	return pubKey, nil
}

func upsertNodeExec(db *gorm.DB, node contracts.NodeRecord, pubKey []byte) error {
	err := db.Exec(
		`INSERT INTO nodes (
			user_id, daemon_id, relay_token_id, hostname, os_arch,
			daemon_static_pubkey, last_seen_at, created_at, updated_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (user_id, daemon_id) DO UPDATE SET
			relay_token_id = excluded.relay_token_id,
			hostname = excluded.hostname,
			os_arch = excluded.os_arch,
			daemon_static_pubkey = excluded.daemon_static_pubkey,
			last_seen_at = excluded.last_seen_at,
			updated_at = excluded.updated_at`,
		node.UserID,
		node.DaemonID,
		node.RelayTokenID,
		node.Hostname,
		node.OSArch,
		pubKey,
		node.LastSeenAtMs,
		node.CreatedAtMs,
		node.UpdatedAtMs,
	).Error
	return mapWriteErr(err)
}

func scanNodeRow(row *sql.Row) (*contracts.NodeRecord, error) {
	item, err := scanNodeScanner(row)
	if err != nil {
		return nil, mapQueryErr(err)
	}
	return &item, nil
}

func scanNodeScanner(scanner rowScanner) (contracts.NodeRecord, error) {
	var (
		item   contracts.NodeRecord
		pubKey []byte
	)
	if err := scanner.Scan(
		&item.UserID,
		&item.DaemonID,
		&item.RelayTokenID,
		&item.Hostname,
		&item.OSArch,
		&pubKey,
		&item.LastSeenAtMs,
		&item.CreatedAtMs,
		&item.UpdatedAtMs,
	); err != nil {
		return contracts.NodeRecord{}, err
	}
	if len(pubKey) > 0 {
		item.DaemonStaticPubKey = make([]byte, len(pubKey))
		copy(item.DaemonStaticPubKey, pubKey)
	}
	return item, nil
}
