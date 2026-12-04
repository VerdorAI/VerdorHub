package storage

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出节点目录仓储持久化实现
// ==============================

// UpsertNode 按联合主键 (user_id, daemon_id) 写入或更新节点元数据、32 字节 Curve25519 公钥与最近活跃时间。
func (s *DBStore) UpsertNode(ctx context.Context, node contracts.NodeRecord) error {
	if err := contracts.ValidatePubKey(node.DaemonStaticPubKey); err != nil {
		return err
	}
	if strings.TrimSpace(node.UserID) == "" ||
		strings.TrimSpace(node.DaemonID) == "" ||
		strings.TrimSpace(node.RelayTokenID) == "" {
		return fmt.Errorf("%w: node user_id, daemon_id and relay_token_id are required", contracts.ErrInvalidArgument)
	}

	pubKey := make([]byte, len(node.DaemonStaticPubKey))
	copy(pubKey, node.DaemonStaticPubKey)

	return s.withWriteLock(func() error {
		err := s.db.WithContext(ctx).Exec(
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
	})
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
// 私有节点行扫描助手
// ==============================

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
