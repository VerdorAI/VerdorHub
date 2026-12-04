package directory

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 节点目录融合、排序与解绑测试
// ==============================

func TestListMyNodesMergeSortAndFallback(t *testing.T) {
	pubA := bytes.Repeat([]byte{0x01}, contracts.Curve25519PubKeyLen)
	pubB := bytes.Repeat([]byte{0x02}, contracts.Curve25519PubKeyLen)
	pubBNew := bytes.Repeat([]byte{0x22}, contracts.Curve25519PubKeyLen)
	pubC := bytes.Repeat([]byte{0x03}, contracts.Curve25519PubKeyLen)

	repo := &stubNodeRepo{
		nodes: map[contracts.NodeKey]contracts.NodeRecord{
			{UserID: "u1", DaemonID: "d-offline-newer"}: {
				UserID:             "u1",
				DaemonID:           "d-offline-newer",
				RelayTokenID:       "tok-1",
				Hostname:           "offline-host",
				OSArch:             "linux/amd64",
				DaemonStaticPubKey: pubA,
				LastSeenAtMs:       9000,
			},
			{UserID: "u1", DaemonID: "d-online-db"}: {
				UserID:             "u1",
				DaemonID:           "d-online-db",
				RelayTokenID:       "tok-old",
				Hostname:           "old-host",
				OSArch:             "darwin/amd64",
				DaemonStaticPubKey: pubB,
				LastSeenAtMs:       1000,
			},
		},
	}

	online := &stubOnlineRegistry{
		byUser: map[string]map[string]contracts.OnlineNodeSnapshot{
			"u1": {
				"d-online-db": {
					UserID:             "u1",
					DaemonID:           "d-online-db",
					RelayTokenID:       "tok-new",
					Hostname:           "live-host",
					OSArch:             "darwin/arm64",
					DaemonStaticPubKey: pubBNew,
					LastSeenAtMs:       5000,
				},
				"d-online-mem-only": {
					UserID:             "u1",
					DaemonID:           "d-online-mem-only",
					RelayTokenID:       "tok-mem",
					Hostname:           "mem-host",
					OSArch:             "linux/arm64",
					DaemonStaticPubKey: pubC,
					LastSeenAtMs:       6000,
				},
			},
		},
	}

	svc := NewService(repo, online, nil, nil)
	views, err := svc.ListMyNodes(context.Background(), "u1")
	if err != nil {
		t.Fatalf("ListMyNodes failed: %v", err)
	}
	if len(views) != 3 {
		t.Fatalf("expected 3 views, got %d", len(views))
	}

	// 排序应为：在线且 LastSeenAtMs=6000 -> 在线且 LastSeenAtMs=5000 -> 离线 LastSeenAtMs=9000。
	if views[0].DaemonID != "d-online-mem-only" || !views[0].Online || views[0].PubKeyFingerprint != contracts.FormatPubKeyFingerprint(pubC) {
		t.Fatalf("unexpected views[0]: %+v", views[0])
	}
	if views[1].DaemonID != "d-online-db" || !views[1].Online || views[1].Hostname != "live-host" || views[1].OSArch != "darwin/arm64" || views[1].RelayTokenID != "tok-new" || views[1].PubKeyFingerprint != contracts.FormatPubKeyFingerprint(pubBNew) {
		t.Fatalf("unexpected views[1]: %+v", views[1])
	}
	if views[2].DaemonID != "d-offline-newer" || views[2].Online || views[2].PubKeyFingerprint != contracts.FormatPubKeyFingerprint(pubA) {
		t.Fatalf("unexpected views[2]: %+v", views[2])
	}
}

func TestRemoveMyNodeAndOpenRelaySession(t *testing.T) {
	repo := &stubNodeRepo{
		nodes: map[contracts.NodeKey]contracts.NodeRecord{
			{UserID: "u1", DaemonID: "d1"}: {UserID: "u1", DaemonID: "d1"},
		},
	}
	notifier := &stubNotifier{}
	opener := &stubOpener{
		resp: contracts.RelaySessionInfo{
			SessionID:    "sess-1",
			ClientTicket: "ct-1",
			RelayWSPath:  contracts.RelayClientWSPath,
		},
	}

	svc := NewService(repo, nil, notifier, opener)

	// 空 daemonID 校验。
	if err := svc.RemoveMyNode(context.Background(), "u1", "  "); !errors.Is(err, contracts.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument, got %v", err)
	}
	if _, err := svc.OpenRelaySession(context.Background(), "u1", ""); !errors.Is(err, contracts.ErrInvalidArgument) {
		t.Fatalf("expected ErrInvalidArgument, got %v", err)
	}

	// OpenRelaySession 委派验证。
	info, err := svc.OpenRelaySession(context.Background(), "u1", "d1")
	if err != nil || info.SessionID != "sess-1" || opener.lastUserID != "u1" || opener.lastDaemonID != "d1" {
		t.Fatalf("unexpected OpenRelaySession result: info=%+v err=%v", info, err)
	}

	// 跨账号删除必须被隔离拒绝，且不触发踢下线。
	if err := svc.RemoveMyNode(context.Background(), "u2", "d1"); !errors.Is(err, contracts.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for cross-user delete, got %v", err)
	}
	if notifier.disconnected {
		t.Fatalf("notifier should not be called on failed delete")
	}

	// 本账号删除成功后应触发 DisconnectNode(node_removed)。
	if err := svc.RemoveMyNode(context.Background(), "u1", "d1"); err != nil {
		t.Fatalf("RemoveMyNode failed: %v", err)
	}
	if !notifier.disconnected || notifier.reason != contracts.RevokeReasonNodeRemoved {
		t.Fatalf("expected node_removed disconnect, got %+v", notifier)
	}
}

// ==============================
// 私有测试桩实现
// ==============================

type stubNodeRepo struct {
	nodes map[contracts.NodeKey]contracts.NodeRecord
}

func (s *stubNodeRepo) UpsertNode(_ context.Context, node contracts.NodeRecord) error {
	s.nodes[contracts.NodeKey{UserID: node.UserID, DaemonID: node.DaemonID}] = node
	return nil
}

func (s *stubNodeRepo) GetNode(_ context.Context, userID, daemonID string) (*contracts.NodeRecord, error) {
	rec, ok := s.nodes[contracts.NodeKey{UserID: userID, DaemonID: daemonID}]
	if !ok {
		return nil, contracts.ErrNotFound
	}
	return &rec, nil
}

func (s *stubNodeRepo) ListNodesByUser(_ context.Context, userID string) ([]contracts.NodeRecord, error) {
	var out []contracts.NodeRecord
	for k, v := range s.nodes {
		if k.UserID == userID {
			out = append(out, v)
		}
	}
	return out, nil
}

func (s *stubNodeRepo) DeleteNode(_ context.Context, userID, daemonID string) error {
	key := contracts.NodeKey{UserID: userID, DaemonID: daemonID}
	if _, ok := s.nodes[key]; !ok {
		return contracts.ErrNotFound
	}
	delete(s.nodes, key)
	return nil
}

func (s *stubNodeRepo) UpdateNodeLastSeen(_ context.Context, _ string, _ string, _ int64) error {
	return nil
}

type stubOnlineRegistry struct {
	byUser map[string]map[string]contracts.OnlineNodeSnapshot
}

func (s *stubOnlineRegistry) GetOnlineNode(userID, daemonID string) (contracts.OnlineNodeSnapshot, bool) {
	m := s.byUser[userID]
	snap, ok := m[daemonID]
	return snap, ok
}

func (s *stubOnlineRegistry) ListOnlineNodesByUser(userID string) map[string]contracts.OnlineNodeSnapshot {
	return s.byUser[userID]
}

type stubNotifier struct {
	disconnected bool
	reason       contracts.RevokeReason
}

func (s *stubNotifier) DisconnectByTokenID(_ string, _ contracts.RevokeReason) int {
	return 0
}

func (s *stubNotifier) DisconnectNode(_, _ string, reason contracts.RevokeReason) bool {
	s.disconnected = true
	s.reason = reason
	return true
}

type stubOpener struct {
	lastUserID   string
	lastDaemonID string
	resp         contracts.RelaySessionInfo
}

func (s *stubOpener) OpenSession(_ context.Context, userID, daemonID string) (contracts.RelaySessionInfo, error) {
	s.lastUserID = userID
	s.lastDaemonID = daemonID
	return s.resp, nil
}
