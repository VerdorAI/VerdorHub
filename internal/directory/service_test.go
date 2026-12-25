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

func TestListMyNodesDirectMetaOnlineFallbackAndOfflineEmpty(t *testing.T) {
	pub := bytes.Repeat([]byte{0x09}, contracts.Curve25519PubKeyLen)
	certA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	certB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	sigA := []byte("sig-online-db")
	sigB := []byte("sig-mem-only")

	repo := &stubNodeRepo{
		nodes: map[contracts.NodeKey]contracts.NodeRecord{
			{UserID: "u1", DaemonID: "d-offline"}: {
				UserID: "u1", DaemonID: "d-offline", Hostname: "off", DaemonStaticPubKey: pub, LastSeenAtMs: 9000,
			},
			{UserID: "u1", DaemonID: "d-online-db"}: {
				UserID: "u1", DaemonID: "d-online-db", Hostname: "db", DaemonStaticPubKey: pub, LastSeenAtMs: 1000,
			},
		},
	}
	online := &stubOnlineRegistry{
		byUser: map[string]map[string]contracts.OnlineNodeSnapshot{
			"u1": {
				"d-online-db": {
					UserID: "u1", DaemonID: "d-online-db", Hostname: "db-live", DaemonStaticPubKey: pub, LastSeenAtMs: 5000,
					DirectEndpoints:  []contracts.DirectEndpointHint{{Kind: "lan", Addr: "192.168.1.2:54321"}},
					DirectCertSHA256: certA,
					DirectMetaTsMs:   5001,
					DirectMetaSig:    sigA,
				},
				"d-mem-only": {
					UserID: "u1", DaemonID: "d-mem-only", Hostname: "mem-live", DaemonStaticPubKey: pub, LastSeenAtMs: 6000,
					DirectEndpoints:  []contracts.DirectEndpointHint{{Kind: "tailscale", Addr: "100.64.0.9:54321"}},
					DirectCertSHA256: certB,
					DirectMetaTsMs:   6001,
					DirectMetaSig:    sigB,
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

	// views[0]=d-mem-only, views[1]=d-online-db, views[2]=d-offline
	if len(views[0].DirectEndpoints) != 1 || views[0].DirectEndpoints[0].Kind != "tailscale" ||
		views[0].DirectCertSHA256 != certB || views[0].DirectMetaTsMs != 6001 || !bytes.Equal(views[0].DirectMetaSig, sigB) {
		t.Fatalf("unexpected memory-only online direct meta: %+v", views[0])
	}
	if len(views[1].DirectEndpoints) != 1 || views[1].DirectEndpoints[0].Addr != "192.168.1.2:54321" ||
		views[1].DirectCertSHA256 != certA || views[1].DirectMetaTsMs != 5001 || !bytes.Equal(views[1].DirectMetaSig, sigA) {
		t.Fatalf("unexpected db-backed online direct meta: %+v", views[1])
	}
	// 修改返回切片不得污染底层 online snapshot。
	views[1].DirectEndpoints[0].Addr = "mutated"
	views[1].DirectMetaSig[0] ^= 0xff
	if online.byUser["u1"]["d-online-db"].DirectEndpoints[0].Addr != "192.168.1.2:54321" ||
		!bytes.Equal(online.byUser["u1"]["d-online-db"].DirectMetaSig, []byte("sig-online-db")) {
		t.Fatalf("expected cloned direct metadata slices to isolate snapshot")
	}

	if views[2].Online || len(views[2].DirectEndpoints) != 0 || views[2].DirectCertSHA256 != "" ||
		views[2].DirectMetaTsMs != 0 || len(views[2].DirectMetaSig) != 0 {
		t.Fatalf("offline view must have empty direct metadata: %+v", views[2])
	}
}

func TestRemoveMyNodeAndOpenRelaySession(t *testing.T) {
	repo := &stubNodeRepo{
		nodes: map[contracts.NodeKey]contracts.NodeRecord{
			{UserID: "u1", DaemonID: "d1"}:       {UserID: "u1", DaemonID: "d1", RelayTokenID: "tok-d1"},
			{UserID: "u1", DaemonID: "d-share1"}: {UserID: "u1", DaemonID: "d-share1", RelayTokenID: "tok-shared"},
			{UserID: "u1", DaemonID: "d-share2"}: {UserID: "u1", DaemonID: "d-share2", RelayTokenID: "tok-shared"},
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
	if notifier.disconnected || len(notifier.revokedTokenIDs) > 0 {
		t.Fatalf("notifier should not be called on failed delete: %+v", notifier)
	}

	// 删除共用令牌节点 d-share1 时不应误吊销 tok-shared 或触发 DisconnectByTokenID。
	if err := svc.RemoveMyNode(context.Background(), "u1", "d-share1"); err != nil {
		t.Fatalf("RemoveMyNode(d-share1) failed: %v", err)
	}
	if !notifier.disconnected || notifier.reason != contracts.RevokeReasonNodeRemoved {
		t.Fatalf("expected node_removed disconnect, got %+v", notifier)
	}
	if len(notifier.revokedTokenIDs) != 0 {
		t.Fatalf("shared token should not be revoked while sibling remains, got %+v", notifier.revokedTokenIDs)
	}

	// 删除独占令牌节点 d1 成功后，应触发 DisconnectNode(node_removed) + DisconnectByTokenID(tok-d1, token_revoked) 且原子吊销令牌。
	notifier.disconnected = false
	if err := svc.RemoveMyNode(context.Background(), "u1", "d1"); err != nil {
		t.Fatalf("RemoveMyNode(d1) failed: %v", err)
	}
	if !notifier.disconnected || notifier.reason != contracts.RevokeReasonNodeRemoved {
		t.Fatalf("expected node_removed disconnect, got %+v", notifier)
	}
	if len(notifier.revokedTokenIDs) != 1 || notifier.revokedTokenIDs[0] != "tok-d1" || notifier.tokenReason != contracts.RevokeReasonTokenRevoked {
		t.Fatalf("expected DisconnectByTokenID(tok-d1, token_revoked), got %+v", notifier)
	}
	if repo.revokedTokens["tok-d1"] == 0 {
		t.Fatalf("expected tok-d1 marked revoked in repo")
	}
}

// ==============================
// 私有测试桩实现
// ==============================

type stubNodeRepo struct {
	nodes         map[contracts.NodeKey]contracts.NodeRecord
	revokedTokens map[string]int64
}

func (s *stubNodeRepo) UpsertNode(_ context.Context, node contracts.NodeRecord) error {
	s.nodes[contracts.NodeKey{UserID: node.UserID, DaemonID: node.DaemonID}] = node
	return nil
}

func (s *stubNodeRepo) UpsertNodeAndRotateToken(_ context.Context, node contracts.NodeRecord) (string, error) {
	key := contracts.NodeKey{UserID: node.UserID, DaemonID: node.DaemonID}
	prevTokenID := s.nodes[key].RelayTokenID
	s.nodes[key] = node
	if prevTokenID != "" && prevTokenID != node.RelayTokenID {
		inUse := false
		for k, v := range s.nodes {
			if k.UserID == node.UserID && v.RelayTokenID == prevTokenID {
				inUse = true
				break
			}
		}
		if !inUse {
			if s.revokedTokens == nil {
				s.revokedTokens = make(map[string]int64)
			}
			s.revokedTokens[prevTokenID] = node.UpdatedAtMs
			return prevTokenID, nil
		}
	}
	return "", nil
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

func (s *stubNodeRepo) DeleteNodeAndRevokeToken(_ context.Context, userID, daemonID string, revokedAtMs int64) (string, error) {
	key := contracts.NodeKey{UserID: userID, DaemonID: daemonID}
	rec, ok := s.nodes[key]
	if !ok {
		return "", contracts.ErrNotFound
	}
	delete(s.nodes, key)
	if rec.RelayTokenID != "" {
		for k, v := range s.nodes {
			if k.UserID == userID && v.RelayTokenID == rec.RelayTokenID {
				return "", nil
			}
		}
		if s.revokedTokens == nil {
			s.revokedTokens = make(map[string]int64)
		}
		s.revokedTokens[rec.RelayTokenID] = revokedAtMs
		return rec.RelayTokenID, nil
	}
	return "", nil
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
	disconnected    bool
	reason          contracts.RevokeReason
	revokedTokenIDs []string
	tokenReason     contracts.RevokeReason
}

func (s *stubNotifier) DisconnectByTokenID(tokenID string, reason contracts.RevokeReason) int {
	s.revokedTokenIDs = append(s.revokedTokenIDs, tokenID)
	s.tokenReason = reason
	return 1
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
