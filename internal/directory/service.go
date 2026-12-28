package directory

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/VerdorAI/VerdorHub/internal/contracts"
)

// ==============================
// 导出节点目录服务与构造函数
// ==============================

// 编译期接口一致性断言，确保 Service 完整实现 [contracts.NodeDirectoryService]。
var _ contracts.NodeDirectoryService = (*Service)(nil)

// Service 实现账号维度的节点列表融合查询、节点解绑踢下线与中继会话票据申请。
type Service struct {
	repo     contracts.NodeRepository       // 节点目录持久化仓储
	online   contracts.OnlineNodeRegistry   // 内存实时在线节点快照查询接口
	notifier contracts.RelayControlNotifier // 节点解绑与令牌吊销踢下线通知器
	opener   contracts.RelaySessionOpener   // 一次性盲转发会话开启器
	now      func() time.Time               // 当前时钟函数
}

// NewService 创建 [Service] 实例，组合持久化仓储、内存实时在线表、吊销通知器与中继会话开启器。
func NewService(
	repo contracts.NodeRepository,
	online contracts.OnlineNodeRegistry,
	notifier contracts.RelayControlNotifier,
	opener contracts.RelaySessionOpener,
) *Service {
	return &Service{
		repo:     repo,
		online:   online,
		notifier: notifier,
		opener:   opener,
		now:      time.Now,
	}
}

// ListMyNodes 读取指定账号名下的持久化节点记录与内存实时在线态，按 daemon_id 融合为 [contracts.NodeView] 列表
// （依据 design/0004 §二.4 与 §三.1 节点视图融合契约，以及 design/0085 内存态直连元数据透传边界）。
//
// 融合与排序规则：
//   - 在线节点以实时快照的 Hostname、OSArch、DaemonStaticPubKey 与 LastSeenAtMs 覆盖持久化字段并标记 Online=true，
//     同时透传内存态候选直连端点与不透明签名载荷（离线节点对应直连元数据保持零值）；
//   - 仅存在于内存实时表但数据库暂缺的边界节点亦兜底纳入，确保实时可见性；
//   - 返回结果按「在线优先 + LastSeenAtMs 倒序 + DaemonID 字典序升序」稳定排序。
func (s *Service) ListMyNodes(ctx context.Context, userID string) ([]contracts.NodeView, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, fmt.Errorf("%w: user_id cannot be empty", contracts.ErrInvalidArgument)
	}
	if s.repo == nil {
		return nil, fmt.Errorf("node repository is not configured")
	}

	records, err := s.repo.ListNodesByUser(ctx, userID)
	if err != nil {
		return nil, err
	}

	var onlineMap map[string]contracts.OnlineNodeSnapshot
	if s.online != nil {
		onlineMap = s.online.ListOnlineNodesByUser(userID)
	}

	views := make([]contracts.NodeView, 0, max(len(records), len(onlineMap)))
	seen := make(map[string]struct{}, len(records))

	for _, rec := range records {
		seen[rec.DaemonID] = struct{}{}

		view := contracts.NodeView{
			DaemonID:           rec.DaemonID,
			Hostname:           rec.Hostname,
			OSArch:             rec.OSArch,
			DaemonStaticPubKey: cloneBytes(rec.DaemonStaticPubKey),
			Online:             false,
			LastSeenAtMs:       rec.LastSeenAtMs,
			RelayTokenID:       rec.RelayTokenID,
		}

		if snap, ok := onlineMap[rec.DaemonID]; ok {
			view.Online = true
			view.Hostname = snap.Hostname
			view.OSArch = snap.OSArch
			if len(snap.DaemonStaticPubKey) > 0 {
				view.DaemonStaticPubKey = cloneBytes(snap.DaemonStaticPubKey)
			}
			view.LastSeenAtMs = snap.LastSeenAtMs
			if snap.RelayTokenID != "" {
				view.RelayTokenID = snap.RelayTokenID
			}
			view.DirectEndpoints = cloneDirectEndpoints(snap.DirectEndpoints)
			view.DirectCertSHA256 = snap.DirectCertSHA256
			view.DirectMetaTsMs = snap.DirectMetaTsMs
			view.DirectMetaSig = cloneBytes(snap.DirectMetaSig)
		}

		view.PubKeyFingerprint = contracts.FormatPubKeyFingerprint(view.DaemonStaticPubKey)
		views = append(views, view)
	}

	// 兜底纳入仅存在内存实时态、数据库记录暂缺的边界在线节点。
	for daemonID, snap := range onlineMap {
		if _, ok := seen[daemonID]; ok {
			continue
		}
		pub := cloneBytes(snap.DaemonStaticPubKey)
		views = append(views, contracts.NodeView{
			DaemonID:           snap.DaemonID,
			Hostname:           snap.Hostname,
			OSArch:             snap.OSArch,
			DaemonStaticPubKey: pub,
			PubKeyFingerprint:  contracts.FormatPubKeyFingerprint(pub),
			Online:             true,
			LastSeenAtMs:       snap.LastSeenAtMs,
			RelayTokenID:       snap.RelayTokenID,
			DirectEndpoints:    cloneDirectEndpoints(snap.DirectEndpoints),
			DirectCertSHA256:   snap.DirectCertSHA256,
			DirectMetaTsMs:     snap.DirectMetaTsMs,
			DirectMetaSig:      cloneBytes(snap.DirectMetaSig),
		})
	}

	slices.SortFunc(views, compareNodeViews)
	return views, nil
}

// RemoveMyNode 在单事务中删除归属指定账号的节点记录并吊销其独占令牌（依据 design/0004 与 design/0033），
// 随后立即通知控制面踢下线该节点及其活跃隧道和待注册连接，防止旧令牌残留复活。
func (s *Service) RemoveMyNode(ctx context.Context, userID, daemonID string) error {
	userID = strings.TrimSpace(userID)
	daemonID = strings.TrimSpace(daemonID)
	if userID == "" || daemonID == "" {
		return fmt.Errorf("%w: user_id and daemon_id cannot be empty", contracts.ErrInvalidArgument)
	}
	if s.repo == nil {
		return fmt.Errorf("node repository is not configured")
	}

	nowFn := s.now
	if nowFn == nil {
		nowFn = time.Now
	}
	revokedTokenID, err := s.repo.DeleteNodeAndRevokeToken(ctx, userID, daemonID, nowFn().UTC().UnixMilli())
	if err != nil {
		return err
	}
	if s.notifier != nil {
		s.notifier.DisconnectNode(userID, daemonID, contracts.RevokeReasonNodeRemoved)
		if revokedTokenID != "" {
			s.notifier.DisconnectByTokenID(revokedTokenID, contracts.RevokeReasonTokenRevoked)
		}
	}
	return nil
}

// OpenRelaySession 校验参数后委派中继调度器为指定在线节点开启一次性盲转发会话。
func (s *Service) OpenRelaySession(ctx context.Context, userID, daemonID string) (contracts.RelaySessionInfo, error) {
	userID = strings.TrimSpace(userID)
	daemonID = strings.TrimSpace(daemonID)
	if userID == "" || daemonID == "" {
		return contracts.RelaySessionInfo{}, fmt.Errorf("%w: user_id and daemon_id cannot be empty", contracts.ErrInvalidArgument)
	}
	if s.opener == nil {
		return contracts.RelaySessionInfo{}, fmt.Errorf("relay session opener is not configured")
	}
	return s.opener.OpenSession(ctx, userID, daemonID)
}

// ==============================
// 私有排序与切片拷贝辅助函数
// ==============================

// compareNodeViews 按「在线优先 + LastSeenAtMs 倒序 + DaemonID 升序」比较两个节点视图。
func compareNodeViews(a, b contracts.NodeView) int {
	if a.Online != b.Online {
		if a.Online {
			return -1
		}
		return 1
	}
	if c := cmp.Compare(b.LastSeenAtMs, a.LastSeenAtMs); c != 0 {
		return c
	}
	return cmp.Compare(a.DaemonID, b.DaemonID)
}

func cloneBytes(src []byte) []byte {
	if len(src) == 0 {
		return nil
	}
	dst := make([]byte, len(src))
	copy(dst, src)
	return dst
}

func cloneDirectEndpoints(src []contracts.DirectEndpointHint) []contracts.DirectEndpointHint {
	if len(src) == 0 {
		return nil
	}
	dst := make([]contracts.DirectEndpointHint, len(src))
	copy(dst, src)
	return dst
}
