/**
 * `[Web]` 零知识加密接线台（SWB-01）交互式实时拓扑组件。
 *
 * @remarks
 * 依据 `design/0033` 与方向 B 定稿原型，将「外出纯控制端 ⇄ VerdorHub 盲转发核 ⇄ 个人守护主机」的
 * 零知识密文桥接具象为可交互接线仪：
 * - 通过 `ResizeObserver` + `requestAnimationFrame` 测量左右插孔（`.swb-jack`）与中央交换核的真实坐标，
 *   让每条 SVG 贝塞尔通道与负偏移加密微粒严丝合缝咬合插孔中心；
 * - 点击任意控制端或守护主机即可双向高亮通路，并联动下方节点铭牌目录聚焦对应主机；
 * - 兼容空态、多节点与令牌已吊销（朱砂断路虚线）全态。
 *
 * @packageDocumentation
 */

import React from 'react';
import { ArrowRight, Plus } from 'lucide-react';
import type { NodeInfo, OAuthGrantInfo, RelayTokenInfo } from '../api/hub';

// ==============================
// 导出选中实体类型
// ==============================

/** 接线台当前选中的高亮焦点实体。 */
export type SwitchboardSelection =
  | { type: 'ctrl'; id: string }
  | { type: 'node'; id: string }
  | null;

// ==============================
// 私有组件属性与连线几何结构
// ==============================

interface RelaySwitchboardProps {
  /** 已接入的守护主机列表。 */
  nodes: NodeInfo[];
  /** 令牌 ID 到长期令牌元数据的映射（用于识别已吊销或缺失令牌）。 */
  tokenById: Map<string, RelayTokenInfo>;
  /** 生效中的纯控制端 OAuth2 授权列表。 */
  activeGrants: OAuthGrantInfo[];
  /** 当前高亮选中的端口实体。 */
  selection: SwitchboardSelection;
  /** 切换高亮端口实体回调。 */
  onSelect: (next: SwitchboardSelection) => void;
  /** 点击左侧「管理控制端」跳转回调。 */
  onGotoClients: () => void;
  /** 无节点空态时点击一键展开配对签发舱回调。 */
  onOpenDispenser: () => void;
}

interface WirePathEntry {
  id: string;                             // SVG 路径稳定唯一键
  d: string;                              // 贝塞尔曲线路径指令
  kind: 'active' | 'offline' | 'revoked'; // 通道状态分类（活跃 / 离线 / 令牌吊销断路）
  dimmed: boolean;                        // 是否因其他端口聚焦而弱化显示
  highlight: boolean;                     // 是否处于当前焦点高亮态
  durSec: number;                         // 加密微粒单程动画周期（秒）
  beginSec: number;                       // 动画负偏移起始秒数（避免首帧聚集）
}

// ==============================
// 私有格式化助手
// ==============================

function shortClientName(clientId: string): string {
  switch (clientId) {
    case 'verdor-desktop':
      return 'VerdorDesktop';
    case 'verdor-cli':
      return 'VerdorCLI';
    case 'verdor-mobile':
      return 'VerdorMobile';
    case 'verdor-web':
      return 'VerdorWeb';
    default:
      return clientId || '控制端';
  }
}

function relativeTimeBrief(msRaw: string | number): string {
  const ts = Number(msRaw || 0);
  if (!ts) return '尚未使用';
  const diffSec = Math.max(0, Math.floor((Date.now() - ts) / 1000));
  if (diffSec < 90) return '刚刚活跃';
  if (diffSec < 3600) return `${Math.floor(diffSec / 60)} 分钟前`;
  if (diffSec < 86400) return `${Math.floor(diffSec / 3600)} 小时前`;
  return `${Math.floor(diffSec / 86400)} 天前`;
}

// ==============================
// 导出零知识加密接线台组件
// ==============================

/**
 * VerdorHub 活态「零知识加密接线台（SWB-01）」。
 */
export const RelaySwitchboard: React.FC<RelaySwitchboardProps> = ({
  nodes,
  tokenById,
  activeGrants,
  selection,
  onSelect,
  onGotoClients,
  onOpenDispenser,
}) => {
  const matrixRef = React.useRef<HTMLDivElement | null>(null);
  const coreRef = React.useRef<HTMLDivElement | null>(null);
  const stageRef = React.useRef<HTMLDivElement | null>(null);

  const visibleGrants = React.useMemo(() => activeGrants.slice(0, 4), [activeGrants]);
  const visibleNodes = React.useMemo(() => nodes.slice(0, 6), [nodes]);

  const onlineNodesCount = React.useMemo(
    () =>
      nodes.filter((n) => {
        const tok = n.relayTokenId ? tokenById.get(n.relayTokenId) : undefined;
        const revoked = tok ? Number(tok.revokedAtMs) > 0 : false;
        return n.online && !revoked;
      }).length,
    [nodes, tokenById],
  );

  const issueNodesCount = React.useMemo(
    () =>
      nodes.filter((n) => {
        const tok = n.relayTokenId ? tokenById.get(n.relayTokenId) : undefined;
        return !tok || Number(tok.revokedAtMs) > 0;
      }).length,
    [nodes, tokenById],
  );

  const [svgSize, setSvgSize] = React.useState<{ w: number; h: number }>({ w: 480, h: 220 });
  const [wires, setWires] = React.useState<WirePathEntry[]>([]);

  const computeWires = React.useCallback(() => {
    const matrix = matrixRef.current;
    const core = coreRef.current;
    const stage = stageRef.current;
    if (!matrix || !core || !stage) return;

    const mRect = matrix.getBoundingClientRect();
    if (mRect.width < 40 || mRect.height < 40) return;

    const w = Math.round(mRect.width);
    const h = Math.round(mRect.height);
    setSvgSize({ w, h });

    const cRect = core.getBoundingClientRect();
    const coreLeftX = Math.round(cRect.left - mRect.left);
    const coreRightX = Math.round(cRect.right - mRect.left);
    const coreMidY = Math.round(cRect.top - mRect.top + cRect.height / 2);

    const nextWires: WirePathEntry[] = [];

    // 左侧控制端 → 中央盲转发核
    visibleGrants.forEach((g, idx) => {
      const jack = stage.querySelector(`[data-swb-ctrl="${CSS.escape(g.grantId)}"] .swb-jack`);
      if (!jack) return;
      const r = jack.getBoundingClientRect();
      const sx = Math.round(r.left + r.width / 2 - mRect.left);
      const sy = Math.round(r.top + r.height / 2 - mRect.top);
      const c1 = Math.round(sx + (coreLeftX - sx) * 0.52);
      const c2 = Math.round(sx + (coreLeftX - sx) * 0.58);
      const isSelected = selection?.type === 'ctrl' && selection.id === g.grantId;
      const isDimmed = selection?.type === 'ctrl' && selection.id !== g.grantId;

      nextWires.push({
        id: `ctrl-${g.grantId}`,
        d: `M ${sx},${sy} C ${c1},${sy} ${c2},${coreMidY} ${coreLeftX},${coreMidY}`,
        kind: 'active',
        dimmed: isDimmed,
        highlight: isSelected || selection?.type === 'node',
        durSec: 4.1 + idx * 0.7,
        beginSec: -(0.8 + idx * 1.3),
      });
    });

    // 中央盲转发核 → 右侧守护主机
    visibleNodes.forEach((n, idx) => {
      const jack = stage.querySelector(`[data-swb-node="${CSS.escape(n.daemonId)}"] .swb-jack`);
      if (!jack) return;
      const r = jack.getBoundingClientRect();
      const ex = Math.round(r.left + r.width / 2 - mRect.left);
      const ey = Math.round(r.top + r.height / 2 - mRect.top);
      const c1 = Math.round(coreRightX + (ex - coreRightX) * 0.44);
      const c2 = Math.round(coreRightX + (ex - coreRightX) * 0.52);

      const tok = n.relayTokenId ? tokenById.get(n.relayTokenId) : undefined;
      const revokedOrMissing = !tok || Number(tok.revokedAtMs) > 0;
      const kind: WirePathEntry['kind'] = revokedOrMissing ? 'revoked' : n.online ? 'active' : 'offline';

      const isSelected = selection?.type === 'node' && selection.id === n.daemonId;
      const isDimmed = selection?.type === 'node' && selection.id !== n.daemonId;

      nextWires.push({
        id: `node-${n.daemonId}`,
        d: `M ${coreRightX},${coreMidY} C ${c1},${coreMidY} ${c2},${ey} ${ex},${ey}`,
        kind,
        dimmed: isDimmed,
        highlight: isSelected || (selection?.type === 'ctrl' && kind === 'active'),
        durSec: 3.7 + idx * 0.65,
        beginSec: -(0.6 + idx * 1.15),
      });
    });

    setWires(nextWires);
  }, [visibleGrants, visibleNodes, tokenById, selection]);

  React.useLayoutEffect(() => {
    const raf = requestAnimationFrame(computeWires);
    return () => cancelAnimationFrame(raf);
  }, [computeWires]);

  React.useEffect(() => {
    const stage = stageRef.current;
    if (!stage || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(() => {
      requestAnimationFrame(computeWires);
    });
    ro.observe(stage);
    return () => ro.disconnect();
  }, [computeWires]);

  const focusSummary = React.useMemo(() => {
    if (!selection) {
      return `全局视图 · ${onlineNodesCount} 条活跃密文通路`;
    }
    if (selection.type === 'ctrl') {
      const hit = activeGrants.find((g) => g.grantId === selection.id);
      return `已聚焦控制端 · ${hit?.deviceName || '控制端'} → 全部在线主机`;
    }
    const hit = nodes.find((n) => n.daemonId === selection.id);
    return `已聚焦守护主机 · ${hit?.hostname || selection.id}`;
  }, [selection, onlineNodesCount, activeGrants, nodes]);

  const toggleSelection = (target: NonNullable<SwitchboardSelection>) => {
    if (selection && selection.type === target.type && selection.id === target.id) {
      onSelect(null);
    } else {
      onSelect(target);
    }
  };

  return (
    <section className="swb-panel" aria-label="零知识加密接线台">
      {/* 顶条 */}
      <div className="mb-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5">
          <span className="hub-index-code">SWB-01</span>
          <h2 className="text-[14.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
            零知识加密接线台
          </h2>
          <span className="text-xs" style={{ color: 'var(--text-muted)' }}>
            点击任意控制端或守护主机，查看实时中继通路并聚焦下方节点铭牌
          </span>
        </div>

        <div
          className="inline-flex items-center gap-2 rounded-lg border px-2.5 py-1 text-xs"
          style={{ background: 'var(--bg-surface)', borderColor: 'var(--border-hairline)', color: 'var(--text-secondary)' }}
        >
          <span className="mono">{focusSummary}</span>
          {selection && (
            <button
              type="button"
              onClick={() => onSelect(null)}
              className="rounded px-1.5 py-0.5 text-[11px] font-medium cursor-pointer"
              style={{ background: 'var(--bg-inkstone)', color: 'var(--text-primary)' }}
            >
              重置
            </button>
          )}
        </div>
      </div>

      {/* 三段式实时接线舞台 */}
      <div className="swb-stage" ref={stageRef}>
        {/* 左列：已授权纯控制端 */}
        <div className="swb-column">
          <div
            className="mb-1 flex items-center justify-between px-0.5 text-[11.5px] font-medium"
            style={{ color: 'var(--text-muted)' }}
          >
            <span>CH-A · 控制端</span>
            <span className="mono">{activeGrants.length} 活跃</span>
          </div>

          {visibleGrants.length === 0 ? (
            <div
              className="rounded-xl border border-dashed px-3 py-4 text-xs"
              style={{ borderColor: 'var(--border-strong)', background: 'var(--bg-surface)', color: 'var(--text-muted)' }}
            >
              <div className="font-medium" style={{ color: 'var(--text-secondary)' }}>
                暂无纯控制端授权
              </div>
              <p className="mt-1 leading-relaxed">
                外出轻薄本或手机通过 OAuth2 登录后将自动接入左侧端口；已配对宿主机无需单独授权。
              </p>
            </div>
          ) : (
            visibleGrants.map((g, idx) => {
              const isSelected = selection?.type === 'ctrl' && selection.id === g.grantId;
              const isDimmed = selection?.type === 'ctrl' && selection.id !== g.grantId;
              return (
                <button
                  key={g.grantId}
                  type="button"
                  data-swb-ctrl={g.grantId}
                  onClick={() => toggleSelection({ type: 'ctrl', id: g.grantId })}
                  className={`swb-port ${isSelected ? 'is-selected' : ''} ${isDimmed ? 'is-dimmed' : ''}`}
                >
                  <div className="flex min-w-0 items-center gap-2.5">
                    <span className="hub-led hub-led-online" />
                    <div className="min-w-0">
                      <div className="truncate text-[13px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                        {g.deviceName || '未命名控制端'}
                      </div>
                      <div className="truncate text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
                        {shortClientName(g.clientId)} · {relativeTimeBrief(g.lastUsedAtMs || g.createdAtMs)}
                      </div>
                    </div>
                  </div>
                  <span
                    className="mono shrink-0 rounded px-1.5 py-0.5 text-[10.5px] font-semibold"
                    style={{ background: 'var(--lapis-soft)', color: 'var(--lapis)' }}
                  >
                    CTRL-{idx + 1}
                  </span>
                  <span className="swb-jack swb-jack-right" aria-hidden="true" />
                </button>
              );
            })
          )}

          <div
            className="mt-1 flex items-center justify-between rounded-lg border px-2.5 py-1.5 text-[11.5px]"
            style={{ background: 'var(--bg-subtle-alt)', borderColor: 'var(--border-hairline)', color: 'var(--text-muted)' }}
          >
            <span>
              {activeGrants.length > visibleGrants.length
                ? `其余 ${activeGrants.length - visibleGrants.length} 台在目录中`
                : 'OAuth2 + PKCE 受控访问'}
            </span>
            <button
              type="button"
              onClick={onGotoClients}
              className="inline-flex items-center gap-0.5 font-medium cursor-pointer"
              style={{ color: 'var(--accent)' }}
            >
              管理控制端
              <ArrowRight className="h-3 w-3" />
            </button>
          </div>
        </div>

        {/* 中央：贝塞尔密文通道 + 盲转发交换核 */}
        <div className="swb-matrix" ref={matrixRef}>
          <svg
            className="swb-svg"
            viewBox={`0 0 ${svgSize.w} ${svgSize.h}`}
            preserveAspectRatio="none"
            aria-hidden="true"
          >
            {wires.map((w) => {
              const cls =
                w.kind === 'revoked'
                  ? `swb-wire-revoked ${w.highlight ? 'is-highlight' : ''} ${w.dimmed ? 'is-dimmed' : ''}`
                  : w.kind === 'offline'
                    ? `swb-wire-offline ${w.dimmed ? 'opacity-20' : ''}`
                    : `swb-wire-active ${w.highlight ? 'is-highlight' : ''} ${w.dimmed ? 'is-dimmed' : ''}`;
              return <path key={w.id} d={w.d} className={cls} />;
            })}

            {wires
              .filter((w) => w.kind === 'active')
              .map((w) => (
                <circle key={`dot-${w.id}`} r="2.4" className={`swb-packet-dot ${w.dimmed ? 'is-dimmed' : ''}`}>
                  <animateMotion
                    dur={`${w.durSec}s`}
                    repeatCount="indefinite"
                    begin={`${w.beginSec}s`}
                    path={w.d}
                  />
                </circle>
              ))}
          </svg>

          <div className="swb-core-module" ref={coreRef}>
            <div className="flex items-center justify-center gap-2">
              <span className="hub-led hub-led-online hub-led-breathing" />
              <span className="text-[13.5px] font-bold" style={{ color: 'var(--text-primary)' }}>
                VerdorHub 盲转发核
              </span>
            </div>
            <div className="mt-2 inline-flex items-center rounded-md px-2 py-0.5 mono text-[11.5px] font-semibold hub-pill-lapis">
              TLS 1.3 · 零明文留存
            </div>
            <div className="mt-2 flex items-center justify-center gap-1.5 text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
              <span className="mono">{onlineNodesCount} 条活跃通道</span>
              <span>·</span>
              <span>端到端校验</span>
            </div>
          </div>
        </div>

        {/* 右列：已接入守护主机端口 */}
        <div className="swb-column">
          <div
            className="mb-1 flex items-center justify-between px-0.5 text-[11.5px] font-medium"
            style={{ color: 'var(--text-muted)' }}
          >
            <span>CH-B · 守护主机</span>
            <span className="mono">
              {onlineNodesCount} 在线{issueNodesCount > 0 ? ` / ${issueNodesCount} 需处理` : ''}
            </span>
          </div>

          {visibleNodes.length === 0 ? (
            <div
              className="rounded-xl border border-dashed px-3.5 py-4 text-xs"
              style={{ borderColor: 'var(--border-strong)', background: 'var(--bg-surface)', color: 'var(--text-muted)' }}
            >
              <div className="font-medium" style={{ color: 'var(--text-secondary)' }}>
                尚未接入任何守护主机
              </div>
              <p className="mt-1 leading-relaxed">
                生成一次性配对链接并粘贴至宿主机幽篁桌面端或命令行即可自动上线。
              </p>
              <button
                type="button"
                onClick={onOpenDispenser}
                className="hub-btn-primary mt-3 w-full"
                style={{ height: '30px', fontSize: '12px' }}
              >
                <Plus className="h-3.5 w-3.5" />
                <span>立即签发配对链接</span>
              </button>
            </div>
          ) : (
            visibleNodes.map((n, idx) => {
              const tok = n.relayTokenId ? tokenById.get(n.relayTokenId) : undefined;
              const revokedOrMissing = !tok || Number(tok.revokedAtMs) > 0;
              const isSelected = selection?.type === 'node' && selection.id === n.daemonId;
              const isDimmed = selection?.type === 'node' && selection.id !== n.daemonId;
              const statusText = revokedOrMissing ? '待重签' : n.online ? '在线' : '离线';

              return (
                <button
                  key={n.daemonId}
                  type="button"
                  data-swb-node={n.daemonId}
                  onClick={() => toggleSelection({ type: 'node', id: n.daemonId })}
                  className={`swb-port ${revokedOrMissing ? 'is-revoked' : !n.online ? 'is-offline' : ''} ${isSelected ? 'is-selected' : ''} ${isDimmed ? 'is-dimmed' : ''}`}
                >
                  <span className="swb-jack swb-jack-left" aria-hidden="true" />
                  <div className="flex min-w-0 items-center gap-2.5">
                    <span
                      className={`hub-led ${revokedOrMissing ? 'hub-led-danger' : n.online ? 'hub-led-online' : 'hub-led-muted'}`}
                    />
                    <div className="min-w-0">
                      <div className="truncate text-[13px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                        {n.hostname || n.daemonId}
                      </div>
                      <div className="truncate mono text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
                        {n.pubkeyFingerprint || '待首次握手'} · {statusText}
                      </div>
                    </div>
                  </div>
                  <span
                    className="mono shrink-0 rounded px-1.5 py-0.5 text-[10.5px] font-semibold"
                    style={{
                      background: revokedOrMissing ? 'var(--danger-soft)' : 'var(--lapis-soft)',
                      color: revokedOrMissing ? 'var(--danger)' : 'var(--lapis)',
                    }}
                  >
                    N-0{idx + 1}
                  </span>
                </button>
              );
            })
          )}
        </div>
      </div>
    </section>
  );
};
