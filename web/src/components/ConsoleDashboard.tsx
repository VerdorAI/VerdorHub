/**
 * `[Web]` VerdorHub 主管理控制台（方向 B · 零知识加密接线台定稿实现）。
 *
 * @remarks
 * 依据 `design/0004`、`design/0033`、`design/0047`、`spec/0007`、`spec/0008` 与方向 B 审批稿：
 * - 顶置悬浮胶囊导览贯通「节点与接入」「已授权控制端」「账号与安全」三视图；
 * - `nodes`：活态「零知识加密接线台（SWB-01）」+ 常驻即焚凭据条与 4 档物理凹槽签发舱 +
 *   双槽机械拨码 8 位核对指纹铭牌目录，完整支持新建/轮换/重签/孤立令牌替换/吊销/解绑；
 * - `oauth`：CLI PKCE 快捷指令栏 + OAuth2 授权设备目录与一键吊销 + 3 步授权机制卡；
 * - `security`：4 格硬件刻度态势栏 + 2×2 安全保险库（Passkey、TOTP 扫码与 30s 韵律条、
 *   10 格物理恢复码刻度槽与重签、改密）。
 *
 * @packageDocumentation
 */

import React from 'react';
import {
  AlertCircle,
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  ExternalLink,
  Fingerprint,
  KeyRound,
  Laptop,
  Link2,
  LogOut,
  Plus,
  RefreshCw,
  Search,
  Server,
  Shield,
  Terminal,
  Trash2,
} from 'lucide-react';
import {
  hubApi,
  isPasskeySupported,
  runPasskeyRegistration,
  type DaemonPairingLinkInfo,
  type MfaStatus,
  type NodeInfo,
  type OAuthGrantInfo,
  type RelayTokenInfo,
  type ServerPolicy,
  type TotpEnrollment,
  type UserProfile,
} from '../api/hub';
import { BrandLockup, ThemeToggleButton, type ThemeMode } from './BrandLockup';
import { QrMatrixSvg } from './QrMatrixSvg';
import { RelaySwitchboard, type SwitchboardSelection } from './RelaySwitchboard';
import { buildHubPairMagicUrl } from '../lib/magicLink';

// ==============================
// 私有类型与展示格式化助手
// ==============================

interface ConsoleDashboardProps {
  /** 实例策略摘要（含版本号、注册模式与 Passkey 开关）。 */
  policy: ServerPolicy;
  /** 当前已登录账号信息。 */
  user: UserProfile;
  /** 当前主题模式。 */
  theme: ThemeMode;
  /** 循环切换主题回调。 */
  onCycleTheme: () => void;
  /** 可选顶部 `#vhubn_` 提示横幅。 */
  pairingBanner?: React.ReactNode;
  /** 退出登录并清理本地令牌回调。 */
  onLogout: () => void;
}

type TabKey = 'nodes' | 'oauth' | 'security';
type NodeFilterKey = 'all' | 'online' | 'issue';
type ClientFilterKey = 'all' | 'active' | 'revoked';

interface FreshPairingContext {
  label: string;
  mode: 'create' | 'reissue' | 'rotate';
  revokedOldTokenPrefix?: string;
  expiresAtMs: number;
}

interface ToastItem {
  id: number;
  message: string;
  tone: 'accent' | 'danger';
}

const TTL_OPTIONS = [
  { seconds: 300, label: '5 分钟' },
  { seconds: 600, label: '10 分钟' },
  { seconds: 1800, label: '30 分钟' },
  { seconds: 3600, label: '1 小时' },
] as const;

function formatTime(msRaw: string | number): string {
  const n = Number(msRaw || 0);
  if (!n) return '—';
  return new Date(n).toLocaleString('zh-CN', { hour12: false });
}

function formatCountdown(remainingSec: number): string {
  if (remainingSec <= 0) return '00:00';
  const m = Math.floor(remainingSec / 60);
  const s = remainingSec % 60;
  return `${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

function formatOAuthClientLabel(clientId: string): string {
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
      return clientId || 'OAuth2 控制端';
  }
}

function splitFingerprint(fp: string): [string, string] | null {
  const trimmed = fp.trim();
  if (!trimmed) return null;
  if (trimmed.includes('-')) {
    const parts = trimmed.split('-').filter(Boolean);
    if (parts.length >= 2) return [parts[0], parts.slice(1).join('-')];
  }
  if (trimmed.length === 8) {
    return [trimmed.slice(0, 4), trimmed.slice(4)];
  }
  return null;
}

function userMonogram(username: string): string {
  const clean = (username || 'U').replace(/[^a-zA-Z0-9\u4e00-\u9fa5]/g, '');
  return (clean.slice(0, 2) || 'VH').toUpperCase();
}

// ==============================
// 导出 Hub 管理控制台组件
// ==============================

/**
 * VerdorHub 方向 B「零知识加密接线台」主管理控制台。
 */
export const ConsoleDashboard: React.FC<ConsoleDashboardProps> = ({
  policy,
  user,
  theme,
  onCycleTheme,
  pairingBanner,
  onLogout,
}) => {
  const [tab, setTab] = React.useState<TabKey>('nodes');
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState('');

  // 轻量 Toast 队列
  const [toasts, setToasts] = React.useState<ToastItem[]>([]);
  const toastSeqRef = React.useRef(1);
  const pushToast = React.useCallback((message: string, tone: 'accent' | 'danger' = 'accent') => {
    const id = toastSeqRef.current++;
    setToasts((prev) => [...prev.slice(-2), { id, message, tone }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((t) => t.id !== id));
    }, 2400);
  }, []);

  // 接线台联动 & 筛选搜索状态
  const [swbSelection, setSwbSelection] = React.useState<SwitchboardSelection>(null);
  const [nodeFilter, setNodeFilter] = React.useState<NodeFilterKey>('all');
  const [nodeQuery, setNodeQuery] = React.useState('');
  const [clientFilter, setClientFilter] = React.useState<ClientFilterKey>('all');
  const [copiedFpId, setCopiedFpId] = React.useState<string | null>(null);

  // 签发舱与配对链接状态
  const [dispenserOpen, setDispenserOpen] = React.useState(false);
  const [pairLabel, setPairLabel] = React.useState('');
  const [pairTTL, setPairTTL] = React.useState(600);
  const [freshPairingCode, setFreshPairingCode] = React.useState('');
  const [freshPairingContext, setFreshPairingContext] = React.useState<FreshPairingContext | null>(null);
  const [nowMs, setNowMs] = React.useState(() => Date.now());
  const [copiedKey, setCopiedKey] = React.useState<'link' | 'code' | 'cli' | 'recovery' | null>(null);
  const [busyActionKey, setBusyActionKey] = React.useState<string | null>(null);

  // 核心远程数据
  const [daemonPairingLinks, setDaemonPairingLinks] = React.useState<DaemonPairingLinkInfo[]>([]);
  const [nodes, setNodes] = React.useState<NodeInfo[]>([]);
  const [relayTokens, setRelayTokens] = React.useState<RelayTokenInfo[]>([]);
  const [oauthGrants, setOAuthGrants] = React.useState<OAuthGrantInfo[]>([]);
  const [mfaStatus, setMfaStatus] = React.useState<MfaStatus | null>(null);

  // 安全保险库表单态
  const [totpSetup, setTotpSetup] = React.useState<TotpEnrollment | null>(null);
  const [totpCode, setTotpCode] = React.useState('');
  const [passkeyLabel, setPasskeyLabel] = React.useState('');
  const [secPassword, setSecPassword] = React.useState('');
  const [secOtp, setSecOtp] = React.useState('');
  const [newRecoveryCodes, setNewRecoveryCodes] = React.useState<string[] | null>(null);
  const [curPw, setCurPw] = React.useState('');
  const [nextPw, setNextPw] = React.useState('');

  const dispenserRef = React.useRef<HTMLDivElement | null>(null);
  const pairInputRef = React.useRef<HTMLInputElement | null>(null);

  const passkeyReady = policy.passkeyEnabled && isPasskeySupported();
  const hostLabel = typeof window !== 'undefined' ? window.location.host : 'verdor-hub';

  // 秒级倒计时刷新（仅当存在活跃一次性凭据时启动计时器）
  React.useEffect(() => {
    if (!freshPairingContext) return;
    const timer = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [freshPairingContext]);

  const refreshAll = React.useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [linksRes, grantsRes, nodesRes, tokensRes, mfaRes] = await Promise.all([
        hubApi.listDaemonPairingLinks(),
        hubApi.listOAuthGrants(),
        hubApi.listMyNodes(),
        hubApi.listRelayTokens(),
        hubApi.getMfaStatus(),
      ]);
      setDaemonPairingLinks(linksRes.links ?? []);
      setOAuthGrants(grantsRes.grants ?? []);
      setNodes(nodesRes.nodes ?? []);
      setRelayTokens(tokensRes.tokens ?? []);
      setMfaStatus(mfaRes);
    } catch (err) {
      setError(err instanceof Error ? err.message : '加载数据失败');
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  const refreshNodesAndTokens = React.useCallback(async () => {
    const [linksRes, nodesRes, tokensRes] = await Promise.all([
      hubApi.listDaemonPairingLinks(),
      hubApi.listMyNodes(),
      hubApi.listRelayTokens(),
    ]);
    setDaemonPairingLinks(linksRes.links ?? []);
    setNodes(nodesRes.nodes ?? []);
    setRelayTokens(tokensRes.tokens ?? []);
  }, []);

  const copyText = async (val: string, kind: 'link' | 'code' | 'cli' | 'recovery', toastMsg: string) => {
    try {
      await navigator.clipboard.writeText(val);
      setCopiedKey(kind);
      pushToast(toastMsg);
      setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      pushToast('浏览器拒绝了剪贴板写入，请手动选中复制', 'danger');
    }
  };

  const copyFingerprint = async (daemonId: string, fp: string) => {
    if (!fp) return;
    try {
      await navigator.clipboard.writeText(fp);
      setCopiedFpId(daemonId);
      pushToast(`已复制核对指纹 ${fp}`);
      setTimeout(() => setCopiedFpId(null), 1600);
    } catch {
      pushToast('复制失败，请手动选中指纹', 'danger');
    }
  };

  const runBusyAction = async (
    actionKey: string,
    fallbackErrMsg: string,
    task: () => Promise<void>,
  ) => {
    if (busyActionKey !== null) return;
    setBusyActionKey(actionKey);
    setError('');
    try {
      await task();
    } catch (err) {
      const msg = err instanceof Error ? err.message : fallbackErrMsg;
      setError(msg);
      pushToast(msg, 'danger');
    } finally {
      setBusyActionKey(null);
    }
  };

  const fullPairingUrl = freshPairingCode ? `${window.location.origin}#${freshPairingCode}` : '';
  const remainingSec = freshPairingContext
    ? Math.max(0, Math.floor((freshPairingContext.expiresAtMs - nowMs) / 1000))
    : 0;

  const openPairingInDesktop = () => {
    if (!freshPairingCode || typeof window === 'undefined') return;
    const magicUrl = buildHubPairMagicUrl(
      window.location.origin,
      freshPairingCode,
      freshPairingContext?.label,
    );
    if (!magicUrl) {
      pushToast('当前地址不支持协议直唤，请复制下方完整配对链接手动粘贴', 'danger');
      return;
    }
    window.location.assign(magicUrl);
    pushToast('正在唤起幽篁客户端；若未自动打开，请复制链接粘贴至桌面端');
  };

  const openDispenserFocus = React.useCallback((prefillLabel?: string) => {
    setTab('nodes');
    setDispenserOpen(true);
    if (prefillLabel !== undefined) {
      setPairLabel(prefillLabel);
    }
    requestAnimationFrame(() => {
      dispenserRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      pairInputRef.current?.focus();
    });
  }, []);

  const issueFreshPairingLink = async (
    label: string,
    mode: FreshPairingContext['mode'],
    opts?: { revokeTokenId?: string; revokedOldTokenPrefix?: string; openPanel?: boolean },
  ) => {
    const targetLabel = label.trim() || '新主机节点';
    if (opts?.revokeTokenId) {
      await hubApi.revokeRelayToken(opts.revokeTokenId);
    }
    try {
      const res = await hubApi.createDaemonPairingLink(targetLabel, pairTTL);
      setCopiedKey(null);
      setFreshPairingCode(res.plaintextCode);
      setNowMs(Date.now());
      setFreshPairingContext({
        label: targetLabel,
        mode,
        revokedOldTokenPrefix: opts?.revokedOldTokenPrefix,
        expiresAtMs: Number(res.link?.expiresAtMs) || Date.now() + pairTTL * 1000,
      });
      if (opts?.openPanel) {
        setDispenserOpen(true);
        requestAnimationFrame(() => {
          dispenserRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' });
        });
      }
      pushToast(`已为「${targetLabel}」签发一次性配对链接`);
    } finally {
      await refreshNodesAndTokens();
    }
  };

  // ==============================
  // 衍生状态与筛选
  // ==============================

  const tokenById = React.useMemo(() => {
    const map = new Map<string, RelayTokenInfo>();
    for (const tok of relayTokens) {
      map.set(tok.tokenId, tok);
    }
    return map;
  }, [relayTokens]);

  const unattachedActiveTokens = React.useMemo(() => {
    const attachedIds = new Set(nodes.map((n) => n.relayTokenId).filter(Boolean));
    return relayTokens.filter((t) => Number(t.revokedAtMs) === 0 && !attachedIds.has(t.tokenId));
  }, [nodes, relayTokens]);

  const unattachedTokenById = React.useMemo(() => {
    const map = new Map<string, RelayTokenInfo>();
    for (const tok of unattachedActiveTokens) {
      map.set(tok.tokenId, tok);
    }
    return map;
  }, [unattachedActiveTokens]);

  const attachedActiveTokenIds = React.useMemo(() => {
    const set = new Set<string>();
    for (const n of nodes) {
      if (!n.relayTokenId) continue;
      const tok = tokenById.get(n.relayTokenId);
      if (tok && Number(tok.revokedAtMs) === 0) {
        set.add(n.relayTokenId);
      }
    }
    return set;
  }, [nodes, tokenById]);

  const activeOAuthGrants = React.useMemo(
    () => oauthGrants.filter((g) => Number(g.revokedAtMs) === 0),
    [oauthGrants],
  );

  const onlineNodesCount = React.useMemo(
    () =>
      nodes.filter((n) => {
        const tok = n.relayTokenId ? tokenById.get(n.relayTokenId) : undefined;
        return n.online && tok && Number(tok.revokedAtMs) === 0;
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

  const filteredNodes = React.useMemo(() => {
    const q = nodeQuery.trim().toLowerCase();
    return nodes.filter((n) => {
      const tok = n.relayTokenId ? tokenById.get(n.relayTokenId) : undefined;
      const needsReissue = !tok || Number(tok.revokedAtMs) > 0;
      if (nodeFilter === 'online' && (!n.online || needsReissue)) return false;
      if (nodeFilter === 'issue' && !needsReissue) return false;
      if (!q) return true;
      return (
        (n.hostname || '').toLowerCase().includes(q) ||
        n.daemonId.toLowerCase().includes(q) ||
        (n.pubkeyFingerprint || '').toLowerCase().includes(q) ||
        (n.osArch || '').toLowerCase().includes(q)
      );
    });
  }, [nodes, tokenById, nodeFilter, nodeQuery]);

  const filteredGrants = React.useMemo(() => {
    return oauthGrants.filter((g) => {
      const revoked = Number(g.revokedAtMs) > 0;
      if (clientFilter === 'active') return !revoked;
      if (clientFilter === 'revoked') return revoked;
      return true;
    });
  }, [oauthGrants, clientFilter]);

  // ==============================
  // 业务动作处理函数
  // ==============================

  const handleCreatePairing = async (e: React.FormEvent) => {
    e.preventDefault();
    await runBusyAction('pairing:create', '生成节点配对链接失败', async () => {
      await issueFreshPairingLink(pairLabel, 'create');
      setPairLabel('');
    });
  };

  const handleRevokePairingLink = async (linkId: string) => {
    await runBusyAction(`pairing-revoke:${linkId}`, '作废配对链接失败', async () => {
      await hubApi.revokeDaemonPairingLink(linkId);
      const linksRes = await hubApi.listDaemonPairingLinks();
      setDaemonPairingLinks(linksRes.links ?? []);
      pushToast('已作废该一次性配对链接');
    });
  };

  const handleRevokeOAuthGrant = async (grantId: string) => {
    await runBusyAction(`oauth-revoke:${grantId}`, '吊销控制端授权失败', async () => {
      await hubApi.revokeOAuthGrant(grantId);
      const grantsRes = await hubApi.listOAuthGrants();
      setOAuthGrants(grantsRes.grants ?? []);
      pushToast('已吊销该控制端授权，访问已即时阻断');
    });
  };

  const handleRevokeRelayToken = async (tokenId: string) => {
    await runBusyAction(`token-revoke:${tokenId}`, '吊销令牌失败', async () => {
      await hubApi.revokeRelayToken(tokenId);
      await refreshNodesAndTokens();
      pushToast('已吊销长期令牌并断开中继通道');
    });
  };

  const handleRemoveNode = async (daemonId: string) => {
    await runBusyAction(`node-remove:${daemonId}`, '解绑节点失败', async () => {
      await hubApi.removeMyNode(daemonId);
      if (swbSelection?.type === 'node' && swbSelection.id === daemonId) {
        setSwbSelection(null);
      }
      await refreshNodesAndTokens();
      pushToast('已解绑节点并同步吊销其令牌');
    });
  };

  const handleReissueForNode = async (node: NodeInfo, mode: 'reissue' | 'rotate') => {
    await runBusyAction(`node-${mode}:${node.daemonId}`, '签发节点配对链接失败', async () => {
      await issueFreshPairingLink(node.hostname || node.daemonId, mode, { openPanel: true });
    });
  };

  const handleReplaceUnattachedToken = async (tok: RelayTokenInfo) => {
    await runBusyAction(`token-reissue:${tok.tokenId}`, '作废旧令牌并重签配对链接失败', async () => {
      await issueFreshPairingLink(tok.label, 'reissue', {
        revokeTokenId: tok.tokenId,
        revokedOldTokenPrefix: tok.tokenPrefix,
        openPanel: true,
      });
    });
  };

  const handleReissueFromHistoryLink = async (link: DaemonPairingLinkInfo, orphanToken?: RelayTokenInfo) => {
    const actionKey = orphanToken ? `link-reissue-orphan:${link.linkId}` : `link-reissue:${link.linkId}`;
    await runBusyAction(actionKey, '重新生成配对链接失败', async () => {
      if (orphanToken) {
        await issueFreshPairingLink(link.label, 'reissue', {
          revokeTokenId: orphanToken.tokenId,
          revokedOldTokenPrefix: orphanToken.tokenPrefix,
          openPanel: true,
        });
        return;
      }
      const mode: FreshPairingContext['mode'] =
        link.issuedTokenId && attachedActiveTokenIds.has(link.issuedTokenId) ? 'rotate' : 'reissue';
      await issueFreshPairingLink(link.label, mode, { openPanel: true });
    });
  };

  const handleAddPasskey = async () => {
    await runBusyAction('passkey:add', '绑定通行密钥失败', async () => {
      const targetName = passkeyLabel.trim() || '新通行密钥';
      const ch = await hubApi.beginPasskeyRegister(targetName);
      const credJson = await runPasskeyRegistration(ch.optionsJson);
      await hubApi.finishPasskeyRegister(ch.challengeId, targetName, credJson);
      setPasskeyLabel('');
      setMfaStatus(await hubApi.getMfaStatus());
      pushToast(`已添加生物识别通行密钥「${targetName}」`);
    });
  };

  const handleDeletePasskey = async (id: string) => {
    await runBusyAction(`passkey-del:${id}`, '移除通行密钥失败', async () => {
      await hubApi.deletePasskey(id);
      setMfaStatus(await hubApi.getMfaStatus());
      pushToast('已移除指定通行密钥');
    });
  };

  const handleRegenerateCodes = async (e: React.FormEvent) => {
    e.preventDefault();
    await runBusyAction('recovery:regen', '重新签发恢复码失败', async () => {
      const res = await hubApi.regenerateRecoveryCodes(secPassword, secOtp.trim());
      setNewRecoveryCodes(res.recoveryCodes);
      setSecPassword('');
      setSecOtp('');
      setMfaStatus(await hubApi.getMfaStatus());
      pushToast('已重新签发 10 组一次性恢复码，旧码已失效');
    });
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    await runBusyAction('password:change', '修改密码失败', async () => {
      await hubApi.changePassword(curPw, nextPw);
      setCurPw('');
      setNextPw('');
      pushToast('登录密码已更新，其余历史网页会话已自动失效');
    });
  };

  const recoveryRemaining = Math.max(0, Math.min(10, mfaStatus?.recoveryCodesRemaining ?? 0));

  return (
    <div className="min-h-screen pb-14">
      {/* 顶置悬浮胶囊导览栏（零左侧栏架构） */}
      <header className="hub-floating-header">
        <div className="hub-nav-capsule">
          <BrandLockup />

          <nav className="hub-nav-tray" aria-label="控制台主导航">
            <button
              type="button"
              onClick={() => setTab('nodes')}
              className={`hub-nav-tab ${tab === 'nodes' ? 'is-active' : ''}`}
            >
              <Server className="h-3.5 w-3.5" />
              <span>节点与接入</span>
              <span className="hub-nav-count">{nodes.length}</span>
            </button>
            <button
              type="button"
              onClick={() => setTab('oauth')}
              className={`hub-nav-tab ${tab === 'oauth' ? 'is-active' : ''}`}
            >
              <Laptop className="h-3.5 w-3.5" />
              <span>已授权控制端</span>
              <span className="hub-nav-count">{activeOAuthGrants.length}</span>
            </button>
            <button
              type="button"
              onClick={() => setTab('security')}
              className={`hub-nav-tab ${tab === 'security' ? 'is-active' : ''}`}
            >
              <Shield className="h-3.5 w-3.5" />
              <span>账号与安全</span>
            </button>
          </nav>

          <div className="flex flex-wrap items-center gap-2">
            <ThemeToggleButton theme={theme} onCycle={onCycleTheme} />

            <button
              type="button"
              onClick={() => openDispenserFocus()}
              className="hub-btn-primary"
              style={{ height: '32px', borderRadius: '9px' }}
            >
              <Plus className="h-3.5 w-3.5" />
              <span>签发配对链接</span>
            </button>

            <button
              type="button"
              onClick={() => setTab('security')}
              title="前往账号与安全"
              className="inline-flex h-8 items-center gap-2 rounded-full border pl-1.5 pr-2.5 text-xs cursor-pointer"
              style={{ backgroundColor: 'var(--bg-subtle)', borderColor: 'var(--border-hairline)' }}
            >
              <span
                className="flex h-5 w-5 items-center justify-center rounded-full text-[10px] font-bold"
                style={{ backgroundColor: 'var(--bg-inkstone)', color: 'var(--text-primary)' }}
              >
                {userMonogram(user.username)}
              </span>
              <span className="mono font-medium" style={{ color: 'var(--text-primary)' }}>
                {user.username}
              </span>
              <span className="hub-led hub-led-online" />
            </button>

            <button
              type="button"
              onClick={() => void refreshAll()}
              title="刷新实时状态"
              aria-label="刷新实时状态"
              className="hub-btn-ghost"
              style={{ width: '30px', padding: 0 }}
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            </button>

            <button
              type="button"
              onClick={onLogout}
              title="退出登录"
              aria-label="退出登录"
              className="hub-btn-danger-ghost"
              style={{ width: '30px', padding: 0 }}
            >
              <LogOut className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>
      </header>

      {/* 主内容画布 */}
      <main className="mx-auto mt-6 max-w-[1220px] px-5">
        {pairingBanner}

        {error && (
          <div
            className="mb-5 flex items-center justify-between gap-3 rounded-xl border px-4 py-3 text-xs"
            style={{ backgroundColor: 'var(--danger-soft)', borderColor: 'var(--danger-border)', color: 'var(--danger)' }}
          >
            <div className="flex items-center gap-2">
              <AlertCircle className="h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
            <button type="button" onClick={() => setError('')} className="underline cursor-pointer">
              关闭
            </button>
          </div>
        )}

        {/* ============================================================
            视图一：节点与接入（活态零知识接线台 + 签发舱 + 节点铭牌目录）
            ============================================================ */}
        {tab === 'nodes' && (
          <div className="space-y-4">
            {/* 实例与零知识态势标尺行 */}
            <div className="flex flex-wrap items-center justify-between gap-3 px-0.5 text-xs">
              <div className="flex flex-wrap items-center gap-2.5" style={{ color: 'var(--text-muted)' }}>
                <span className="inline-flex items-center gap-2">
                  <span className="hub-led hub-led-online hub-led-breathing" />
                  <strong style={{ color: 'var(--text-primary)' }}>零知识盲转发运行中</strong>
                  <span className="hidden sm:inline">· 不解密、不留存任何会话与工作区明文</span>
                </span>
                <span className="h-3 w-px" style={{ background: 'var(--border-strong)' }} />
                <span className="mono">{hostLabel}</span>
                <span className="h-3 w-px" style={{ background: 'var(--border-strong)' }} />
                <span>
                  {policy.registrationMode === 'REGISTRATION_MODE_CLOSED_SINGLE_OWNER' ? '单主账号受控' : '开放注册模式'}
                  {policy.mfaPolicy === 'MFA_POLICY_REQUIRED' ? ' · 强制二步验证已开启' : ''}
                </span>
                {policy.hubVersion && (
                  <>
                    <span className="h-3 w-px" style={{ background: 'var(--border-strong)' }} />
                    <span className="mono">v{policy.hubVersion}</span>
                  </>
                )}
              </div>

              {fullPairingUrl ? (
                <button
                  type="button"
                  onClick={() => setDispenserOpen((v) => !v)}
                  className="inline-flex items-center gap-2 rounded-lg border px-2.5 py-1 text-xs font-medium cursor-pointer"
                  style={{
                    backgroundColor: 'var(--amber-soft)',
                    borderColor: 'var(--amber-border)',
                    color: 'var(--amber)',
                  }}
                >
                  <span className="hub-led hub-led-amber" />
                  <span>活跃一次性凭据</span>
                  <span className="mono font-semibold">{formatCountdown(remainingSec)}</span>
                  {dispenserOpen ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => setDispenserOpen((v) => !v)}
                  className="hub-btn-secondary"
                  style={{ height: '28px', fontSize: '12px' }}
                >
                  <span>{dispenserOpen ? '收起签发舱' : `签发舱与历史记录 (${daemonPairingLinks.length})`}</span>
                  {dispenserOpen ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                </button>
              )}
            </div>

            {/* 核心视觉母题：活态零知识加密接线台 */}
            <RelaySwitchboard
              nodes={nodes}
              tokenById={tokenById}
              activeGrants={activeOAuthGrants}
              selection={swbSelection}
              onSelect={(next) => {
                setSwbSelection(next);
                if (next?.type === 'node') {
                  setNodeFilter('all');
                }
              }}
              onGotoClients={() => setTab('oauth')}
              onOpenDispenser={() => openDispenserFocus()}
            />

            {/* 活跃凭据带 & 可展开的一次性配对链接签发舱 */}
            <section
              ref={dispenserRef}
              className="rounded-xl border"
              style={{
                backgroundColor: 'var(--bg-surface)',
                borderColor: 'var(--border-hairline)',
                boxShadow: 'var(--shadow-card)',
              }}
            >
              {/* 顶部常驻凭据速览带（若有新签发凭据显示链接，否则显示极简展开条） */}
              <div
                className="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
                style={{
                  borderBottom: dispenserOpen ? '1px solid var(--border-hairline)' : 'none',
                }}
              >
                {fullPairingUrl ? (
                  <>
                    <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2.5 text-xs">
                      <span className="hub-pill hub-pill-amber">
                        <Link2 className="h-3 w-3" />
                        <span>最新活跃凭据 · 仅展示此一次</span>
                      </span>
                      <code
                        className="mono select-text max-w-full truncate rounded-md border px-2.5 py-1 text-xs"
                        style={{
                          backgroundColor: 'var(--bg-subtle-alt)',
                          borderColor: 'var(--border-hairline)',
                          color: 'var(--text-primary)',
                        }}
                      >
                        {fullPairingUrl}
                      </code>
                      <span className="mono font-semibold" style={{ color: 'var(--amber)' }}>
                        剩余 {formatCountdown(remainingSec)}
                      </span>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <button
                        type="button"
                        onClick={openPairingInDesktop}
                        className="hub-btn-primary"
                        style={{ height: '30px' }}
                      >
                        <ExternalLink className="h-3.5 w-3.5" />
                        <span>在幽篁客户端打开</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => void copyText(fullPairingUrl, 'link', '已复制完整一次性配对链接')}
                        className="hub-btn-secondary"
                        style={{ height: '30px' }}
                      >
                        {copiedKey === 'link' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                        <span>{copiedKey === 'link' ? '已复制链接' : '复制完整链接'}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => void copyText(freshPairingCode, 'code', '已复制临时配对码')}
                        className="hub-btn-ghost"
                      >
                        <span>{copiedKey === 'code' ? '已复制临时码' : '仅复制临时码'}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() => setDispenserOpen((v) => !v)}
                        className="hub-btn-secondary"
                        style={{
                          height: '30px',
                          backgroundColor: dispenserOpen ? 'var(--accent-soft)' : 'var(--bg-surface)',
                          borderColor: dispenserOpen ? 'var(--accent-border)' : 'var(--border-strong)',
                          color: dispenserOpen ? 'var(--accent)' : 'var(--text-primary)',
                        }}
                      >
                        <span>
                          {dispenserOpen ? '收起签发舱' : `展开签发舱 · 最近签发 (${daemonPairingLinks.length})`}
                        </span>
                        {dispenserOpen ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                      </button>
                    </div>
                  </>
                ) : (
                  <>
                    <div className="flex flex-wrap items-center gap-2.5 text-xs">
                      <span className="hub-index-code">PAIR · VHUBN</span>
                      <span className="font-medium" style={{ color: 'var(--text-primary)' }}>
                        一次性节点配对链接签发舱
                      </span>
                      <span style={{ color: 'var(--text-muted)' }}>
                        宿主机凭 <code className="mono">vhubn_</code> 临时链接接入后，自动兑换唯一长期{' '}
                        <code className="mono">vhub_</code> 节点令牌
                      </span>
                    </div>
                    <button
                      type="button"
                      onClick={() => setDispenserOpen((v) => !v)}
                      className="hub-btn-secondary"
                      style={{ height: '30px' }}
                    >
                      <span>
                        {dispenserOpen ? '收起签发舱' : `展开签发舱 · 最近签发 (${daemonPairingLinks.length})`}
                      </span>
                      {dispenserOpen ? <ChevronUp className="h-3.5 w-3.5" /> : <ChevronDown className="h-3.5 w-3.5" />}
                    </button>
                  </>
                )}
              </div>

              {/* 可展开双栏精密签发舱 */}
              {dispenserOpen && (
                <div className="grid grid-cols-1 gap-6 p-5 lg:grid-cols-[1.05fr_1fr]">
                  {/* 左列：生成表单与 4 档物理凹槽有效期拨键 */}
                  <form onSubmit={handleCreatePairing} className="space-y-4">
                    <div>
                      <h3 className="text-[14.5px] font-bold" style={{ color: 'var(--text-primary)' }}>
                        签发守护节点一次性配对链接
                      </h3>
                      <p className="mt-1 text-xs leading-relaxed" style={{ color: 'var(--text-muted)' }}>
                        复制生成的 <code className="mono">https://…#vhubn_…</code> 链接粘贴至宿主机{' '}
                        <strong>幽篁桌面端</strong> 或终端 <code className="mono">verdor-cli hub pair</code>
                        。兑换后即刻失效，同时解锁该宿主机的远控能力，无需重复 OAuth2 登录。
                      </p>
                    </div>

                    <label className="block space-y-1.5">
                      <span className="block text-xs font-medium" style={{ color: 'var(--text-secondary)' }}>
                        主机节点备注（选填）
                      </span>
                      <input
                        ref={pairInputRef}
                        type="text"
                        value={pairLabel}
                        onChange={(e) => setPairLabel(e.target.value)}
                        placeholder="例如：家里 Mac Studio"
                        className="hub-input"
                      />
                    </label>

                    <div className="space-y-1.5">
                      <span className="block text-xs font-medium" style={{ color: 'var(--text-secondary)' }}>
                        链接有效期（物理挡位）
                      </span>
                      <div className="hub-ttl-tray" role="radiogroup" aria-label="链接有效期">
                        {TTL_OPTIONS.map((opt) => {
                          const active = pairTTL === opt.seconds;
                          return (
                            <button
                              key={opt.seconds}
                              type="button"
                              role="radio"
                              aria-checked={active}
                              onClick={() => setPairTTL(opt.seconds)}
                              className={`hub-ttl-btn ${active ? 'is-active' : ''}`}
                            >
                              <span
                                className="h-1.5 w-1.5 rounded-full"
                                style={{ backgroundColor: active ? 'var(--accent)' : 'var(--border-strong)' }}
                              />
                              <span>{opt.label}</span>
                            </button>
                          );
                        })}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2.5 pt-1">
                      <button
                        type="submit"
                        disabled={busyActionKey !== null}
                        className="hub-btn-primary"
                        style={{ borderRadius: '999px', padding: '0 18px' }}
                      >
                        <Plus className="h-4 w-4" />
                        <span>{busyActionKey === 'pairing:create' ? '正在生成…' : '生成一次性配对链接'}</span>
                      </button>
                      <button type="button" onClick={() => setDispenserOpen(false)} className="hub-btn-ghost">
                        收起签发舱
                      </button>
                    </div>
                  </form>

                  {/* 右列：刚签发凭据匣 + 最近签发记录 */}
                  <div className="space-y-4">
                    {fullPairingUrl && freshPairingContext && (
                      <div
                        className="space-y-2.5 rounded-xl border p-4"
                        style={{ backgroundColor: 'var(--bg-subtle-alt)', borderColor: 'var(--amber-border)' }}
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                          <div className="flex items-center gap-2">
                            <span className="hub-led hub-led-amber" />
                            <strong style={{ color: 'var(--text-primary)' }}>{freshPairingContext.label}</strong>
                            <span className="hub-pill hub-pill-amber">仅展示此一次</span>
                          </div>
                          <span className="mono font-semibold" style={{ color: 'var(--amber)' }}>
                            剩余 {formatCountdown(remainingSec)}
                          </span>
                        </div>

                        <p className="text-xs leading-relaxed" style={{ color: 'var(--text-muted)' }}>
                          {freshPairingContext.mode === 'rotate'
                            ? '粘贴到目标宿主机重新接入后，新令牌将平滑接管该节点并作废旧令牌，当前在线连接不受影响。'
                            : freshPairingContext.mode === 'reissue' && freshPairingContext.revokedOldTokenPrefix
                              ? `已作废未上线孤立令牌 ${freshPairingContext.revokedOldTokenPrefix}… 并重签新链接。`
                              : freshPairingContext.mode === 'reissue'
                                ? '请粘贴至目标宿主机重新接入，新令牌上线后将自动接管该节点。'
                                : '在宿主机桌面端「设备与连接 → VerdorHub」粘贴下方完整链接即可完成兑换。'}
                        </p>

                        <div
                          className="mono select-text break-all rounded-lg border px-3 py-2 text-xs"
                          style={{
                            backgroundColor: 'var(--bg-surface)',
                            borderColor: 'var(--border-hairline)',
                            color: 'var(--lapis)',
                          }}
                        >
                          {fullPairingUrl}
                        </div>

                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
                            若未自动唤起，请复制上方链接粘贴至桌面端或终端
                          </span>
                          <div className="flex flex-wrap items-center gap-2">
                            <button
                              type="button"
                              onClick={openPairingInDesktop}
                              className="hub-btn-primary"
                              style={{ height: '30px' }}
                            >
                              <ExternalLink className="h-3.5 w-3.5" />
                              <span>在幽篁客户端打开</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => void copyText(fullPairingUrl, 'link', '已复制完整一次性配对链接')}
                              className="hub-btn-secondary"
                              style={{ height: '30px' }}
                            >
                              {copiedKey === 'link' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                              <span>{copiedKey === 'link' ? '已复制链接' : '复制完整链接'}</span>
                            </button>
                            <button
                              type="button"
                              onClick={() => void copyText(freshPairingCode, 'code', '已复制临时配对码')}
                              className="hub-btn-ghost"
                            >
                              {copiedKey === 'code' ? '已复制临时码' : '仅复制临时码'}
                            </button>
                          </div>
                        </div>
                      </div>
                    )}

                    {/* 最近签发记录 */}
                    <div className="space-y-2">
                      <div className="flex items-center justify-between text-xs">
                        <span className="font-semibold" style={{ color: 'var(--text-primary)' }}>
                          最近签发记录
                        </span>
                        <span className="mono" style={{ color: 'var(--text-muted)' }}>
                          {daemonPairingLinks.length} 条
                        </span>
                      </div>

                      {daemonPairingLinks.length === 0 ? (
                        <div
                          className="rounded-lg border border-dashed px-3 py-4 text-center text-xs"
                          style={{ borderColor: 'var(--border-hairline)', color: 'var(--text-muted)' }}
                        >
                          尚无节点配对签发记录
                        </div>
                      ) : (
                        <div className="space-y-1.5">
                          {daemonPairingLinks.slice(0, 6).map((l) => {
                            const consumed = Number(l.consumedAtMs) > 0;
                            const revoked = Number(l.revokedAtMs) > 0;
                            const expired = !consumed && !revoked && Number(l.expiresAtMs) <= nowMs;
                            const statusText = consumed ? '已兑换' : revoked ? '已作废' : expired ? '已过期' : '待使用';
                            const pillCls =
                              statusText === '已兑换'
                                ? 'hub-pill-online'
                                : statusText === '待使用'
                                  ? 'hub-pill-amber'
                                  : 'hub-pill-muted';
                            const orphanToken =
                              statusText === '已兑换' && l.issuedTokenId
                                ? unattachedTokenById.get(l.issuedTokenId)
                                : undefined;

                            return (
                              <div
                                key={l.linkId}
                                className="flex flex-wrap items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-xs"
                                style={{ backgroundColor: 'var(--bg-subtle-alt)' }}
                              >
                                <div className="flex min-w-0 flex-wrap items-center gap-2">
                                  <span className="font-semibold" style={{ color: 'var(--text-primary)' }}>
                                    {l.label}
                                  </span>
                                  <code className="mono select-text" style={{ color: 'var(--text-muted)' }}>
                                    {l.codePrefix}…
                                  </code>
                                  <span className={`hub-pill ${pillCls}`} style={{ height: '20px', fontSize: '11px' }}>
                                    {statusText}
                                  </span>
                                </div>

                                {statusText === '待使用' ? (
                                  <button
                                    type="button"
                                    disabled={busyActionKey !== null}
                                    onClick={() => void handleRevokePairingLink(l.linkId)}
                                    className="hub-btn-danger-ghost"
                                    style={{ height: '26px', fontSize: '12px' }}
                                  >
                                    {busyActionKey === `pairing-revoke:${l.linkId}` ? '作废中…' : '作废'}
                                  </button>
                                ) : orphanToken ? (
                                  <button
                                    type="button"
                                    disabled={busyActionKey !== null}
                                    onClick={() => void handleReissueFromHistoryLink(l, orphanToken)}
                                    className="hub-btn-primary"
                                    style={{ height: '26px', fontSize: '11.5px', padding: '0 9px' }}
                                    title="先作废尚未上线的旧孤立令牌，再生成新一次性配对链接"
                                  >
                                    {busyActionKey === `link-reissue-orphan:${l.linkId}` ? '重签中…' : '作废旧令牌并重签'}
                                  </button>
                                ) : (
                                  <button
                                    type="button"
                                    disabled={busyActionKey !== null}
                                    onClick={() => void handleReissueFromHistoryLink(l)}
                                    className="hub-btn-ghost"
                                    style={{ height: '26px', fontSize: '12px' }}
                                  >
                                    {busyActionKey === `link-reissue:${l.linkId}` ? '生成中…' : '重签'}
                                  </button>
                                )}
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  </div>
                </div>
              )}
            </section>

            {/* 已接入守护主机精密铭牌目录 */}
            <section
              className="overflow-hidden rounded-xl border"
              style={{
                backgroundColor: 'var(--bg-surface)',
                borderColor: 'var(--border-hairline)',
                boxShadow: 'var(--shadow-card)',
              }}
            >
              {/* 目录顶栏与搜索筛选 */}
              <div
                className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5"
                style={{ borderBottom: '1px solid var(--border-hairline)' }}
              >
                <div className="flex flex-wrap items-center gap-2.5">
                  <h2 className="text-[15px] font-bold" style={{ color: 'var(--text-primary)' }}>
                    已接入守护主机
                  </h2>
                  <span className="hub-pill hub-pill-muted mono">
                    共 {nodes.length} 台 · {onlineNodesCount} 在线
                    {issueNodesCount > 0 ? ` / ${issueNodesCount} 需处理` : ''}
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-2.5">
                  <div className="relative">
                    <Search
                      className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2"
                      style={{ color: 'var(--text-muted)' }}
                    />
                    <input
                      type="text"
                      value={nodeQuery}
                      onChange={(e) => setNodeQuery(e.target.value)}
                      placeholder="搜索主机名或核对指纹"
                      className="hub-input"
                      style={{ height: '30px', width: '210px', paddingLeft: '30px', fontSize: '12.5px' }}
                    />
                  </div>

                  <div
                    className="inline-flex items-center gap-1 rounded-lg border p-0.5"
                    style={{ backgroundColor: 'var(--bg-subtle)', borderColor: 'var(--border-hairline)' }}
                  >
                    {(
                      [
                        { id: 'all', label: `全部 (${nodes.length})` },
                        { id: 'online', label: `在线 (${onlineNodesCount})` },
                        { id: 'issue', label: `需处理 (${issueNodesCount})` },
                      ] as const
                    ).map((f) => (
                      <button
                        key={f.id}
                        type="button"
                        onClick={() => setNodeFilter(f.id)}
                        className="rounded-md px-2.5 py-1 text-xs font-medium cursor-pointer"
                        style={{
                          backgroundColor: nodeFilter === f.id ? 'var(--bg-surface)' : 'transparent',
                          color: nodeFilter === f.id ? 'var(--text-primary)' : 'var(--text-muted)',
                          boxShadow: nodeFilter === f.id ? '0 1px 2px rgba(30,29,26,0.06)' : 'none',
                        }}
                      >
                        {f.label}
                      </button>
                    ))}
                  </div>
                </div>
              </div>

              {/* 表头（桌面端显示） */}
              <div
                className="hidden grid-cols-[minmax(220px,1.5fr)_minmax(175px,1fr)_minmax(130px,0.8fr)_minmax(130px,0.8fr)_minmax(180px,1fr)] gap-3 px-4 py-2.5 text-[11.5px] font-medium md:grid"
                style={{ backgroundColor: 'var(--bg-subtle-alt)', color: 'var(--text-muted)', borderBottom: '1px solid var(--border-subtle)' }}
              >
                <span>守护主机与架构</span>
                <span>双向核对指纹（点击复制）</span>
                <span>长期节点令牌</span>
                <span>活跃状态</span>
                <span className="text-right">节点操作</span>
              </div>

              {filteredNodes.length === 0 ? (
                <div className="px-6 py-10 text-center text-xs" style={{ color: 'var(--text-muted)' }}>
                  {nodes.length === 0 ? (
                    <div className="space-y-3">
                      <p>
                        暂无已接入的守护主机。点击上方「签发配对链接」，并在目标机器的幽篁桌面端或终端（
                        <code className="mono">verdor-cli hub pair &lt;链接&gt;</code>）兑换上线。
                      </p>
                      <button type="button" onClick={() => openDispenserFocus()} className="hub-btn-primary">
                        <Plus className="h-3.5 w-3.5" />
                        <span>生成首条节点配对链接</span>
                      </button>
                    </div>
                  ) : (
                    <span>当前筛选条件下没有匹配的守护主机。</span>
                  )}
                </div>
              ) : (
                <div>
                  {filteredNodes.map((n, idx) => {
                    const boundToken = n.relayTokenId ? tokenById.get(n.relayTokenId) : undefined;
                    const tokenRevoked = boundToken ? Number(boundToken.revokedAtMs) > 0 : false;
                    const needsReissue = !boundToken || tokenRevoked;
                    const isSwbFocused = swbSelection?.type === 'node' && swbSelection.id === n.daemonId;
                    const fpParts = splitFingerprint(n.pubkeyFingerprint || '');

                    return (
                      <div
                        key={n.daemonId}
                        onClick={() =>
                          setSwbSelection((prev) =>
                            prev?.type === 'node' && prev.id === n.daemonId
                              ? null
                              : { type: 'node', id: n.daemonId },
                          )
                        }
                        className="grid grid-cols-1 items-center gap-3 px-4 py-3.5 text-xs md:grid-cols-[minmax(220px,1.5fr)_minmax(175px,1fr)_minmax(130px,0.8fr)_minmax(130px,0.8fr)_minmax(180px,1fr)]"
                        style={{
                          borderTop: idx > 0 ? '1px solid var(--border-subtle)' : 'none',
                          backgroundColor: isSwbFocused
                            ? 'var(--accent-soft)'
                            : needsReissue
                              ? 'color-mix(in srgb, var(--bg-surface) 95%, var(--danger-soft))'
                              : 'transparent',
                          cursor: 'pointer',
                        }}
                      >
                        {/* 列 1：主机名与架构 */}
                        <div className="space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span
                              className={`hub-led ${needsReissue ? 'hub-led-danger' : n.online ? 'hub-led-online' : 'hub-led-muted'}`}
                            />
                            <span className="text-[13.5px] font-bold" style={{ color: 'var(--text-primary)' }}>
                              {n.hostname || n.daemonId}
                            </span>
                            <span className="hub-index-code">{n.osArch || 'unknown'}</span>
                            <span
                              className={`hub-pill ${needsReissue ? 'hub-pill-danger' : n.online ? 'hub-pill-online' : 'hub-pill-muted'}`}
                              style={{ height: '20px', fontSize: '11px' }}
                            >
                              {tokenRevoked ? '令牌已吊销' : !boundToken ? '缺少令牌' : n.online ? '在线' : '离线'}
                            </span>
                          </div>
                          {needsReissue && (
                            <div className="flex items-center gap-1.5 text-[11.5px]" style={{ color: 'var(--danger)' }}>
                              <AlertCircle className="h-3.5 w-3.5 shrink-0" />
                              <span>
                                {tokenRevoked
                                  ? '令牌已吊销，请重新签发配对链接并在宿主机接入'
                                  : '当前节点缺少有效绑定令牌，请重新签发配对链接接入'}
                              </span>
                            </div>
                          )}
                        </div>

                        {/* 列 2：物理双槽拨码指纹铭牌 */}
                        <div onClick={(e) => e.stopPropagation()}>
                          {n.pubkeyFingerprint ? (
                            <button
                              type="button"
                              onClick={() => void copyFingerprint(n.daemonId, n.pubkeyFingerprint)}
                              title="点击复制 8 位双向核对指纹"
                              className={`hub-fp-plaque select-text ${copiedFpId === n.daemonId ? 'is-copied' : ''}`}
                            >
                              {fpParts ? (
                                <>
                                  <span className="hub-fp-slot">{fpParts[0]}</span>
                                  <span style={{ opacity: 0.45 }}>·</span>
                                  <span className="hub-fp-slot">{fpParts[1]}</span>
                                </>
                              ) : (
                                <span className="hub-fp-slot">{n.pubkeyFingerprint}</span>
                              )}
                              {copiedFpId === n.daemonId ? (
                                <Check className="h-3 w-3" />
                              ) : (
                                <Copy className="h-3 w-3 opacity-65" />
                              )}
                            </button>
                          ) : (
                            <span className="mono text-xs" style={{ color: 'var(--text-muted)' }}>
                              待首次握手
                            </span>
                          )}
                        </div>

                        {/* 列 3：长期令牌前缀 */}
                        <div onClick={(e) => e.stopPropagation()}>
                          {boundToken ? (
                            <span
                              className="mono select-text inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[11.5px]"
                              style={{
                                backgroundColor: tokenRevoked ? 'var(--danger-soft)' : 'var(--bg-subtle-alt)',
                                borderColor: tokenRevoked ? 'var(--danger-border)' : 'var(--border-hairline)',
                                color: tokenRevoked ? 'var(--danger)' : 'var(--text-secondary)',
                              }}
                            >
                              <KeyRound className="h-3 w-3 opacity-70" />
                              {tokenRevoked ? '令牌已吊销' : `${boundToken.tokenPrefix}…`}
                            </span>
                          ) : (
                            <span className="hub-pill hub-pill-amber">未绑定</span>
                          )}
                        </div>

                        {/* 列 4：活跃时间 */}
                        <div className="mono text-xs" style={{ color: 'var(--text-muted)' }}>
                          {formatTime(n.lastSeenUnixMs)}
                        </div>

                        {/* 列 5：节点操作 */}
                        <div
                          className="flex flex-wrap items-center justify-start gap-1.5 md:justify-end"
                          onClick={(e) => e.stopPropagation()}
                        >
                          {needsReissue ? (
                            <button
                              type="button"
                              disabled={busyActionKey !== null}
                              onClick={() => void handleReissueForNode(n, 'reissue')}
                              className="hub-btn-secondary"
                              style={{ height: '29px' }}
                            >
                              <Link2 className="h-3.5 w-3.5" />
                              <span>{busyActionKey === `node-reissue:${n.daemonId}` ? '签发中…' : '重新签发链接'}</span>
                            </button>
                          ) : (
                            <>
                              <button
                                type="button"
                                disabled={busyActionKey !== null}
                                onClick={() => void handleReissueForNode(n, 'rotate')}
                                className="hub-btn-ghost"
                                title="生成新配对链接以平滑轮换当前节点令牌"
                              >
                                {busyActionKey === `node-rotate:${n.daemonId}` ? '生成中…' : '轮换链接'}
                              </button>
                              <button
                                type="button"
                                disabled={busyActionKey !== null}
                                onClick={() => void handleRevokeRelayToken(boundToken.tokenId)}
                                className="hub-btn-ghost"
                              >
                                {busyActionKey === `token-revoke:${boundToken.tokenId}` ? '吊销中…' : '吊销'}
                              </button>
                            </>
                          )}
                          <button
                            type="button"
                            disabled={busyActionKey !== null}
                            onClick={() => void handleRemoveNode(n.daemonId)}
                            className="hub-btn-danger-ghost"
                            title="解绑节点并同步吊销其独占令牌"
                          >
                            {busyActionKey === `node-remove:${n.daemonId}` ? '解绑中…' : '解绑'}
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>

            {/* 待首次上线令牌紧凑条 */}
            {unattachedActiveTokens.length > 0 && (
              <section
                className="rounded-xl border px-4 py-3 space-y-2.5"
                style={{ backgroundColor: 'var(--bg-subtle-alt)', borderColor: 'var(--border-hairline)' }}
              >
                <div className="flex items-center gap-2 text-xs font-semibold" style={{ color: 'var(--text-secondary)' }}>
                  <span className="hub-led hub-led-amber" />
                  <span>待首次上线令牌 · {unattachedActiveTokens.length} 枚</span>
                </div>
                <div className="space-y-2">
                  {unattachedActiveTokens.map((t) => (
                    <div
                      key={t.tokenId}
                      className="flex flex-wrap items-center justify-between gap-3 rounded-lg border px-3 py-2 text-xs"
                      style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-hairline)' }}
                    >
                      <div className="flex flex-wrap items-center gap-2.5">
                        <strong className="text-[13px]" style={{ color: 'var(--text-primary)' }}>
                          {t.label}
                        </strong>
                        <code className="mono select-text rounded px-1.5 py-0.5" style={{ background: 'var(--bg-subtle-alt)', color: 'var(--text-secondary)' }}>
                          {t.tokenPrefix}…
                        </code>
                        <span style={{ color: 'var(--text-muted)' }}>
                          兑换于 {formatTime(t.createdAtMs)}，等待宿主机建立首次加密通道
                        </span>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          disabled={busyActionKey !== null}
                          onClick={() => void handleReplaceUnattachedToken(t)}
                          className="hub-btn-secondary"
                          style={{ height: '28px', fontSize: '12px' }}
                        >
                          {busyActionKey === `token-reissue:${t.tokenId}` ? '重签中…' : '作废并重签'}
                        </button>
                        <button
                          type="button"
                          disabled={busyActionKey !== null}
                          onClick={() => void handleRevokeRelayToken(t.tokenId)}
                          className="hub-btn-danger-ghost"
                          style={{ height: '28px', fontSize: '12px' }}
                        >
                          {busyActionKey === `token-revoke:${t.tokenId}` ? '吊销中…' : '吊销'}
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              </section>
            )}
          </div>
        )}

        {/* ============================================================
            视图二：已授权控制端（OAuth2 + PKCE）
            ============================================================ */}
        {tab === 'oauth' && (
          <div className="space-y-4">
            <div>
              <h1 className="text-[20px] font-bold" style={{ color: 'var(--text-primary)' }}>
                已授权控制端
              </h1>
              <p className="mt-1 max-w-[720px] text-[13px]" style={{ color: 'var(--text-muted)' }}>
                已接入节点的宿主机自动持有长期节点令牌，无需重复 OAuth2 登录；仅无本地后台守护的轻薄本、命令行与移动端通过 OAuth2 授权访问中继目录。
              </p>
            </div>

            {/* CLI 快捷授权指令条 */}
            <div
              className="flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-hairline)', boxShadow: 'var(--shadow-card)' }}
            >
              <div className="flex flex-wrap items-center gap-2.5 text-xs">
                <span className="hub-index-code">CLI · PKCE</span>
                <span style={{ color: 'var(--text-secondary)' }}>命令行快捷授权指令</span>
                <code
                  className="mono select-text inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[12.5px] font-semibold"
                  style={{
                    backgroundColor: 'var(--bg-subtle-alt)',
                    borderColor: 'var(--border-hairline)',
                    color: 'var(--lapis)',
                  }}
                >
                  <Terminal className="h-3.5 w-3.5 opacity-75" />
                  verdor-cli hub login --oauth
                </code>
              </div>
              <button
                type="button"
                onClick={() => void copyText('verdor-cli hub login --oauth', 'cli', '已复制命令行 OAuth2 授权指令')}
                className="hub-btn-secondary"
              >
                {copiedKey === 'cli' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                <span>{copiedKey === 'cli' ? '已复制指令' : '复制指令'}</span>
              </button>
            </div>

            {/* OAuth2 授权目录 */}
            <section
              className="overflow-hidden rounded-xl border"
              style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-hairline)', boxShadow: 'var(--shadow-card)' }}
            >
              <div
                className="flex flex-wrap items-center justify-between gap-3 px-4 py-3.5"
                style={{ borderBottom: '1px solid var(--border-hairline)' }}
              >
                <div className="flex flex-wrap items-center gap-2.5">
                  <h2 className="text-[15px] font-bold">OAuth2 + PKCE 授权目录</h2>
                  <span className="hub-pill hub-pill-muted mono">
                    {activeOAuthGrants.length} 台生效中 · {oauthGrants.length - activeOAuthGrants.length} 台已吊销
                  </span>
                </div>

                <div
                  className="inline-flex items-center gap-1 rounded-lg border p-0.5"
                  style={{ backgroundColor: 'var(--bg-subtle)', borderColor: 'var(--border-hairline)' }}
                >
                  {(
                    [
                      { id: 'all', label: `全部 (${oauthGrants.length})` },
                      { id: 'active', label: '生效中' },
                      { id: 'revoked', label: '已吊销' },
                    ] as const
                  ).map((f) => (
                    <button
                      key={f.id}
                      type="button"
                      onClick={() => setClientFilter(f.id)}
                      className="rounded-md px-2.5 py-1 text-xs font-medium cursor-pointer"
                      style={{
                        backgroundColor: clientFilter === f.id ? 'var(--bg-surface)' : 'transparent',
                        color: clientFilter === f.id ? 'var(--text-primary)' : 'var(--text-muted)',
                        boxShadow: clientFilter === f.id ? '0 1px 2px rgba(30,29,26,0.06)' : 'none',
                      }}
                    >
                      {f.label}
                    </button>
                  ))}
                </div>
              </div>

              <div
                className="hidden grid-cols-[minmax(200px,1.4fr)_minmax(160px,1fr)_100px_minmax(170px,1fr)_110px] gap-3 px-4 py-2.5 text-[11.5px] font-medium md:grid"
                style={{ backgroundColor: 'var(--bg-subtle-alt)', color: 'var(--text-muted)', borderBottom: '1px solid var(--border-subtle)' }}
              >
                <span>控制端设备</span>
                <span>客户端应用与平台</span>
                <span>状态</span>
                <span>授权与活跃时间</span>
                <span className="text-right">操作</span>
              </div>

              {filteredGrants.length === 0 ? (
                <div className="px-6 py-10 text-center text-xs" style={{ color: 'var(--text-muted)' }}>
                  暂无符合条件的 OAuth2 控制端授权记录。
                </div>
              ) : (
                <div>
                  {filteredGrants.map((g, idx) => {
                    const revoked = Number(g.revokedAtMs) > 0;
                    return (
                      <div
                        key={g.grantId}
                        className="grid grid-cols-1 items-center gap-3 px-4 py-3.5 text-xs md:grid-cols-[minmax(200px,1.4fr)_minmax(160px,1fr)_100px_minmax(170px,1fr)_110px]"
                        style={{
                          borderTop: idx > 0 ? '1px solid var(--border-subtle)' : 'none',
                          opacity: revoked ? 0.65 : 1,
                        }}
                      >
                        <div className="flex items-start gap-2.5">
                          <span className={`hub-led mt-1.5 ${revoked ? 'hub-led-muted' : 'hub-led-online'}`} />
                          <div>
                            <div className="text-[13.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                              {g.deviceName || '未命名控制端'}
                            </div>
                            <div style={{ color: 'var(--text-muted)' }}>
                              {revoked ? `吊销于 ${formatTime(g.revokedAtMs)}` : `授权于 ${formatTime(g.createdAtMs)}`}
                            </div>
                          </div>
                        </div>

                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-medium" style={{ color: 'var(--text-primary)' }}>
                            {formatOAuthClientLabel(g.clientId)}
                          </span>
                          <span className="hub-index-code">{g.platform || '未知平台'}</span>
                        </div>

                        <div>
                          <span className={`hub-pill ${revoked ? 'hub-pill-muted' : 'hub-pill-online'}`}>
                            {revoked ? '已吊销' : '生效中'}
                          </span>
                        </div>

                        <div style={{ color: 'var(--text-muted)' }}>
                          {revoked ? '已停止访问' : `最近使用：${formatTime(g.lastUsedAtMs)}`}
                        </div>

                        <div className="flex justify-start md:justify-end">
                          {revoked ? (
                            <span style={{ color: 'var(--text-muted)' }}>已失效</span>
                          ) : (
                            <button
                              type="button"
                              disabled={busyActionKey !== null}
                              onClick={() => void handleRevokeOAuthGrant(g.grantId)}
                              className="hub-btn-danger-ghost"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                              <span>{busyActionKey === `oauth-revoke:${g.grantId}` ? '吊销中…' : '吊销授权'}</span>
                            </button>
                          )}
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </section>

            {/* 底部 3 步 PKCE 授权机制说明卡 */}
            <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
              {[
                {
                  title: '01 · 浏览器拉起授权',
                  code: 'OAUTH2',
                  desc: '纯控制端桌面应用、终端或移动端自动唤起本实例授权页，并要求完成主账号强制二步验证。',
                },
                {
                  title: '02 · PKCE S256 一次性换票',
                  code: '120S TTL',
                  desc: '授权码 120 秒内一次性核销，严格校验回环回调地址与 S256 摘要，杜绝跨站劫持。',
                },
                {
                  title: '03 · 最小权限与毫秒吊销',
                  code: 'SCOPE: RELAY',
                  desc: '控制端凭据仅限读取在线节点与建立端到端加密中继；在上方点击「吊销授权」即刻阻断。',
                },
              ].map((card) => (
                <div
                  key={card.code}
                  className="rounded-xl border px-4 py-3.5"
                  style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-hairline)' }}
                >
                  <div className="mb-1.5 flex items-center justify-between gap-2">
                    <span className="text-[13px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                      {card.title}
                    </span>
                    <span className="hub-index-code">{card.code}</span>
                  </div>
                  <p className="text-xs leading-relaxed" style={{ color: 'var(--text-muted)' }}>
                    {card.desc}
                  </p>
                </div>
              ))}
            </div>
          </div>
        )}

        {/* ============================================================
            视图三：账号与安全保险库（Passkey / TOTP / 10 格恢复码 / 改密）
            ============================================================ */}
        {tab === 'security' && mfaStatus && (
          <div className="space-y-4">
            <div className="flex flex-wrap items-end justify-between gap-3">
              <div>
                <h1 className="text-[20px] font-bold" style={{ color: 'var(--text-primary)' }}>
                  账号与安全保险库
                </h1>
                <p className="mt-1 text-[13px]" style={{ color: 'var(--text-muted)' }}>
                  当前主账号 <span className="mono font-medium">{user.username}</span>{' '}
                  {policy.registrationMode === 'REGISTRATION_MODE_CLOSED_SINGLE_OWNER'
                    ? '运行于单主账号受控模式，所有网页控制台登录与新控制端授权均受二步验证保护。'
                    : '可在此统一管理生物识别通行密钥、验证器应用、一次性恢复码与登录密码。'}
                </p>
              </div>
              <span className="hub-pill hub-pill-online" style={{ height: '28px', padding: '0 12px' }}>
                <span className="hub-led hub-led-online" />
                <span>{mfaStatus.mfaPolicy === 'MFA_POLICY_REQUIRED' ? '安全态势完整' : '可选二步验证'}</span>
              </span>
            </div>

            {/* 4 格硬件刻度安全态势栏 */}
            <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
              <div
                className="rounded-xl border px-4 py-3"
                style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-hairline)' }}
              >
                <div className="mb-1.5 flex items-center justify-between text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
                  <span>强制二步验证</span>
                  <span className="mono">MFA-REQ</span>
                </div>
                <div className="flex items-center gap-2 text-[15px] font-bold">
                  <span
                    className={`hub-led ${mfaStatus.mfaPolicy === 'MFA_POLICY_REQUIRED' ? 'hub-led-online' : 'hub-led-amber'}`}
                  />
                  <span>{mfaStatus.mfaPolicy === 'MFA_POLICY_REQUIRED' ? '已开启' : '可选'}</span>
                </div>
              </div>

              <div
                className="rounded-xl border px-4 py-3"
                style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-hairline)' }}
              >
                <div className="mb-1.5 flex items-center justify-between text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
                  <span>生物识别通行密钥</span>
                  <span className="mono">PASSKEY</span>
                </div>
                <div className="flex items-baseline gap-1.5 text-[15px] font-bold">
                  <span className="mono">{mfaStatus.passkeys?.length ?? 0}</span>
                  <span className="text-xs font-normal" style={{ color: 'var(--text-muted)' }}>
                    把已绑定
                  </span>
                </div>
              </div>

              <div
                className="rounded-xl border px-4 py-3"
                style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-hairline)' }}
              >
                <div className="mb-1.5 flex items-center justify-between text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
                  <span>验证器应用</span>
                  <span className="mono">TOTP</span>
                </div>
                <div className="flex items-center gap-2 text-[15px] font-bold">
                  <span className={`hub-led ${mfaStatus.totpEnabled ? 'hub-led-online' : 'hub-led-muted'}`} />
                  <span>{mfaStatus.totpEnabled ? '已启用' : '未绑定'}</span>
                </div>
              </div>

              <div
                className="rounded-xl border px-4 py-3"
                style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-hairline)' }}
              >
                <div className="mb-1.5 flex items-center justify-between text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
                  <span>一次性备用恢复码</span>
                  <span className="mono">BACKUP</span>
                </div>
                <div className="flex items-baseline gap-1.5 text-[15px] font-bold">
                  <span className="mono">{recoveryRemaining} / 10</span>
                  <span className="text-xs font-normal" style={{ color: 'var(--text-muted)' }}>
                    组可用
                  </span>
                </div>
              </div>
            </div>

            {/* 2x2 安全保险库网格 */}
            <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
              {/* 左栏：Passkey + TOTP */}
              <div className="flex flex-col gap-4">
                <section
                  className="rounded-xl border p-5 space-y-4"
                  style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-hairline)', boxShadow: 'var(--shadow-card)' }}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <h2 className="flex items-center gap-2 text-[15px] font-bold">
                        <Fingerprint className="h-4 w-4" style={{ color: 'var(--accent)' }} />
                        <span>生物识别通行密钥（Passkey）</span>
                      </h2>
                      <p className="mt-1 text-xs" style={{ color: 'var(--text-muted)' }}>
                        通过本机生物识别或硬件安全钥匙实现防钓鱼二步验证登录。
                      </p>
                    </div>
                  </div>

                  {passkeyReady ? (
                    <>
                      <div className="flex flex-wrap gap-2">
                        <input
                          type="text"
                          value={passkeyLabel}
                          onChange={(e) => setPasskeyLabel(e.target.value)}
                          placeholder="新设备名称（如 MacBook Touch ID）"
                          className="hub-input flex-1"
                          style={{ minWidth: '180px', height: '34px', fontSize: '12.5px' }}
                        />
                        <button
                          type="button"
                          disabled={busyActionKey !== null}
                          onClick={() => void handleAddPasskey()}
                          className="hub-btn-secondary"
                          style={{ height: '34px' }}
                        >
                          <Plus className="h-3.5 w-3.5" />
                          <span>{busyActionKey === 'passkey:add' ? '添加中…' : '新增通行密钥'}</span>
                        </button>
                      </div>

                      <div className="space-y-2">
                        {(mfaStatus.passkeys ?? []).length === 0 ? (
                          <div
                            className="rounded-lg border border-dashed px-3 py-4 text-center text-xs"
                            style={{ borderColor: 'var(--border-hairline)', color: 'var(--text-muted)' }}
                          >
                            尚未绑定通行密钥
                          </div>
                        ) : (
                          (mfaStatus.passkeys ?? []).map((pk) => (
                            <div
                              key={pk.passkeyId}
                              className="flex items-center justify-between gap-3 rounded-lg border px-3.5 py-2.5 text-xs"
                              style={{ backgroundColor: 'var(--bg-subtle-alt)', borderColor: 'var(--border-hairline)' }}
                            >
                              <div>
                                <div className="text-[13px] font-semibold" style={{ color: 'var(--text-primary)' }}>
                                  {pk.label}
                                </div>
                                <div style={{ color: 'var(--text-muted)' }}>
                                  绑定于 {formatTime(pk.createdAtMs)}
                                  {Number(pk.lastUsedAtMs) > 0 ? ` · 最近使用 ${formatTime(pk.lastUsedAtMs)}` : ''}
                                </div>
                              </div>
                              <button
                                type="button"
                                disabled={busyActionKey !== null}
                                onClick={() => void handleDeletePasskey(pk.passkeyId)}
                                className="hub-btn-danger-ghost"
                                style={{ height: '28px' }}
                              >
                                移除
                              </button>
                            </div>
                          ))
                        )}
                      </div>
                    </>
                  ) : (
                    <div
                      className="rounded-lg border px-3.5 py-3 text-xs"
                      style={{ backgroundColor: 'var(--bg-subtle-alt)', borderColor: 'var(--border-hairline)', color: 'var(--text-muted)' }}
                    >
                      当前实例未启用 WebAuthn Passkey 或浏览器不支持通行密钥，请使用验证器应用完成二步验证。
                    </div>
                  )}
                </section>

                <section
                  className="flex flex-1 flex-col justify-between rounded-xl border p-5 space-y-4"
                  style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-hairline)', boxShadow: 'var(--shadow-card)' }}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <h2 className="text-[15px] font-bold">验证器应用（TOTP）</h2>
                      <p className="mt-1 text-xs" style={{ color: 'var(--text-muted)' }}>
                        使用 1Password、Authy 或系统密码应用生成 6 位动态验证码。
                      </p>
                    </div>
                    <span className={`hub-pill ${mfaStatus.totpEnabled ? 'hub-pill-online' : 'hub-pill-muted'}`}>
                      {mfaStatus.totpEnabled ? '已启用' : '未绑定'}
                    </span>
                  </div>

                  {mfaStatus.totpEnabled ? (
                    <div
                      className="rounded-lg border px-3.5 py-3"
                      style={{ backgroundColor: 'var(--bg-subtle-alt)', borderColor: 'var(--border-hairline)' }}
                    >
                      <div className="mb-2 flex items-center justify-between text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
                        <span className="mono">SHA-1 · 6 DIGITS · 30S STEP</span>
                        <span className="mono font-semibold" style={{ color: 'var(--accent)' }}>
                          已同步校验
                        </span>
                      </div>
                      <div className="h-1 overflow-hidden rounded-full" style={{ backgroundColor: 'var(--border-subtle)' }}>
                        <div className="h-full w-2/3 rounded-full" style={{ backgroundColor: 'var(--accent)' }} />
                      </div>
                    </div>
                  ) : !totpSetup ? (
                    <div>
                      <button
                        type="button"
                        onClick={() =>
                          void runBusyAction('totp:begin', '发起验证器绑定失败', async () => {
                            setTotpSetup(await hubApi.beginTotpEnroll());
                          })
                        }
                        className="hub-btn-secondary"
                      >
                        绑定验证器应用（TOTP）
                      </button>
                    </div>
                  ) : (
                    <form
                      onSubmit={(e) => {
                        e.preventDefault();
                        void runBusyAction('totp:confirm', '确认验证器绑定失败', async () => {
                          const res = await hubApi.confirmTotpEnroll(totpCode.trim());
                          setTotpSetup(null);
                          setTotpCode('');
                          if (res.recoveryCodes?.length) setNewRecoveryCodes(res.recoveryCodes);
                          setMfaStatus(await hubApi.getMfaStatus());
                          pushToast('已启用验证器应用（TOTP）');
                        });
                      }}
                      className="flex flex-wrap items-center gap-4 rounded-xl border p-4"
                      style={{ backgroundColor: 'var(--bg-subtle-alt)', borderColor: 'var(--border-hairline)' }}
                    >
                      <QrMatrixSvg value={totpSetup.otpauthUri} size={128} />
                      <div className="min-w-[200px] flex-1 space-y-2">
                        <div className="text-xs font-semibold">扫描二维码并输入 6 位动态码确认</div>
                        <code className="mono select-text block text-xs" style={{ color: 'var(--lapis)' }}>
                          {totpSetup.secretBase32}
                        </code>
                        <div className="flex gap-2">
                          <input
                            type="text"
                            required
                            maxLength={6}
                            value={totpCode}
                            onChange={(e) => setTotpCode(e.target.value)}
                            placeholder="000000"
                            className="hub-input mono"
                            style={{ height: '32px' }}
                          />
                          <button type="submit" className="hub-btn-primary" style={{ height: '32px' }}>
                            确认
                          </button>
                        </div>
                      </div>
                    </form>
                  )}

                  <div
                    className="flex items-center justify-between pt-3 text-xs"
                    style={{ borderTop: '1px solid var(--border-subtle)', color: 'var(--text-muted)' }}
                  >
                    <span>标准 30 秒动态步长 · 可作为登录与重签恢复码验证因子</span>
                  </div>
                </section>
              </div>

              {/* 右栏：10 格物理恢复码 + 修改登录密码 */}
              <div className="flex flex-col gap-4">
                <section
                  className="rounded-xl border p-5 space-y-4"
                  style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-hairline)', boxShadow: 'var(--shadow-card)' }}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <h2 className="text-[15px] font-bold">一次性备用恢复码</h2>
                      <p className="mt-1 text-xs" style={{ color: 'var(--text-muted)' }}>
                        当通行密钥与验证器暂时不可用时应急解锁，每组仅可使用一次。
                      </p>
                    </div>
                    <span className="mono text-xs font-semibold" style={{ color: 'var(--accent)' }}>
                      剩余 {recoveryRemaining} / 10 组
                    </span>
                  </div>

                  {/* 10 格物理刻度槽 */}
                  <div className="hub-recovery-slots" aria-label={`剩余 ${recoveryRemaining} 组恢复码`}>
                    {Array.from({ length: 10 }, (_, idx) => (
                      <span
                        key={idx}
                        className={`hub-recovery-slot ${idx < recoveryRemaining ? 'is-filled' : ''}`}
                      />
                    ))}
                  </div>

                  <form onSubmit={handleRegenerateCodes} className="space-y-3">
                    <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                      <label className="block space-y-1">
                        <span className="block text-xs font-medium" style={{ color: 'var(--text-secondary)' }}>
                          当前登录密码
                        </span>
                        <input
                          type="password"
                          required
                          value={secPassword}
                          onChange={(e) => setSecPassword(e.target.value)}
                          placeholder="输入当前密码"
                          className="hub-input"
                          style={{ height: '34px', fontSize: '12.5px' }}
                        />
                      </label>
                      {mfaStatus.totpEnabled && (
                        <label className="block space-y-1">
                          <span className="block text-xs font-medium" style={{ color: 'var(--text-secondary)' }}>
                            6 位动态码
                          </span>
                          <input
                            type="text"
                            required
                            maxLength={6}
                            value={secOtp}
                            onChange={(e) => setSecOtp(e.target.value)}
                            placeholder="000000"
                            className="hub-input mono"
                            style={{ height: '34px', fontSize: '12.5px' }}
                          />
                        </label>
                      )}
                    </div>
                    <button
                      type="submit"
                      disabled={busyActionKey !== null}
                      className="hub-btn-secondary"
                    >
                      {busyActionKey === 'recovery:regen' ? '正在签发…' : '重新签发 10 组并覆盖旧码'}
                    </button>
                  </form>

                  {newRecoveryCodes && (
                    <div
                      className="space-y-2.5 rounded-xl border p-3.5"
                      style={{ backgroundColor: 'var(--accent-soft)', borderColor: 'var(--accent-border)' }}
                    >
                      <div className="flex items-center justify-between gap-2 text-xs">
                        <span className="font-semibold" style={{ color: 'var(--accent)' }}>
                          已签发 10 组新恢复码（仅展示此一次，请妥善保存）
                        </span>
                        <button
                          type="button"
                          onClick={() =>
                            void copyText(newRecoveryCodes.join('\n'), 'recovery', '已复制全部 10 组恢复码')
                          }
                          className="hub-btn-ghost"
                          style={{ height: '24px', fontSize: '11.5px' }}
                        >
                          {copiedKey === 'recovery' ? '已复制' : '全部复制'}
                        </button>
                      </div>
                      <div className="select-text grid grid-cols-2 gap-1.5 mono text-xs">
                        {newRecoveryCodes.map((c) => (
                          <code
                            key={c}
                            className="rounded border px-2 py-1 text-center font-semibold"
                            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-hairline)' }}
                          >
                            {c}
                          </code>
                        ))}
                      </div>
                    </div>
                  )}
                </section>

                <section
                  className="flex flex-1 flex-col justify-between rounded-xl border p-5 space-y-4"
                  style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-hairline)', boxShadow: 'var(--shadow-card)' }}
                >
                  <div>
                    <h2 className="text-[15px] font-bold">修改登录密码</h2>
                    <p className="mt-1 text-xs" style={{ color: 'var(--text-muted)' }}>
                      新密码至少 8 位；修改成功后，其余历史网页会话将自动失效。
                    </p>
                  </div>

                  <form onSubmit={handleChangePassword} className="space-y-4">
                    <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                      <label className="block space-y-1">
                        <span className="block text-xs font-medium" style={{ color: 'var(--text-secondary)' }}>
                          当前密码
                        </span>
                        <input
                          type="password"
                          required
                          value={curPw}
                          onChange={(e) => setCurPw(e.target.value)}
                          placeholder="输入当前密码"
                          className="hub-input"
                          style={{ height: '34px', fontSize: '12.5px' }}
                        />
                      </label>
                      <label className="block space-y-1">
                        <span className="block text-xs font-medium" style={{ color: 'var(--text-secondary)' }}>
                          新密码（至少 8 位）
                        </span>
                        <input
                          type="password"
                          required
                          minLength={8}
                          value={nextPw}
                          onChange={(e) => setNextPw(e.target.value)}
                          placeholder="设置新密码"
                          className="hub-input"
                          style={{ height: '34px', fontSize: '12.5px' }}
                        />
                      </label>
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs" style={{ color: 'var(--text-muted)' }}>
                        不会影响已配对守护主机的加密中继
                      </span>
                      <button type="submit" disabled={busyActionKey !== null} className="hub-btn-primary">
                        {busyActionKey === 'password:change' ? '更新中…' : '更新密码'}
                      </button>
                    </div>
                  </form>
                </section>
              </div>
            </div>
          </div>
        )}
      </main>

      {/* 轻量纸墨 Toast 区域 */}
      <div className="hub-toast-region" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className="hub-toast">
            <span className={`hub-led ${t.tone === 'danger' ? 'hub-led-danger' : 'hub-led-online'}`} />
            <span>{t.message}</span>
          </div>
        ))}
      </div>
    </div>
  );
};
