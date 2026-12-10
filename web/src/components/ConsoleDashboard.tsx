import React from 'react';
import {
  Check,
  Copy,
  Fingerprint,
  KeyRound,
  Laptop,
  Link2,
  LogOut,
  Plus,
  RefreshCw,
  Server,
  Shield,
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
import { QrMatrixSvg } from './QrMatrixSvg';

// ==============================
// 私有类型与展示格式化助手
// ==============================

interface ConsoleDashboardProps {
  policy: ServerPolicy; // 实例策略摘要（含 Passkey RP 配置开关）
  user: UserProfile;    // 当前已登录账号信息
  onLogout: () => void; // 退出登录并清理本地令牌回调
}

type TabKey = 'nodes' | 'oauth' | 'security';

interface FreshPairingContext {
  label: string;                  // 目标节点备注名
  mode: 'create' | 'reissue' | 'rotate'; // 生成模式：新建 / 重签 / 轮换
  revokedOldTokenPrefix?: string; // 若先吊销了孤立旧令牌则记录其脱敏前缀
}

function formatTime(msRaw: string | number): string {
  const n = Number(msRaw || 0);
  if (!n) return '—';
  return new Date(n).toLocaleString('zh-CN', { hour12: false });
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

// ==============================
// 导出 Hub 管理控制台三页签组件
// ==============================

/**
 * VerdorHub 主管理控制台，提供「节点与接入」「已授权控制端 (OAuth2)」与「账号与二步验证」三页签治理。
 *
 * @remarks
 * 依据 `design/0004` 与 `design/0033` 约束：
 * - `nodes`：签发一次性 `https://<hub-host>#vhubn_...` 临时配对链接（兑换为唯一长期 `vhub_` 令牌）、
 *   展示融合在线节点与 8 位短指纹 `XXXX-XXXX`、支持平滑轮换/解绑与令牌即时吊销；
 * - `oauth`：管理经 OAuth2 PKCE 授权的纯控制端/移动端设备会话并支持一键吊销；
 * - `security`：管理 TOTP、Passkey、10 组一次性恢复码重置与账号改密。
 */
export const ConsoleDashboard: React.FC<ConsoleDashboardProps> = ({ policy, user, onLogout }) => {
  const [tab, setTab] = React.useState<TabKey>('nodes');
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState('');

  // Daemon 节点临时配对链接 & 长期 vhub_ 节点令牌 & 节点目录
  const [pairLabel, setPairLabel] = React.useState('');
  const [pairTTL, setPairTTL] = React.useState(600);
  const [freshPairingCode, setFreshPairingCode] = React.useState<string>('');
  const [freshPairingContext, setFreshPairingContext] = React.useState<FreshPairingContext | null>(null);
  const [copiedKey, setCopiedKey] = React.useState<'link' | 'code' | null>(null);
  const [busyActionKey, setBusyActionKey] = React.useState<string | null>(null);
  const [daemonPairingLinks, setDaemonPairingLinks] = React.useState<DaemonPairingLinkInfo[]>([]);
  const [nodes, setNodes] = React.useState<NodeInfo[]>([]);
  const [relayTokens, setRelayTokens] = React.useState<RelayTokenInfo[]>([]);
  const pairingBannerRef = React.useRef<HTMLDivElement | null>(null);
  const scrollBannerPendingRef = React.useRef(false);

  // 纯控制端 / 移动端 OAuth2 授权记录
  const [oauthGrants, setOAuthGrants] = React.useState<OAuthGrantInfo[]>([]);

  // Security / MFA
  const [mfaStatus, setMfaStatus] = React.useState<MfaStatus | null>(null);
  const [totpSetup, setTotpSetup] = React.useState<TotpEnrollment | null>(null);
  const [totpCode, setTotpCode] = React.useState('');
  const [passkeyLabel, setPasskeyLabel] = React.useState('');
  const [secPassword, setSecPassword] = React.useState('');
  const [secOtp, setSecOtp] = React.useState('');
  const [newRecoveryCodes, setNewRecoveryCodes] = React.useState<string[] | null>(null);
  const [curPw, setCurPw] = React.useState('');
  const [nextPw, setNextPw] = React.useState('');
  const [secMessage, setSecMessage] = React.useState('');

  const passkeyReady = policy.passkeyEnabled && isPasskeySupported();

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

  const copyText = async (val: string, kind: 'link' | 'code') => {
    try {
      await navigator.clipboard.writeText(val);
      setCopiedKey(kind);
      setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      // Ignore clipboard failure.
    }
  };

  const fullPairingUrl = freshPairingCode ? `${window.location.origin}#${freshPairingCode}` : '';

  React.useEffect(() => {
    if (!fullPairingUrl || !scrollBannerPendingRef.current) return;
    scrollBannerPendingRef.current = false;
    pairingBannerRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' });
  }, [fullPairingUrl, freshPairingContext]);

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
      setError(err instanceof Error ? err.message : fallbackErrMsg);
    } finally {
      setBusyActionKey(null);
    }
  };

  const issueFreshPairingLink = async (
    label: string,
    mode: FreshPairingContext['mode'],
    opts?: { revokeTokenId?: string; revokedOldTokenPrefix?: string; shouldScroll?: boolean },
  ) => {
    const targetLabel = label.trim() || '新主机节点';
    if (opts?.revokeTokenId) {
      await hubApi.revokeRelayToken(opts.revokeTokenId);
    }
    try {
      const res = await hubApi.createDaemonPairingLink(targetLabel, pairTTL);
      if (opts?.shouldScroll) {
        scrollBannerPendingRef.current = true;
      }
      setCopiedKey(null);
      setFreshPairingCode(res.plaintextCode);
      setFreshPairingContext({
        label: targetLabel,
        mode,
        revokedOldTokenPrefix: opts?.revokedOldTokenPrefix,
      });
    } finally {
      await refreshNodesAndTokens();
    }
  };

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
    });
  };

  const handleRevokeOAuthGrant = async (grantId: string) => {
    setError('');
    try {
      await hubApi.revokeOAuthGrant(grantId);
      const grantsRes = await hubApi.listOAuthGrants();
      setOAuthGrants(grantsRes.grants ?? []);
    } catch (err) {
      setError(err instanceof Error ? err.message : '吊销 OAuth2 控制端授权失败');
    }
  };

  const handleRevokeRelayToken = async (tokenId: string) => {
    await runBusyAction(`token-revoke:${tokenId}`, '吊销令牌失败', async () => {
      await hubApi.revokeRelayToken(tokenId);
      await refreshNodesAndTokens();
    });
  };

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

  const handleRemoveNode = async (daemonId: string) => {
    await runBusyAction(`node-remove:${daemonId}`, '解绑节点失败', async () => {
      await hubApi.removeMyNode(daemonId);
      await refreshNodesAndTokens();
    });
  };

  const handleReissueForNode = async (node: NodeInfo, mode: 'reissue' | 'rotate') => {
    await runBusyAction(`node-${mode}:${node.daemonId}`, '签发节点配对链接失败', async () => {
      await issueFreshPairingLink(node.hostname || node.daemonId, mode, { shouldScroll: true });
    });
  };

  const handleReplaceUnattachedToken = async (tok: RelayTokenInfo) => {
    await runBusyAction(`token-reissue:${tok.tokenId}`, '作废旧令牌并重签配对链接失败', async () => {
      await issueFreshPairingLink(tok.label, 'reissue', {
        revokeTokenId: tok.tokenId,
        revokedOldTokenPrefix: tok.tokenPrefix,
        shouldScroll: true,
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
          shouldScroll: true,
        });
        return;
      }
      const mode: FreshPairingContext['mode'] =
        link.issuedTokenId && attachedActiveTokenIds.has(link.issuedTokenId) ? 'rotate' : 'reissue';
      await issueFreshPairingLink(link.label, mode, { shouldScroll: true });
    });
  };

  const handleAddPasskey = async () => {
    setError('');
    setSecMessage('');
    try {
      const ch = await hubApi.beginPasskeyRegister(passkeyLabel.trim() || '新通行密钥');
      const credJson = await runPasskeyRegistration(ch.optionsJson);
      await hubApi.finishPasskeyRegister(ch.challengeId, passkeyLabel.trim() || '新通行密钥', credJson);
      setPasskeyLabel('');
      setMfaStatus(await hubApi.getMfaStatus());
      setSecMessage('已添加新的生物识别通行密钥');
    } catch (err) {
      setError(err instanceof Error ? err.message : '绑定通行密钥失败');
    }
  };

  const handleDeletePasskey = async (id: string) => {
    setError('');
    setSecMessage('');
    try {
      await hubApi.deletePasskey(id);
      setMfaStatus(await hubApi.getMfaStatus());
      setSecMessage('已移除指定通行密钥');
    } catch (err) {
      setError(err instanceof Error ? err.message : '移除通行密钥失败');
    }
  };

  const handleRegenerateCodes = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSecMessage('');
    try {
      const res = await hubApi.regenerateRecoveryCodes(secPassword, secOtp.trim());
      setNewRecoveryCodes(res.recoveryCodes);
      setSecPassword('');
      setSecOtp('');
      setMfaStatus(await hubApi.getMfaStatus());
    } catch (err) {
      setError(err instanceof Error ? err.message : '重新签发恢复码失败');
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setSecMessage('');
    try {
      await hubApi.changePassword(curPw, nextPw);
      setCurPw('');
      setNextPw('');
      setSecMessage('登录密码已更新，其余历史网页会话已自动失效');
    } catch (err) {
      setError(err instanceof Error ? err.message : '修改密码失败');
    }
  };

  return (
    <div className="space-y-6">
      {/* 顶部栏 */}
      <div
        className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border px-5 py-3.5"
        style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
      >
        <div className="flex flex-wrap items-center gap-2">
          {([
            { id: 'nodes', label: `节点与接入 (${nodes.filter((n) => n.online).length}/${nodes.length})`, icon: Server },
            { id: 'oauth', label: `已授权控制端 (OAuth2) (${oauthGrants.filter((g) => !Number(g.revokedAtMs)).length})`, icon: Laptop },
            { id: 'security', label: '账号与二步验证', icon: Shield },
          ] as const).map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className="inline-flex items-center gap-1.5 rounded-xl px-3.5 py-2 text-xs font-medium cursor-pointer"
                style={{
                  backgroundColor: active ? 'var(--accent-soft)' : 'transparent',
                  color: active ? 'var(--accent)' : 'var(--text-muted)',
                }}
              >
                <Icon className="h-3.5 w-3.5" />
                {item.label}
              </button>
            );
          })}
        </div>

        <div className="flex items-center gap-3 text-xs">
          <span style={{ color: 'var(--text-muted)' }}>
            当前账号：<strong style={{ color: 'var(--text)' }}>{user.username}</strong>
          </span>
          <button
            type="button"
            onClick={() => void refreshAll()}
            className="inline-flex items-center gap-1 rounded-lg border px-2.5 py-1.5 cursor-pointer"
            style={{ borderColor: 'var(--border)' }}
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            刷新
          </button>
          <button
            type="button"
            onClick={onLogout}
            className="inline-flex items-center gap-1 rounded-lg border px-2.5 py-1.5 cursor-pointer"
            style={{ borderColor: 'var(--border)', color: 'var(--danger)' }}
          >
            <LogOut className="h-3.5 w-3.5" />
            退出
          </button>
        </div>
      </div>

      {error && (
        <div
          className="rounded-xl px-4 py-3 text-xs"
          style={{ backgroundColor: 'var(--danger-soft)', color: 'var(--danger)' }}
        >
          {error}
        </div>
      )}

      {/* Tab 1: 节点与接入（Daemon 临时链接兑换唯一长期 vhub_ + 节点目录 + 令牌吊销） */}
      {tab === 'nodes' && (
        <div className="space-y-6">
          <section
            className="rounded-2xl border p-5 space-y-4"
            style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
          >
            <div>
              <h3 className="text-base font-semibold">生成守护节点一次性配对链接</h3>
              <p className="mt-1 text-xs" style={{ color: 'var(--text-muted)' }}>
                复制下方生成的 <code>https://...#vhubn_...</code> 链接粘贴至宿主机 <strong>幽篁桌面端</strong> 或{' '}
                <code>verdor-cli hub pair</code>。兑换后 Hub 为该主机签发唯一长期 <code>vhub_</code>{' '}
                节点令牌——同时让该台宿主机上的桌面端直接具备远程控制能力，无需重复 OAuth2 登录。
              </p>
            </div>

            <form onSubmit={handleCreatePairing} className="flex flex-wrap items-end gap-3">
              <label className="min-w-[200px] flex-1 space-y-1">
                <span className="text-xs" style={{ color: 'var(--text-muted)' }}>
                  主机节点备注（选填）
                </span>
                <input
                  type="text"
                  value={pairLabel}
                  onChange={(e) => setPairLabel(e.target.value)}
                  placeholder="例如：家里 Mac Studio"
                  className="w-full rounded-xl border px-3 py-2 text-sm outline-none"
                  style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
                />
              </label>

              <label className="space-y-1">
                <span className="block text-xs" style={{ color: 'var(--text-muted)' }}>
                  链接有效期
                </span>
                <select
                  value={pairTTL}
                  onChange={(e) => setPairTTL(Number(e.target.value))}
                  className="rounded-xl border px-3 py-2 text-sm outline-none"
                  style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)', color: 'var(--text)' }}
                >
                  <option value={300}>5 分钟</option>
                  <option value={600}>10 分钟（推荐）</option>
                  <option value={1800}>30 分钟</option>
                  <option value={3600}>1 小时</option>
                </select>
              </label>

              <button
                type="submit"
                disabled={busyActionKey !== null}
                className="inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-sm font-medium text-white cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                style={{ backgroundColor: 'var(--accent)' }}
              >
                <Plus className="h-4 w-4" />
                {busyActionKey === 'pairing:create' ? '生成中…' : '生成节点配对链接'}
              </button>
            </form>

            {fullPairingUrl && (
              <div
                ref={pairingBannerRef}
                className="space-y-2 rounded-xl border p-4"
                style={{ backgroundColor: 'var(--accent-soft)', borderColor: 'var(--accent)' }}
              >
                <div className="space-y-1 text-xs">
                  <div className="font-medium">
                    {freshPairingContext?.mode === 'rotate'
                      ? `已为节点「${freshPairingContext.label}」生成轮换配对链接（仅展示这一次，兑换后立即失效）`
                      : freshPairingContext?.mode === 'reissue' && freshPairingContext.revokedOldTokenPrefix
                        ? `已作废原未上线孤立令牌 ${freshPairingContext.revokedOldTokenPrefix}… 并为「${freshPairingContext.label}」生成新配对链接`
                        : freshPairingContext?.mode === 'reissue'
                          ? `已为节点「${freshPairingContext.label}」重新签发配对链接（仅展示这一次，兑换后立即失效）`
                          : '一次性节点配对链接已生成（仅展示这一次，兑换为长期 vhub_ 后立即失效）'}
                  </div>
                  {freshPairingContext && (
                    <div style={{ color: 'var(--text-muted)' }}>
                      {freshPairingContext.mode === 'rotate'
                        ? '粘贴到目标宿主机重新接入后，新令牌将自动接管该节点并作废旧令牌；当前在线连接在此期间不受影响。'
                        : freshPairingContext.mode === 'reissue'
                          ? '请将该链接粘贴到目标宿主机重新接入，新令牌上线后将自动接管该节点并恢复连接。'
                          : `目标节点备注：${freshPairingContext.label}`}
                    </div>
                  )}
                </div>
                <div
                  className="select-text break-all rounded-lg border px-3 py-2 font-mono text-xs"
                  style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
                >
                  {fullPairingUrl}
                </div>
                <div className="flex flex-wrap gap-2">
                  <button
                    type="button"
                    onClick={() => void copyText(fullPairingUrl, 'link')}
                    className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium text-white cursor-pointer"
                    style={{ backgroundColor: 'var(--accent)' }}
                  >
                    {copiedKey === 'link' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedKey === 'link' ? '已复制链接' : '一键复制完整链接'}
                  </button>
                  <button
                    type="button"
                    onClick={() => void copyText(freshPairingCode, 'code')}
                    className="inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs cursor-pointer"
                    style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
                  >
                    {copiedKey === 'code' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedKey === 'code' ? '已复制配对码' : '仅复制临时码'}
                  </button>
                </div>
              </div>
            )}

            {daemonPairingLinks.length > 0 && (
              <div className="pt-2 border-t space-y-2" style={{ borderColor: 'var(--border)' }}>
                <div className="text-xs font-medium" style={{ color: 'var(--text-muted)' }}>
                  最近节点临时配对链接
                </div>
                <div className="divide-y text-xs" style={{ borderColor: 'var(--border)' }}>
                  {daemonPairingLinks.slice(0, 8).map((l) => {
                    const consumed = Number(l.consumedAtMs) > 0;
                    const revoked = Number(l.revokedAtMs) > 0;
                    const expired = !consumed && !revoked && Number(l.expiresAtMs) <= Date.now();
                    const statusText = consumed ? '已兑换' : revoked ? '已作废' : expired ? '已过期' : '待使用';
                    const orphanToken =
                      statusText === '已兑换' && l.issuedTokenId
                        ? unattachedTokenById.get(l.issuedTokenId)
                        : undefined;
                    return (
                      <div key={l.linkId} className="flex flex-wrap items-center justify-between gap-2 py-2">
                        <div>
                          <span className="font-medium">{l.label}</span>{' '}
                          <code className="select-text ml-1 font-mono" style={{ color: 'var(--text-muted)' }}>
                            {l.codePrefix}…
                          </code>
                          <span className="ml-2" style={{ color: 'var(--text-muted)' }}>
                            ({statusText}
                            {l.issuedTokenId ? ` · 节点令牌 ${l.issuedTokenId.slice(0, 8)}` : ''} · 到期：{formatTime(l.expiresAtMs)})
                          </span>
                        </div>
                        {statusText === '待使用' ? (
                          <button
                            type="button"
                            disabled={busyActionKey !== null}
                            onClick={() => void handleRevokePairingLink(l.linkId)}
                            className="rounded-lg border px-2 py-1 text-xs cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                            style={{ borderColor: 'var(--border)', color: 'var(--danger)' }}
                          >
                            {busyActionKey === `pairing-revoke:${l.linkId}` ? '作废中…' : '作废'}
                          </button>
                        ) : orphanToken ? (
                          <button
                            type="button"
                            disabled={busyActionKey !== null}
                            onClick={() => void handleReissueFromHistoryLink(l, orphanToken)}
                            className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs font-medium text-white cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                            style={{ backgroundColor: 'var(--accent)' }}
                            title="先作废尚未上线的旧孤立令牌，再生成新一次性配对链接"
                          >
                            <Link2 className="h-3 w-3" />
                            {busyActionKey === `link-reissue-orphan:${l.linkId}` ? '重签中…' : '作废旧令牌并重签'}
                          </button>
                        ) : (
                          <button
                            type="button"
                            disabled={busyActionKey !== null}
                            onClick={() => void handleReissueFromHistoryLink(l)}
                            className="inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-xs cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                            style={{ borderColor: 'var(--border)', color: 'var(--text)' }}
                          >
                            <Link2 className="h-3 w-3" />
                            {busyActionKey === `link-reissue:${l.linkId}` ? '生成中…' : '重新生成新链接'}
                          </button>
                        )}
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </section>

          <section
            className="rounded-2xl border p-5 space-y-3"
            style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
          >
            <h3 className="text-base font-semibold">已接入的节点设备 ({nodes.length})</h3>
            {nodes.length === 0 && unattachedActiveTokens.length === 0 ? (
              <p className="text-xs" style={{ color: 'var(--text-muted)' }}>
                暂无已接入的守护节点；请生成上方节点一次性配对链接并在目标机器的幽篁桌面端或终端（
                <code className="font-mono">verdor-cli hub pair &lt;链接&gt;</code>
                ）兑换上线。
              </p>
            ) : (
              <div className="space-y-3">
                {nodes.length > 0 && (
                  <div className="divide-y" style={{ borderColor: 'var(--border)' }}>
                    {nodes.map((n) => {
                      const boundToken = n.relayTokenId ? tokenById.get(n.relayTokenId) : undefined;
                      const tokenRevoked = boundToken ? Number(boundToken.revokedAtMs) > 0 : false;
                      const needsReissue = !boundToken || tokenRevoked;
                      return (
                        <div key={n.daemonId} className="flex flex-wrap items-center justify-between gap-3 py-3 text-xs">
                          <div className="space-y-1">
                            <div className="flex flex-wrap items-center gap-2 text-sm font-medium">
                              <span
                                className="h-2 w-2 rounded-full"
                                style={{ backgroundColor: n.online ? 'var(--accent)' : 'var(--text-muted)' }}
                              />
                              {n.hostname || n.daemonId}
                              <span style={{ color: 'var(--text-muted)' }}>({n.osArch})</span>
                              {boundToken && (
                                <span
                                  className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-mono text-[11px]"
                                  style={{
                                    backgroundColor: tokenRevoked ? 'var(--danger-soft)' : 'var(--surface-subtle)',
                                    color: tokenRevoked ? 'var(--danger)' : 'var(--text-muted)',
                                  }}
                                >
                                  <KeyRound className="h-3 w-3" />
                                  {boundToken.tokenPrefix}…
                                  {tokenRevoked ? '（已吊销）' : ''}
                                </span>
                              )}
                            </div>
                            <div style={{ color: 'var(--text-muted)' }}>
                              指纹核对码：
                              <code className="select-text ml-1 rounded px-1.5 py-0.5 font-mono" style={{ backgroundColor: 'var(--surface-subtle)', color: 'var(--text)' }}>
                                {n.pubkeyFingerprint || '—'}
                              </code>
                              <span className="ml-2">最后活跃：{formatTime(n.lastSeenUnixMs)}</span>
                            </div>
                            {needsReissue && (
                              <div style={{ color: tokenRevoked ? 'var(--danger)' : 'var(--warn)' }}>
                                {tokenRevoked
                                  ? '当前令牌已吊销，请重新签发配对链接并在宿主机重新接入'
                                  : '当前节点缺少有效绑定令牌，请重新签发配对链接并在宿主机重新接入'}
                              </div>
                            )}
                          </div>
                          <div className="flex flex-wrap items-center gap-2">
                            {needsReissue ? (
                              <button
                                type="button"
                                disabled={busyActionKey !== null}
                                onClick={() => void handleReissueForNode(n, 'reissue')}
                                className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1 font-medium text-white cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                                style={{ backgroundColor: 'var(--accent)' }}
                              >
                                <Link2 className="h-3.5 w-3.5" />
                                {busyActionKey === `node-reissue:${n.daemonId}` ? '签发中…' : '重新签发配对链接'}
                              </button>
                            ) : (
                              <>
                                <button
                                  type="button"
                                  disabled={busyActionKey !== null}
                                  onClick={() => void handleReissueForNode(n, 'rotate')}
                                  className="inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                                  style={{ borderColor: 'var(--border)', color: 'var(--text)' }}
                                  title="生成新配对链接以平滑轮换当前节点令牌，宿主机用新链接上线后旧令牌将自动作废"
                                >
                                  <Link2 className="h-3.5 w-3.5" />
                                  {busyActionKey === `node-rotate:${n.daemonId}` ? '生成中…' : '轮换配对链接'}
                                </button>
                                <button
                                  type="button"
                                  disabled={busyActionKey !== null}
                                  onClick={() => void handleRevokeRelayToken(boundToken.tokenId)}
                                  className="rounded-lg border px-2.5 py-1 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                                  style={{ borderColor: 'var(--border)', color: 'var(--danger)' }}
                                >
                                  {busyActionKey === `token-revoke:${boundToken.tokenId}` ? '吊销中…' : '吊销并踢下线'}
                                </button>
                              </>
                            )}
                            <button
                              type="button"
                              disabled={busyActionKey !== null}
                              onClick={() => void handleRemoveNode(n.daemonId)}
                              className="inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                              style={{ borderColor: 'var(--border)', color: 'var(--danger)' }}
                              title="解绑节点并同步吊销其独占令牌，防止旧令牌重新上线"
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                              {busyActionKey === `node-remove:${n.daemonId}` ? '解绑中…' : '解绑并吊销'}
                            </button>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}

                {unattachedActiveTokens.length > 0 && (
                  <div className="pt-3 border-t space-y-2 text-xs" style={{ borderColor: 'var(--border)' }}>
                    <div className="font-medium" style={{ color: 'var(--text-muted)' }}>
                      已兑换待首次上线的节点令牌 ({unattachedActiveTokens.length})
                    </div>
                    <div className="divide-y" style={{ borderColor: 'var(--border)' }}>
                      {unattachedActiveTokens.map((t) => (
                        <div key={t.tokenId} className="flex flex-wrap items-center justify-between gap-2 py-2.5">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-medium text-sm">{t.label}</span>
                            <code className="select-text inline-flex items-center gap-1 font-mono" style={{ color: 'var(--text-muted)' }}>
                              <KeyRound className="h-3 w-3" />
                              {t.tokenPrefix}…
                            </code>
                            <span style={{ color: 'var(--text-muted)' }}>
                              ID: {t.tokenId.slice(0, 8)} · 兑换时间：{formatTime(t.createdAtMs)}
                            </span>
                          </div>
                          <div className="flex flex-wrap items-center gap-2">
                            <button
                              type="button"
                              disabled={busyActionKey !== null}
                              onClick={() => void handleReplaceUnattachedToken(t)}
                              className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1 font-medium text-white cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                              style={{ backgroundColor: 'var(--accent)' }}
                            >
                              <Link2 className="h-3.5 w-3.5" />
                              {busyActionKey === `token-reissue:${t.tokenId}` ? '重签中…' : '作废并重新生成链接'}
                            </button>
                            <button
                              type="button"
                              disabled={busyActionKey !== null}
                              onClick={() => void handleRevokeRelayToken(t.tokenId)}
                              className="rounded-lg border px-2.5 py-1 cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed"
                              style={{ borderColor: 'var(--border)', color: 'var(--danger)' }}
                            >
                              {busyActionKey === `token-revoke:${t.tokenId}` ? '吊销中…' : '吊销并踢下线'}
                            </button>
                          </div>
                        </div>
                      ))}
                    </div>
                  </div>
                )}
              </div>
            )}
          </section>
        </div>
      )}

      {/* Tab 2: 已授权控制端 (OAuth2 + PKCE) */}
      {tab === 'oauth' && (
        <div className="space-y-6">
          <section
            className="rounded-2xl border p-5 space-y-3"
            style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
          >
            <div>
              <h3 className="text-base font-semibold">已授权的纯控制端设备（OAuth2）({oauthGrants.length})</h3>
              <p className="mt-1 text-xs" style={{ color: 'var(--text-muted)' }}>
                仅未运行本地后台守护的纯控制端（如轻薄本控制模式、<code>verdor-cli hub login --oauth</code>、移动端 App）需要通过 OAuth2 授权登录；
                已接入节点的宿主机直接持有长期 <code>vhub_</code> 节点令牌。
              </p>
            </div>
            {oauthGrants.length === 0 ? (
              <p className="text-xs" style={{ color: 'var(--text-muted)' }}>
                暂无通过 OAuth2 登录授权的控制端会话。
              </p>
            ) : (
              <div className="divide-y" style={{ borderColor: 'var(--border)' }}>
                {oauthGrants.map((g) => {
                  const revoked = Number(g.revokedAtMs) > 0;
                  return (
                    <div key={g.grantId} className="flex flex-wrap items-center justify-between gap-3 py-3 text-xs">
                      <div className="flex items-center gap-3">
                        <Laptop className="h-4 w-4 shrink-0" style={{ color: 'var(--accent)' }} />
                        <div>
                          <div className="font-medium text-sm">
                            {g.deviceName}{' '}
                            <span
                              className="ml-1 rounded px-1.5 py-0.5 text-[11px]"
                              style={{ backgroundColor: 'var(--surface-subtle)', color: 'var(--text-muted)' }}
                            >
                              {formatOAuthClientLabel(g.clientId)}
                            </span>
                            <span
                              className="ml-1.5 rounded px-1.5 py-0.5 text-[11px]"
                              style={{
                                backgroundColor: revoked ? 'var(--danger-soft)' : 'var(--accent-soft)',
                                color: revoked ? 'var(--danger)' : 'var(--accent)',
                              }}
                            >
                              {revoked ? '已吊销' : '已授权'}
                            </span>
                          </div>
                          <div style={{ color: 'var(--text-muted)' }}>
                            平台：{g.platform || '未知'} · 授权时间：{formatTime(g.createdAtMs)} · 最近使用：
                            {formatTime(g.lastUsedAtMs)}
                          </div>
                        </div>
                      </div>
                      {!revoked && (
                        <button
                          type="button"
                          onClick={() => void handleRevokeOAuthGrant(g.grantId)}
                          className="inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-xs cursor-pointer"
                          style={{ borderColor: 'var(--border)', color: 'var(--danger)' }}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          吊销授权
                        </button>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </section>
        </div>
      )}

      {/* Tab 3: 账号与安全 */}
      {tab === 'security' && mfaStatus && (
        <div className="space-y-6">
          {secMessage && (
            <div
              className="rounded-xl px-4 py-2.5 text-xs"
              style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
            >
              {secMessage}
            </div>
          )}

          <section
            className="rounded-2xl border p-5 space-y-4"
            style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
          >
            <h3 className="text-base font-semibold">二步验证方式管理</h3>
            <div className="space-y-2 text-xs" style={{ color: 'var(--text-muted)' }}>
              <div>
                强制验证策略：{mfaStatus.mfaPolicy === 'MFA_POLICY_REQUIRED' ? '已强制开启' : '可选'} ·
                验证器应用（TOTP）：{mfaStatus.totpEnabled ? '已启用' : '未启用'} ·
                剩余一次性恢复码：{mfaStatus.recoveryCodesRemaining ?? 0} 组
              </div>
            </div>

            {!mfaStatus.totpEnabled && (
              <div className="space-y-3 rounded-xl border p-4" style={{ borderColor: 'var(--border)' }}>
                {!totpSetup ? (
                  <button
                    type="button"
                    onClick={async () => {
                      setError('');
                      try {
                        setTotpSetup(await hubApi.beginTotpEnroll());
                      } catch (err) {
                        setError(err instanceof Error ? err.message : '发起验证器绑定失败');
                      }
                    }}
                    className="rounded-lg border px-3 py-1.5 text-xs font-medium cursor-pointer"
                    style={{ borderColor: 'var(--border)' }}
                  >
                    绑定验证器应用（TOTP）
                  </button>
                ) : (
                  <form
                    onSubmit={async (e) => {
                      e.preventDefault();
                      setError('');
                      try {
                        const res = await hubApi.confirmTotpEnroll(totpCode.trim());
                        setTotpSetup(null);
                        setTotpCode('');
                        if (res.recoveryCodes?.length) setNewRecoveryCodes(res.recoveryCodes);
                        setMfaStatus(await hubApi.getMfaStatus());
                        setSecMessage('已启用验证器应用（TOTP）');
                      } catch (err) {
                        setError(err instanceof Error ? err.message : '确认验证器绑定失败');
                      }
                    }}
                    className="flex flex-wrap items-center gap-4"
                  >
                    <QrMatrixSvg value={totpSetup.otpauthUri} size={136} />
                    <div className="space-y-2">
                      <code className="select-text block font-mono text-xs">{totpSetup.secretBase32}</code>
                      <div className="flex gap-2">
                        <input
                          type="text"
                          required
                          value={totpCode}
                          onChange={(e) => setTotpCode(e.target.value)}
                          placeholder="输入 6 位码"
                          className="rounded-lg border px-2.5 py-1.5 text-xs outline-none"
                          style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
                        />
                        <button
                          type="submit"
                          className="rounded-lg px-3 py-1.5 text-xs text-white cursor-pointer"
                          style={{ backgroundColor: 'var(--accent)' }}
                        >
                          确认
                        </button>
                      </div>
                    </div>
                  </form>
                )}
              </div>
            )}

            {passkeyReady && (
              <div className="space-y-3 rounded-xl border p-4" style={{ borderColor: 'var(--border)' }}>
                <div className="flex items-center gap-2 text-sm font-medium">
                  <Fingerprint className="h-4 w-4" style={{ color: 'var(--accent)' }} />
                  生物识别通行密钥 ({mfaStatus.passkeys?.length ?? 0})
                </div>
                <div className="flex flex-wrap gap-2">
                  <input
                    type="text"
                    value={passkeyLabel}
                    onChange={(e) => setPasskeyLabel(e.target.value)}
                    placeholder="通行密钥设备名"
                    className="min-w-[180px] flex-1 rounded-lg border px-2.5 py-1.5 text-xs outline-none"
                    style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
                  />
                  <button
                    type="button"
                    onClick={() => void handleAddPasskey()}
                    className="rounded-lg px-3 py-1.5 text-xs font-medium text-white cursor-pointer"
                    style={{ backgroundColor: 'var(--accent)' }}
                  >
                    添加通行密钥
                  </button>
                </div>
                {(mfaStatus.passkeys ?? []).map((pk) => (
                  <div key={pk.passkeyId} className="flex items-center justify-between text-xs">
                    <span>
                      {pk.label}（绑定于 {formatTime(pk.createdAtMs)}）
                    </span>
                    <button
                      type="button"
                      onClick={() => void handleDeletePasskey(pk.passkeyId)}
                      className="text-xs underline cursor-pointer"
                      style={{ color: 'var(--danger)' }}
                    >
                      移除
                    </button>
                  </div>
                ))}
              </div>
            )}

            <form onSubmit={handleRegenerateCodes} className="space-y-2 rounded-xl border p-4" style={{ borderColor: 'var(--border)' }}>
              <div className="text-sm font-medium">重新签发 10 组备用恢复码（覆盖旧恢复码）</div>
              <div className="flex flex-wrap gap-2">
                <input
                  type="password"
                  required
                  value={secPassword}
                  onChange={(e) => setSecPassword(e.target.value)}
                  placeholder="当前登录密码"
                  className="rounded-lg border px-2.5 py-1.5 text-xs outline-none"
                  style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
                />
                {mfaStatus.totpEnabled && (
                  <input
                    type="text"
                    required
                    value={secOtp}
                    onChange={(e) => setSecOtp(e.target.value)}
                    placeholder="6 位动态码"
                    className="rounded-lg border px-2.5 py-1.5 text-xs outline-none"
                    style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
                  />
                )}
                <button
                  type="submit"
                  className="rounded-lg border px-3 py-1.5 text-xs font-medium cursor-pointer"
                  style={{ borderColor: 'var(--border)' }}
                >
                  重新生成
                </button>
              </div>
              {newRecoveryCodes && (
                <div className="select-text mt-2 grid grid-cols-2 gap-1.5 font-mono text-xs">
                  {newRecoveryCodes.map((c) => (
                    <code key={c} className="rounded px-2 py-1" style={{ backgroundColor: 'var(--surface-subtle)' }}>
                      {c}
                    </code>
                  ))}
                </div>
              )}
            </form>
          </section>

          <section
            className="rounded-2xl border p-5 space-y-3"
            style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
          >
            <h3 className="text-base font-semibold">修改登录密码</h3>
            <form onSubmit={handleChangePassword} className="flex flex-wrap gap-2">
              <input
                type="password"
                required
                value={curPw}
                onChange={(e) => setCurPw(e.target.value)}
                placeholder="当前密码"
                className="rounded-xl border px-3 py-2 text-xs outline-none"
                style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
              />
              <input
                type="password"
                required
                value={nextPw}
                onChange={(e) => setNextPw(e.target.value)}
                placeholder="新密码（至少 8 位）"
                className="rounded-xl border px-3 py-2 text-xs outline-none"
                style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
              />
              <button
                type="submit"
                className="rounded-xl px-4 py-2 text-xs font-medium text-white cursor-pointer"
                style={{ backgroundColor: 'var(--accent)' }}
              >
                确认改密
              </button>
            </form>
          </section>
        </div>
      )}
    </div>
  );
};
