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

interface ConsoleDashboardProps {
  policy: ServerPolicy;
  user: UserProfile;
  onLogout: () => void;
}

type TabKey = 'nodes' | 'oauth' | 'security';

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

export const ConsoleDashboard: React.FC<ConsoleDashboardProps> = ({ policy, user, onLogout }) => {
  const [tab, setTab] = React.useState<TabKey>('nodes');
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState('');

  // Daemon 节点临时配对链接 & 长期 vhub_ 节点令牌 & 节点目录
  const [pairLabel, setPairLabel] = React.useState('');
  const [pairTTL, setPairTTL] = React.useState(600);
  const [freshPairingCode, setFreshPairingCode] = React.useState<string>('');
  const [copiedKey, setCopiedKey] = React.useState<'link' | 'code' | null>(null);
  const [daemonPairingLinks, setDaemonPairingLinks] = React.useState<DaemonPairingLinkInfo[]>([]);
  const [nodes, setNodes] = React.useState<NodeInfo[]>([]);
  const [relayTokens, setRelayTokens] = React.useState<RelayTokenInfo[]>([]);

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

  const handleCreatePairing = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    try {
      const res = await hubApi.createDaemonPairingLink(pairLabel.trim() || '新主机节点', pairTTL);
      setFreshPairingCode(res.plaintextCode);
      setPairLabel('');
      const linksRes = await hubApi.listDaemonPairingLinks();
      setDaemonPairingLinks(linksRes.links ?? []);
    } catch (err) {
      setError(err instanceof Error ? err.message : '生成节点配对链接失败');
    }
  };

  const handleRevokePairingLink = async (linkId: string) => {
    setError('');
    try {
      await hubApi.revokeDaemonPairingLink(linkId);
      const linksRes = await hubApi.listDaemonPairingLinks();
      setDaemonPairingLinks(linksRes.links ?? []);
    } catch (err) {
      setError(err instanceof Error ? err.message : '作废配对链接失败');
    }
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
    setError('');
    try {
      await hubApi.revokeRelayToken(tokenId);
      const [listRes, nodesRes] = await Promise.all([hubApi.listRelayTokens(), hubApi.listMyNodes()]);
      setRelayTokens(listRes.tokens ?? []);
      setNodes(nodesRes.nodes ?? []);
    } catch (err) {
      setError(err instanceof Error ? err.message : '吊销令牌失败');
    }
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

  const handleRemoveNode = async (daemonId: string) => {
    setError('');
    try {
      await hubApi.removeMyNode(daemonId);
      const nodesRes = await hubApi.listMyNodes();
      setNodes(nodesRes.nodes ?? []);
    } catch (err) {
      setError(err instanceof Error ? err.message : '解绑节点失败');
    }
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
                className="inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-sm font-medium text-white cursor-pointer"
                style={{ backgroundColor: 'var(--accent)' }}
              >
                <Plus className="h-4 w-4" />
                生成节点配对链接
              </button>
            </form>

            {fullPairingUrl && (
              <div
                className="space-y-2 rounded-xl border p-4"
                style={{ backgroundColor: 'var(--accent-soft)', borderColor: 'var(--accent)' }}
              >
                <div className="flex items-center justify-between gap-2 text-xs font-medium">
                  <span>一次性节点配对链接已生成（仅展示这一次，兑换为长期 vhub_ 后立即失效）</span>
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
                        {statusText === '待使用' && (
                          <button
                            type="button"
                            onClick={() => void handleRevokePairingLink(l.linkId)}
                            className="rounded-lg border px-2 py-1 text-xs cursor-pointer"
                            style={{ borderColor: 'var(--border)', color: 'var(--danger)' }}
                          >
                            作废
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
                          </div>
                          <div className="flex flex-wrap items-center gap-2">
                            {boundToken && !tokenRevoked && (
                              <button
                                type="button"
                                onClick={() => void handleRevokeRelayToken(boundToken.tokenId)}
                                className="rounded-lg border px-2.5 py-1 cursor-pointer"
                                style={{ borderColor: 'var(--border)', color: 'var(--danger)' }}
                              >
                                吊销并踢下线
                              </button>
                            )}
                            <button
                              type="button"
                              onClick={() => void handleRemoveNode(n.daemonId)}
                              className="inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 cursor-pointer"
                              style={{ borderColor: 'var(--border)', color: 'var(--danger)' }}
                            >
                              <Trash2 className="h-3.5 w-3.5" />
                              解绑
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
                          <button
                            type="button"
                            onClick={() => void handleRevokeRelayToken(t.tokenId)}
                            className="rounded-lg border px-2.5 py-1 cursor-pointer"
                            style={{ borderColor: 'var(--border)', color: 'var(--danger)' }}
                          >
                            吊销并踢下线
                          </button>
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
