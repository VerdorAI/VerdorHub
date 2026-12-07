import React from 'react';
import { ArrowUpRight, CheckCircle2, ShieldAlert, ShieldCheck, X } from 'lucide-react';
import { hubApi, type UserProfile } from '../api/hub';

export interface OAuthAuthorizeParams {
  responseType: string;
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  state: string;
  scope: string;
  deviceName: string;
}

export function parseOAuthAuthorizeParams(search: string): OAuthAuthorizeParams {
  const qs = new URLSearchParams(search);
  return {
    responseType: (qs.get('response_type') || '').trim(),
    clientId: (qs.get('client_id') || '').trim(),
    redirectUri: (qs.get('redirect_uri') || '').trim(),
    codeChallenge: (qs.get('code_challenge') || '').trim(),
    codeChallengeMethod: (qs.get('code_challenge_method') || '').trim(),
    state: (qs.get('state') || '').trim(),
    scope: (qs.get('scope') || 'relay').trim() || 'relay',
    deviceName: (qs.get('device_name') || '').trim(),
  };
}

function clientDisplayName(clientId: string): string {
  switch (clientId) {
    case 'verdor-desktop':
      return '幽篁桌面端（纯控制模式）';
    case 'verdor-cli':
      return '幽篁命令行终端（VerdorCLI）';
    case 'verdor-mobile':
      return '幽篁移动端（VerdorMobile）';
    case 'verdor-web':
      return '幽篁网页控制端';
    default:
      return clientId || '未知控制端';
  }
}

interface OAuthConsentCardProps {
  user: UserProfile;
  params: OAuthAuthorizeParams;
  onCancel: () => void;
  onLogout: () => void;
}

export const OAuthConsentCard: React.FC<OAuthConsentCardProps> = ({
  user,
  params,
  onCancel,
  onLogout,
}) => {
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState('');
  const [redirectTo, setRedirectTo] = React.useState('');

  const validationError = React.useMemo(() => {
    if (params.responseType !== 'code') {
      return '不支持的 OAuth2 response_type，仅支持 authorization code 流程';
    }
    if (!['verdor-desktop', 'verdor-cli', 'verdor-mobile', 'verdor-web'].includes(params.clientId)) {
      return `未登记的客户端标识：${params.clientId || '（空）'}`;
    }
    if (!params.redirectUri) {
      return '缺少 redirect_uri 回调地址';
    }
    if (!params.codeChallenge || params.codeChallengeMethod !== 'S256') {
      return '强制要求 PKCE S256 验证参数（code_challenge / code_challenge_method=S256）';
    }
    return '';
  }, [params]);

  const handleApprove = async () => {
    if (validationError || busy) return;
    setError('');
    setBusy(true);
    try {
      const res = await hubApi.createOAuthAuthorizationCode({
        clientId: params.clientId,
        redirectUri: params.redirectUri,
        codeChallenge: params.codeChallenge,
        codeChallengeMethod: params.codeChallengeMethod,
        state: params.state,
        scope: params.scope,
        deviceName: params.deviceName,
      });
      setRedirectTo(res.redirectTo);
      window.location.assign(res.redirectTo);
    } catch (err) {
      setError(err instanceof Error ? err.message : '签发 OAuth2 授权码失败');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="mx-auto max-w-lg rounded-2xl border p-6 space-y-5"
      style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
    >
      <div className="flex items-start gap-3">
        <div
          className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl"
          style={{ backgroundColor: 'var(--accent-soft)', color: 'var(--accent)' }}
        >
          <ShieldCheck className="h-5 w-5" />
        </div>
        <div>
          <h2 className="text-base font-semibold">授权外部控制端访问您的节点</h2>
          <p className="mt-1 text-xs" style={{ color: 'var(--text-muted)' }}>
            当前登录账号：<strong>{user.username}</strong>（<button type="button" onClick={onLogout} className="underline cursor-pointer">切换账号</button>）
          </p>
        </div>
      </div>

      <div
        className="rounded-xl border p-4 space-y-2 text-xs"
        style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
      >
        <div className="flex justify-between gap-3">
          <span style={{ color: 'var(--text-muted)' }}>请求应用</span>
          <span className="font-medium text-right">{clientDisplayName(params.clientId)}</span>
        </div>
        {params.deviceName && (
          <div className="flex justify-between gap-3">
            <span style={{ color: 'var(--text-muted)' }}>设备名称</span>
            <span className="font-medium text-right">{params.deviceName}</span>
          </div>
        )}
        <div className="flex justify-between gap-3">
          <span style={{ color: 'var(--text-muted)' }}>回调地址</span>
          <code className="select-text break-all text-right font-mono">{params.redirectUri || '—'}</code>
        </div>
        <div className="flex justify-between gap-3">
          <span style={{ color: 'var(--text-muted)' }}>权限范围</span>
          <span className="text-right">仅查询在线节点目录与建立端到端加密中继会话</span>
        </div>
      </div>

      {(validationError || error) && (
        <div
          className="flex items-start gap-2 rounded-xl px-4 py-3 text-xs"
          style={{ backgroundColor: 'var(--danger-soft)', color: 'var(--danger)' }}
        >
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{validationError || error}</span>
        </div>
      )}

      {redirectTo ? (
        <div
          className="space-y-2 rounded-xl border p-4 text-xs"
          style={{ backgroundColor: 'var(--accent-soft)', borderColor: 'var(--accent)' }}
        >
          <div className="flex items-center gap-1.5 font-medium" style={{ color: 'var(--accent)' }}>
            <CheckCircle2 className="h-4 w-4" />
            授权已签发，正在跳回客户端…
          </div>
          <p style={{ color: 'var(--text-muted)' }}>
            若浏览器未自动切回您的应用，请点击下方按钮完成回传：
          </p>
          <a
            href={redirectTo}
            className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 font-medium text-white"
            style={{ backgroundColor: 'var(--accent)' }}
          >
            打开回调链接
            <ArrowUpRight className="h-3.5 w-3.5" />
          </a>
        </div>
      ) : (
        <div className="flex flex-wrap items-center justify-end gap-3">
          <button
            type="button"
            onClick={onCancel}
            className="inline-flex items-center gap-1 rounded-xl border px-4 py-2 text-xs font-medium cursor-pointer"
            style={{ borderColor: 'var(--border)', color: 'var(--text-muted)' }}
          >
            <X className="h-3.5 w-3.5" />
            取消并返回控制台
          </button>
          <button
            type="button"
            disabled={Boolean(validationError) || busy}
            onClick={() => void handleApprove()}
            className="inline-flex items-center gap-1.5 rounded-xl px-4 py-2 text-xs font-medium text-white cursor-pointer disabled:opacity-50"
            style={{ backgroundColor: 'var(--accent)' }}
          >
            <ShieldCheck className="h-4 w-4" />
            {busy ? '正在签发授权…' : '确认授权并跳转'}
          </button>
        </div>
      )}
    </div>
  );
};
