/**
 * `[Web]` 面向纯控制端与移动端的 OAuth2 Authorization Code + PKCE (`S256`) 授权确认页。
 *
 * @remarks
 * 依据 `design/0033 §二.3`、`§四.1`、`design/0047` 与方向 B 独立门户定稿：
 * - 校验 `response_type=code`、公开客户端白名单与 `code_challenge_method=S256`（完整 `redirect_uri` 白名单由后端二次强制校验）；
 * - 采用双端 `TLS 1.3` 加密桥接卡片、本机回调或 `verdor://oauth/callback` 协议回调展示与最小权限勾选/排除边界清单；
 * - 用户确认后签发 120 秒一次性授权码并自动跳回或唤起客户端，同时提供手动回调兜底入口。
 *
 * @packageDocumentation
 */

import React from 'react';
import { ArrowRight, ArrowUpRight, Check, CheckCircle2, ShieldAlert, ShieldCheck, X } from 'lucide-react';
import { hubApi, type UserProfile } from '../api/hub';
import { isVerdorSchemeUrl } from '../lib/magicLink';

// ==============================
// 导出 OAuth2 授权请求参数与解析入口
// ==============================

/** 从 `/oauth/authorize` 查询串解析出的 PKCE 授权请求参数。 */
export interface OAuthAuthorizeParams {
  /** 响应类型（必须为 `code`）。 */
  responseType: string;
  /** OAuth2 公开客户端标识（如 `verdor-desktop`、`verdor-cli`、`verdor-mobile`、`verdor-web`）。 */
  clientId: string;
  /** 客户端回调 URI。 */
  redirectUri: string;
  /** PKCE S256 Challenge 摘要。 */
  codeChallenge: string;
  /** PKCE 挑战算法（必须为 `S256`）。 */
  codeChallengeMethod: string;
  /** 客户端防 CSRF 状态值。 */
  state: string;
  /** 请求的授权作用域（默认 `relay`）。 */
  scope: string;
  /** 控制端设备展示名。 */
  deviceName: string;
}

/**
 * 解析 `/oauth/authorize` URL 查询字符串并归一化各个字段。
 *
 * @param search - `window.location.search` 查询字符串
 * @returns 归一化后的 {@link OAuthAuthorizeParams} 对象
 */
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

// ==============================
// 私有展示标签与组件属性
// ==============================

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
  /** 当前已登录账号信息。 */
  user: UserProfile;
  /** 解析后的 OAuth2 PKCE 请求参数。 */
  params: OAuthAuthorizeParams;
  /** 取消授权并切回管理控制台回调。 */
  onCancel: () => void;
  /** 切换账号退出登录回调。 */
  onLogout: () => void;
}

// ==============================
// 导出 OAuth2 PKCE 授权确认卡片组件
// ==============================

/**
 * 方向 B 独立门户风格的 OAuth2 PKCE 设备授权确认卡。
 */
export const OAuthConsentCard: React.FC<OAuthConsentCardProps> = ({
  user,
  params,
  onCancel,
  onLogout,
}) => {
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState('');
  const [redirectTo, setRedirectTo] = React.useState('');

  const hostLabel = typeof window !== 'undefined' ? window.location.host : 'verdor-hub';
  const isCustomSchemeRedirect = isVerdorSchemeUrl(params.redirectUri);
  const isCustomSchemeTarget = isVerdorSchemeUrl(redirectTo);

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
      className="mx-auto w-full max-w-[548px] rounded-2xl border p-6 sm:p-7"
      style={{
        backgroundColor: 'var(--bg-surface)',
        borderColor: 'var(--border-hairline)',
        boxShadow: 'var(--shadow-float)',
      }}
    >
      {/* 头部徽标行 */}
      <div className="mb-5 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2.5">
          <span className="hub-index-code">OAUTH2 · PKCE</span>
          <h2 className="text-[16px] font-bold" style={{ color: 'var(--text-primary)' }}>
            控制端授权确认
          </h2>
        </div>
        <span className="hub-pill hub-pill-lapis mono">PKCE · S256</span>
      </div>

      {/* 双端加密连接桥 */}
      <div
        className="mb-4 grid grid-cols-1 items-center gap-3 rounded-xl border p-3.5 sm:grid-cols-[1fr_auto_1fr]"
        style={{ backgroundColor: 'var(--bg-subtle-alt)', borderColor: 'var(--border-hairline)' }}
      >
        <div
          className="rounded-lg border px-3 py-2.5"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-hairline)' }}
        >
          <div className="text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
            请求应用
          </div>
          <div className="mt-0.5 text-[13.5px] font-bold" style={{ color: 'var(--text-primary)' }}>
            {clientDisplayName(params.clientId)}
          </div>
          {params.deviceName && (
            <div className="mt-0.5 text-xs" style={{ color: 'var(--text-secondary)' }}>
              设备：{params.deviceName}
            </div>
          )}
        </div>

        <div className="flex flex-row items-center justify-center gap-1.5 sm:flex-col" style={{ color: 'var(--accent)' }}>
          <ArrowRight className="h-4 w-4" />
          <span className="mono text-[10.5px] font-semibold">TLS 1.3</span>
        </div>

        <div
          className="rounded-lg border px-3 py-2.5"
          style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-hairline)' }}
        >
          <div className="flex items-center justify-between gap-2 text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
            <span>授权目标账号</span>
            <button
              type="button"
              onClick={onLogout}
              className="underline cursor-pointer"
              style={{ color: 'var(--text-secondary)' }}
            >
              切换
            </button>
          </div>
          <div className="mono mt-0.5 text-[13.5px] font-bold" style={{ color: 'var(--text-primary)' }}>
            {user.username}
          </div>
          <div className="mono mt-0.5 truncate text-[11.5px]" style={{ color: 'var(--text-muted)' }}>
            {hostLabel}
          </div>
        </div>
      </div>

      {/* 回调地址与校验机制 */}
      <div
        className="mb-5 flex flex-wrap items-start justify-between gap-3 rounded-xl border px-3.5 py-3 text-xs"
        style={{ backgroundColor: 'var(--bg-subtle-alt)', borderColor: 'var(--border-hairline)' }}
      >
        <div className="min-w-0 flex-1">
          <div className="mb-0.5" style={{ color: 'var(--text-muted)' }}>
            {isCustomSchemeRedirect ? '客户端协议回调地址' : '本机回调地址'}
          </div>
          <div className="mono select-text break-all" style={{ color: 'var(--text-primary)' }}>
            {params.redirectUri || '—'}
          </div>
          {isCustomSchemeRedirect && (
            <div className="mt-1 text-[11px]" style={{ color: 'var(--text-muted)' }}>
              授权后将自动唤起并返回幽篁客户端
            </div>
          )}
        </div>
        <div className="shrink-0 text-right">
          <div className="mb-0.5" style={{ color: 'var(--text-muted)' }}>
            校验机制
          </div>
          <div className="mono font-semibold" style={{ color: 'var(--lapis)' }}>
            S256 挑战摘要
          </div>
        </div>
      </div>

      {/* 最小权限边界清单 */}
      <div className="mb-5">
        <div className="mb-2 text-[12.5px] font-semibold" style={{ color: 'var(--text-primary)' }}>
          本次授予的最小权限范围
        </div>
        <ul className="space-y-2 text-[12.5px]">
          <li
            className="flex items-start gap-2.5 rounded-lg border px-3 py-2.5"
            style={{ backgroundColor: 'var(--bg-subtle-alt)', borderColor: 'var(--border-hairline)', color: 'var(--text-secondary)' }}
          >
            <Check className="mt-0.5 h-4 w-4 shrink-0" style={{ color: 'var(--accent)' }} />
            <span>查询已接入守护主机的目录清单与在线状态</span>
          </li>
          <li
            className="flex items-start gap-2.5 rounded-lg border px-3 py-2.5"
            style={{ backgroundColor: 'var(--bg-subtle-alt)', borderColor: 'var(--border-hairline)', color: 'var(--text-secondary)' }}
          >
            <Check className="mt-0.5 h-4 w-4 shrink-0" style={{ color: 'var(--accent)' }} />
            <span>经由 VerdorHub 盲转发核与目标守护主机建立端到端加密中继通道</span>
          </li>
          <li
            className="flex items-start gap-2.5 rounded-lg border px-3 py-2.5"
            style={{ backgroundColor: 'var(--bg-subtle-alt)', borderColor: 'var(--border-hairline)', color: 'var(--text-muted)' }}
          >
            <X className="mt-0.5 h-4 w-4 shrink-0" />
            <span>
              <strong style={{ color: 'var(--text-secondary)' }}>不包含</strong>
              控制台管理权：不可签发或解绑守护节点，不可修改密码、通行密钥或恢复码
            </span>
          </li>
        </ul>
      </div>

      {(validationError || error) && (
        <div
          className="mb-4 flex items-start gap-2 rounded-xl border px-3.5 py-2.5 text-xs"
          style={{ backgroundColor: 'var(--danger-soft)', borderColor: 'var(--danger-border)', color: 'var(--danger)' }}
        >
          <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{validationError || error}</span>
        </div>
      )}

      {redirectTo ? (
        <div
          className="space-y-2 rounded-xl border p-4 text-xs"
          style={{ backgroundColor: 'var(--accent-soft)', borderColor: 'var(--accent-border)' }}
        >
          <div className="flex items-center gap-1.5 font-semibold" style={{ color: 'var(--accent)' }}>
            <CheckCircle2 className="h-4 w-4" />
            <span>
              {isCustomSchemeTarget ? '授权已签发，正在唤起幽篁客户端…' : '授权已签发，正在跳回客户端…'}
            </span>
          </div>
          <p style={{ color: 'var(--text-secondary)' }}>
            {isCustomSchemeTarget
              ? '若浏览器弹出外部应用确认框请点击允许；若未自动切回，请点击下方按钮重试：'
              : '若浏览器未自动切回您的应用，请点击下方按钮完成回传：'}
          </p>
          <a href={redirectTo} className="hub-btn-primary inline-flex no-underline" style={{ height: '32px', fontSize: '12.5px' }}>
            <span>{isCustomSchemeTarget ? '再次打开幽篁客户端' : '打开回调链接'}</span>
            <ArrowUpRight className="h-3.5 w-3.5" />
          </a>
        </div>
      ) : (
        <div className="flex flex-wrap items-center justify-end gap-2.5">
          <button type="button" onClick={onCancel} className="hub-btn-secondary">
            <span>取消并返回控制台</span>
          </button>
          <button
            type="button"
            disabled={Boolean(validationError) || busy}
            onClick={() => void handleApprove()}
            className="hub-btn-primary"
          >
            <ShieldCheck className="h-4 w-4" />
            <span>
              {busy
                ? '正在签发授权…'
                : params.deviceName
                  ? `批准并授权 ${params.deviceName}`
                  : '确认授权并跳回应用'}
            </span>
          </button>
        </div>
      )}
    </div>
  );
};
