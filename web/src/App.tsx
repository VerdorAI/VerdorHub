/**
 * `[Web]` VerdorHub 管理控制台与 OAuth2 PKCE 授权前端根路由组件。
 *
 * @remarks
 * 依据 `design/0033` 与 `spec/0008` 承接以下职责：
 * - 初始化时拉取服务端策略并尝试通过 `sessionStorage` 刷新令牌静默恢复登录态；
 * - 提取 URL `#vhubn_...` 一次性节点配对片段后立即调用 `history.replaceState` 抹除地址栏，防止密钥残留历史记录；
 * - 识别 `/oauth/authorize` 路径，在账号登录与强制 MFA 完成后渲染 {@link OAuthConsentCard}；
 * - 支持随系统、日和浅色与墨竹深色三态主题切换。
 *
 * @packageDocumentation
 */

import React from 'react';
import { Moon, Shield, Sun } from 'lucide-react';
import {
  clearPersistedTokens,
  getSavedSessionMeta,
  hubApi,
  type ServerPolicy,
  type UserProfile,
} from './api/hub';
import { AuthScreen } from './components/AuthScreen';
import { ConsoleDashboard } from './components/ConsoleDashboard';
import { OAuthConsentCard, parseOAuthAuthorizeParams } from './components/OAuthConsentCard';
import { PairingHashBanner } from './components/PairingHashBanner';

// ==============================
// 私有路由与 Hash 片段提取助手
// ==============================

function extractInitialPairingFragment(): string {
  if (typeof window === 'undefined') return '';
  const hash = window.location.hash.replace(/^#/, '').trim();
  if (hash.startsWith('vhubn_')) {
    try {
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
    } catch {
      // Ignore history errors.
    }
    return hash;
  }
  return '';
}

function isOAuthAuthorizeRoute(): boolean {
  if (typeof window === 'undefined') return false;
  return window.location.pathname.replace(/\/+$/, '') === '/oauth/authorize';
}

// ==============================
// 导出根应用组件
// ==============================

/**
 * VerdorHub 内嵌管理控制台与 OAuth2 授权根组件。
 *
 * @remarks
 * 按当前会话状态与路由分流渲染引导加载态、连接错误兜底、{@link AuthScreen}、
 * {@link OAuthConsentCard} 或 {@link ConsoleDashboard}；当检测到 `#vhubn_` 片段时叠加展示 {@link PairingHashBanner}。
 */
export const App: React.FC = () => {
  const [policy, setPolicy] = React.useState<ServerPolicy | null>(null);
  const [user, setUser] = React.useState<UserProfile | null>(null);
  const [booting, setBooting] = React.useState(true);
  const [bootError, setBootError] = React.useState('');
  const [pairingFragment, setPairingFragment] = React.useState<string>(() => extractInitialPairingFragment());
  const [oauthMode, setOAuthMode] = React.useState<boolean>(() => isOAuthAuthorizeRoute());
  const oauthParams = React.useMemo(
    () => (oauthMode && typeof window !== 'undefined' ? parseOAuthAuthorizeParams(window.location.search) : null),
    [oauthMode],
  );
  const [theme, setTheme] = React.useState<'system' | 'light' | 'dark'>('system');

  React.useEffect(() => {
    const root = document.documentElement;
    if (theme === 'system') {
      root.removeAttribute('data-theme');
    } else {
      root.setAttribute('data-theme', theme);
    }
  }, [theme]);

  React.useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const p = await hubApi.getServerPolicy();
        if (cancelled) return;
        setPolicy(p);

        const saved = getSavedSessionMeta();
        if (saved.refreshToken) {
          try {
            await hubApi.refreshSession();
            const updated = getSavedSessionMeta();
            if (!cancelled && updated.user) {
              setUser(updated.user);
            }
          } catch {
            clearPersistedTokens();
          }
        }
      } catch (err) {
        if (!cancelled) {
          setBootError(err instanceof Error ? err.message : '无法连接 VerdorHub 服务');
        }
      } finally {
        if (!cancelled) setBooting(false);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  const cycleTheme = () => {
    setTheme((prev) => (prev === 'system' ? 'light' : prev === 'light' ? 'dark' : 'system'));
  };

  return (
    <div className="min-h-screen px-4 py-6 sm:px-8">
      <div className="mx-auto max-w-4xl">
        <header className="mb-6 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div
              className="flex h-10 w-10 items-center justify-center rounded-xl text-white"
              style={{ backgroundColor: 'var(--accent)' }}
            >
              <Shield className="h-5 w-5" />
            </div>
            <div>
              <h1 className="text-lg font-semibold tracking-tight">VerdorHub 管理控制台</h1>
              <p className="text-xs" style={{ color: 'var(--text-muted)' }}>
                零知识加密中继 · 节点接入与 OAuth2 授权中心
                {policy?.hubVersion ? ` · v${policy.hubVersion}` : ''}
              </p>
            </div>
          </div>

          <button
            type="button"
            onClick={cycleTheme}
            title="切换主题"
            className="inline-flex items-center gap-1.5 rounded-xl border px-3 py-1.5 text-xs cursor-pointer"
            style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)', color: 'var(--text-muted)' }}
          >
            {theme === 'dark' ? <Moon className="h-3.5 w-3.5" /> : <Sun className="h-3.5 w-3.5" />}
            {theme === 'system' ? '跟随系统' : theme === 'light' ? '日和浅色' : '墨竹深色'}
          </button>
        </header>

        {pairingFragment && (
          <PairingHashBanner pairingCode={pairingFragment} onDismiss={() => setPairingFragment('')} />
        )}

        {booting ? (
          <div className="py-16 text-center text-sm" style={{ color: 'var(--text-muted)' }}>
            正在连接服务…
          </div>
        ) : bootError || !policy ? (
          <div
            className="rounded-2xl border p-6 text-sm"
            style={{ backgroundColor: 'var(--danger-soft)', borderColor: 'var(--danger)', color: 'var(--danger)' }}
          >
            {bootError || '服务策略读取失败，请刷新重试'}
          </div>
        ) : !user ? (
          <div className="space-y-4">
            {oauthMode && (
              <div
                className="rounded-xl border px-4 py-3 text-xs"
                style={{ backgroundColor: 'var(--accent-soft)', borderColor: 'var(--accent)', color: 'var(--accent)' }}
              >
                正在为外部控制端办理 OAuth2 授权，请先完成账号登录与二步验证。
              </div>
            )}
            <AuthScreen
              policy={policy}
              onAuthenticated={(tokens) => {
                if (tokens.user) {
                  setUser(tokens.user);
                }
              }}
            />
          </div>
        ) : oauthMode && oauthParams ? (
          <OAuthConsentCard
            user={user}
            params={oauthParams}
            onCancel={() => {
              try {
                window.history.replaceState(null, '', '/');
              } catch {
                // Ignore.
              }
              setOAuthMode(false);
            }}
            onLogout={() => {
              void hubApi.logout();
              setUser(null);
            }}
          />
        ) : (
          <ConsoleDashboard
            policy={policy}
            user={user}
            onLogout={() => {
              void hubApi.logout();
              setUser(null);
            }}
          />
        )}
      </div>
    </div>
  );
};
