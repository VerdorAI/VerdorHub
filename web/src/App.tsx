/**
 * `[Web]` VerdorHub 管理控制台与 OAuth2 PKCE 授权前端根路由组件。
 *
 * @remarks
 * 依据 `design/0033`、`spec/0008` 与方向 B「零知识加密接线台」定稿承接以下职责：
 * - 初始化时拉取服务端策略并尝试通过 `sessionStorage` 刷新令牌静默恢复登录态；
 * - 提取 URL `#vhubn_...` 一次性节点配对片段后立即调用 `history.replaceState` 抹除地址栏，防止密钥残留历史记录；
 * - 识别 `/oauth/authorize` 路径，在账号登录与强制 MFA 完成后渲染独立门户风格的 {@link OAuthConsentCard}；
 * - 支持随系统、日和竹影与墨竹夜露三态主题切换并记忆外观偏好。
 *
 * @packageDocumentation
 */

import React from 'react';
import { RefreshCw, ShieldAlert } from 'lucide-react';
import {
  clearPersistedTokens,
  getSavedSessionMeta,
  hubApi,
  type ServerPolicy,
  type UserProfile,
} from './api/hub';
import { AuthScreen } from './components/AuthScreen';
import { BrandLockup, ThemeToggleButton, type ThemeMode } from './components/BrandLockup';
import { ConsoleDashboard } from './components/ConsoleDashboard';
import { OAuthConsentCard, parseOAuthAuthorizeParams } from './components/OAuthConsentCard';
import { PairingHashBanner } from './components/PairingHashBanner';

// ==============================
// 私有路由、主题与 Hash 片段提取助手
// ==============================

const THEME_STORAGE_KEY = 'verdor_hub_theme_mode';

function readInitialTheme(): ThemeMode {
  if (typeof window === 'undefined') return 'system';
  try {
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (saved === 'light' || saved === 'dark' || saved === 'system') {
      return saved;
    }
  } catch {
    // Ignore storage access errors.
  }
  return 'system';
}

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
 * 已登录并处于主控制台时，由 {@link ConsoleDashboard} 统一渲染顶置悬浮胶囊导览，避免重复双顶栏；
 * 未登录、OAuth2 授权确认、加载与报错兜底态则渲染独立门户极简顶栏。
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
  const [theme, setTheme] = React.useState<ThemeMode>(() => readInitialTheme());

  React.useEffect(() => {
    const root = document.documentElement;
    if (theme === 'system') {
      root.removeAttribute('data-theme');
    } else {
      root.setAttribute('data-theme', theme);
    }
    try {
      window.localStorage.setItem(THEME_STORAGE_KEY, theme);
    } catch {
      // Ignore storage access errors.
    }
  }, [theme]);

  const boot = React.useCallback(async () => {
    setBooting(true);
    setBootError('');
    try {
      const p = await hubApi.getServerPolicy();
      setPolicy(p);

      const saved = getSavedSessionMeta();
      if (saved.refreshToken) {
        try {
          await hubApi.refreshSession();
          const updated = getSavedSessionMeta();
          if (updated.user) {
            setUser(updated.user);
          }
        } catch {
          clearPersistedTokens();
        }
      }
    } catch (err) {
      setBootError(err instanceof Error ? err.message : '无法连接 VerdorHub 服务');
    } finally {
      setBooting(false);
    }
  }, []);

  React.useEffect(() => {
    void boot();
  }, [boot]);

  const cycleTheme = () => {
    setTheme((prev) => (prev === 'system' ? 'light' : prev === 'light' ? 'dark' : 'system'));
  };

  const showDashboard = !booting && !bootError && Boolean(policy) && Boolean(user) && !(oauthMode && oauthParams);

  if (showDashboard && policy && user) {
    return (
      <ConsoleDashboard
        policy={policy}
        user={user}
        theme={theme}
        onCycleTheme={cycleTheme}
        pairingBanner={
          pairingFragment ? (
            <PairingHashBanner pairingCode={pairingFragment} onDismiss={() => setPairingFragment('')} />
          ) : null
        }
        onLogout={() => {
          void hubApi.logout();
          setUser(null);
        }}
      />
    );
  }

  const hostLabel = typeof window !== 'undefined' ? window.location.host : 'verdor-hub';

  return (
    <div className="flex min-h-screen flex-col px-4 py-6 sm:px-8">
      {/* 独立安全闸 / OAuth2 授权极简顶栏 */}
      <header className="mx-auto mb-6 flex w-full max-w-[1120px] items-center justify-between gap-4">
        <BrandLockup />
        <div className="flex items-center gap-3">
          <span className="mono hidden text-xs sm:inline" style={{ color: 'var(--text-muted)' }}>
            {hostLabel}
            {policy?.hubVersion ? ` · v${policy.hubVersion}` : ''}
          </span>
          <ThemeToggleButton theme={theme} onCycle={cycleTheme} />
        </div>
      </header>

      <main className="mx-auto flex w-full max-w-[1120px] flex-1 flex-col items-center justify-center pb-10">
        {pairingFragment && (
          <div className="w-full max-w-[548px]">
            <PairingHashBanner pairingCode={pairingFragment} onDismiss={() => setPairingFragment('')} />
          </div>
        )}

        {booting ? (
          <div className="flex flex-col items-center gap-3 py-16 text-sm" style={{ color: 'var(--text-muted)' }}>
            <span className="hub-led hub-led-online hub-led-breathing" />
            <span>正在连接 VerdorHub 服务…</span>
          </div>
        ) : bootError || !policy ? (
          <div
            className="w-full max-w-[460px] rounded-2xl border p-6 space-y-4"
            style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--danger-border)', boxShadow: 'var(--shadow-card)' }}
          >
            <div className="flex items-start gap-3">
              <ShieldAlert className="mt-0.5 h-5 w-5 shrink-0" style={{ color: 'var(--danger)' }} />
              <div className="space-y-1">
                <div className="text-sm font-semibold" style={{ color: 'var(--text-primary)' }}>
                  暂时无法连接 VerdorHub 服务
                </div>
                <p className="text-xs leading-relaxed" style={{ color: 'var(--text-muted)' }}>
                  {bootError || '服务策略读取失败，请确认实例已启动并刷新重试。'}
                </p>
              </div>
            </div>
            <button type="button" onClick={() => void boot()} className="hub-btn-secondary">
              <RefreshCw className="h-3.5 w-3.5" />
              <span>重新连接</span>
            </button>
          </div>
        ) : !user ? (
          <div className="w-full space-y-4">
            {oauthMode && (
              <div
                className="mx-auto max-w-[440px] rounded-xl border px-4 py-3 text-xs"
                style={{ backgroundColor: 'var(--accent-soft)', borderColor: 'var(--accent-border)', color: 'var(--accent)' }}
              >
                正在为外部控制端办理 OAuth2 授权，请先完成主账号登录与二步验证。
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
        ) : null}
      </main>
    </div>
  );
};
