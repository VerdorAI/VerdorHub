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
import { PairingHashBanner } from './components/PairingHashBanner';

function extractInitialPairingFragment(): string {
  if (typeof window === 'undefined') return '';
  const hash = window.location.hash.replace(/^#/, '').trim();
  if (hash.startsWith('vhubp_')) {
    try {
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
    } catch {
      // Ignore history errors.
    }
    return hash;
  }
  return '';
}

export const App: React.FC = () => {
  const [policy, setPolicy] = React.useState<ServerPolicy | null>(null);
  const [user, setUser] = React.useState<UserProfile | null>(null);
  const [booting, setBooting] = React.useState(true);
  const [bootError, setBootError] = React.useState('');
  const [pairingFragment, setPairingFragment] = React.useState<string>(() => extractInitialPairingFragment());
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
                零知识加密中继 · 客户端配对密钥中心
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
          <AuthScreen
            policy={policy}
            onAuthenticated={(tokens) => {
              if (tokens.user) {
                setUser(tokens.user);
              }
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
