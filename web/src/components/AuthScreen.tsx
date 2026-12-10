import React from 'react';
import { Fingerprint, KeyRound, Lock, ShieldCheck, Smartphone } from 'lucide-react';
import {
  hubApi,
  HubRpcError,
  isPasskeySupported,
  persistTokens,
  runPasskeyAssertion,
  runPasskeyRegistration,
  type AuthTokens,
  type MfaMethod,
  type ServerPolicy,
  type TotpEnrollment,
} from '../api/hub';
import { QrMatrixSvg } from './QrMatrixSvg';

// ==============================
// 私有组件属性与四阶段状态机类型
// ==============================

interface AuthScreenProps {
  policy: ServerPolicy;                   // 实例策略摘要（决定是否开放注册与 Passkey 可用性）
  onAuthenticated: (tokens: AuthTokens) => void; // 认证及必要 MFA 绑定/核验完成后的回调
}

type Stage =
  | { kind: 'credentials'; mode: 'login' | 'register' }
  | { kind: 'mfa_verify'; mfaToken: string; methods: MfaMethod[] }
  | { kind: 'mfa_enroll'; mfaToken: string; methods: MfaMethod[] }
  | { kind: 'recovery_codes'; codes: string[]; tokens: AuthTokens };

// ==============================
// 导出登录、注册与 MFA 流程组件
// ==============================

/**
 * VerdorHub 管理员认证与强制二次验证（MFA）交互视图。
 *
 * @remarks
 * 依据 `design/0033` 与 `spec/0007` 承接四阶段状态迁移：
 * 1. `credentials`：账号密码登录，或在 `REGISTRATION_MODE_OPEN` 下自助注册；
 * 2. `mfa_enroll`：强制 MFA 策略下首次绑定 Passkey 或 TOTP（`scope=mfa_enroll`）；
 * 3. `mfa_verify`：已绑因子账号执行 Passkey、TOTP 或备用恢复码二次验证（`scope=mfa_verify`）；
 * 4. `recovery_codes`：首次启用 MFA 时一次性展示 10 组高熵备用恢复码。
 */
export const AuthScreen: React.FC<AuthScreenProps> = ({ policy, onAuthenticated }) => {
  const [stage, setStage] = React.useState<Stage>({ kind: 'credentials', mode: 'login' });
  const [username, setUsername] = React.useState('');
  const [password, setPassword] = React.useState('');
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState('');

  // MFA enroll & verify state
  const [totpSetup, setTotpSetup] = React.useState<TotpEnrollment | null>(null);
  const [otpCode, setOtpCode] = React.useState('');
  const [recoveryInput, setRecoveryInput] = React.useState('');
  const [passkeyLabel, setPasskeyLabel] = React.useState('我的通行密钥');
  const [verifyTab, setVerifyTab] = React.useState<'totp' | 'passkey' | 'recovery'>('totp');

  const canRegister = policy.registrationMode === 'REGISTRATION_MODE_OPEN';
  const passkeyBrowserReady = policy.passkeyEnabled && isPasskeySupported();

  const handleCredentialsSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    setBusy(true);
    try {
      if (stage.kind === 'credentials' && stage.mode === 'register') {
        const res = await hubApi.register(username.trim(), password);
        if (res.tokens) {
          persistTokens(res.tokens);
          onAuthenticated(res.tokens);
          return;
        }
        // 强制 MFA 模式下注册仅建账号，随即登录进入首次绑定流
      }
      const res = await hubApi.login(username.trim(), password);
      if (res.tokens) {
        persistTokens(res.tokens);
        onAuthenticated(res.tokens);
        return;
      }
      const methods = res.availableMethods ?? [];
      if (res.mfaSetupRequired && res.mfaToken) {
        setStage({ kind: 'mfa_enroll', mfaToken: res.mfaToken, methods });
        setOtpCode('');
        setTotpSetup(null);
        return;
      }
      if (res.mfaRequired && res.mfaToken) {
        if (methods.includes('MFA_METHOD_PASSKEY') && passkeyBrowserReady) {
          setVerifyTab('passkey');
        } else if (methods.includes('MFA_METHOD_TOTP')) {
          setVerifyTab('totp');
        } else {
          setVerifyTab('recovery');
        }
        setStage({ kind: 'mfa_verify', mfaToken: res.mfaToken, methods });
        setOtpCode('');
        setRecoveryInput('');
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '登录失败');
    } finally {
      setBusy(false);
    }
  };

  const handleStartTotpEnroll = async () => {
    if (stage.kind !== 'mfa_enroll') return;
    setError('');
    setBusy(true);
    try {
      const setup = await hubApi.beginTotpEnroll(stage.mfaToken);
      setTotpSetup(setup);
    } catch (err) {
      setError(err instanceof Error ? err.message : '无法生成验证器密钥');
    } finally {
      setBusy(false);
    }
  };

  const handleConfirmTotpEnroll = async (e: React.FormEvent) => {
    e.preventDefault();
    if (stage.kind !== 'mfa_enroll') return;
    setError('');
    setBusy(true);
    try {
      const res = await hubApi.confirmTotpEnroll(otpCode.trim(), stage.mfaToken);
      if (!res.tokens) {
        throw new Error('绑定成功，请重新登录');
      }
      persistTokens(res.tokens);
      if (res.recoveryCodes && res.recoveryCodes.length > 0) {
        setStage({ kind: 'recovery_codes', codes: res.recoveryCodes, tokens: res.tokens });
      } else {
        onAuthenticated(res.tokens);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '验证失败');
      if (err instanceof HubRpcError && err.message.includes('失效')) {
        setStage({ kind: 'credentials', mode: 'login' });
      }
    } finally {
      setBusy(false);
    }
  };

  const handleEnrollPasskey = async () => {
    if (stage.kind !== 'mfa_enroll') return;
    setError('');
    setBusy(true);
    try {
      const ch = await hubApi.beginPasskeyRegister(passkeyLabel.trim() || '通行密钥', stage.mfaToken);
      const credJson = await runPasskeyRegistration(ch.optionsJson);
      const res = await hubApi.finishPasskeyRegister(
        ch.challengeId,
        passkeyLabel.trim() || '通行密钥',
        credJson,
        stage.mfaToken,
      );
      if (!res.tokens) {
        throw new Error('通行密钥已添加，请重新登录');
      }
      persistTokens(res.tokens);
      if (res.recoveryCodes && res.recoveryCodes.length > 0) {
        setStage({ kind: 'recovery_codes', codes: res.recoveryCodes, tokens: res.tokens });
      } else {
        onAuthenticated(res.tokens);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '生物识别创建未完成');
    } finally {
      setBusy(false);
    }
  };

  const handleVerifySubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (stage.kind !== 'mfa_verify') return;
    setError('');
    setBusy(true);
    try {
      const res =
        verifyTab === 'recovery'
          ? await hubApi.verifyRecoveryCode(recoveryInput.trim(), stage.mfaToken)
          : await hubApi.verifyTotp(otpCode.trim(), stage.mfaToken);
      persistTokens(res.tokens);
      onAuthenticated(res.tokens);
    } catch (err) {
      setError(err instanceof Error ? err.message : '二次验证失败');
      if (err instanceof HubRpcError && err.message.includes('失效')) {
        setStage({ kind: 'credentials', mode: 'login' });
      }
    } finally {
      setBusy(false);
    }
  };

  const handlePasskeyVerify = async () => {
    if (stage.kind !== 'mfa_verify') return;
    setError('');
    setBusy(true);
    try {
      const ch = await hubApi.beginPasskeyLogin(stage.mfaToken);
      const assertionJson = await runPasskeyAssertion(ch.optionsJson);
      const res = await hubApi.finishPasskeyLogin(ch.challengeId, assertionJson, stage.mfaToken);
      persistTokens(res.tokens);
      onAuthenticated(res.tokens);
    } catch (err) {
      setError(err instanceof Error ? err.message : '通行密钥验证失败');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      className="mx-auto mt-8 w-full max-w-md rounded-2xl border p-6 shadow-sm"
      style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
    >
      {stage.kind === 'credentials' && (
        <form onSubmit={handleCredentialsSubmit} className="space-y-4">
          <div className="space-y-1">
            <h2 className="text-lg font-semibold">
              {stage.mode === 'login' ? '登录 VerdorHub 控制台' : '注册新账号'}
            </h2>
            <p className="text-sm" style={{ color: 'var(--text-muted)' }}>
              {policy.registrationMode === 'REGISTRATION_MODE_CLOSED_SINGLE_OWNER'
                ? '本实例仅允许主账号登录管理在线节点、签发节点接入链接与控制端授权'
                : '登录账号后可管理名下节点、签发节点接入链接并授权控制端'}
            </p>
          </div>

          {canRegister && (
            <div
              className="grid grid-cols-2 gap-1 rounded-xl p-1"
              style={{ backgroundColor: 'var(--surface-subtle)' }}
            >
              {(['login', 'register'] as const).map((m) => (
                <button
                  key={m}
                  type="button"
                  onClick={() => {
                    setError('');
                    setStage({ kind: 'credentials', mode: m });
                  }}
                  className="rounded-lg py-1.5 text-xs font-medium cursor-pointer"
                  style={{
                    backgroundColor: stage.mode === m ? 'var(--surface)' : 'transparent',
                    color: stage.mode === m ? 'var(--text)' : 'var(--text-muted)',
                  }}
                >
                  {m === 'login' ? '账号登录' : '注册新账号'}
                </button>
              ))}
            </div>
          )}

          <div className="space-y-3">
            <label className="block space-y-1">
              <span className="text-xs font-medium" style={{ color: 'var(--text-muted)' }}>
                用户名
              </span>
              <input
                type="text"
                autoComplete="username"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="请输入用户名"
                className="w-full rounded-xl border px-3 py-2 text-sm outline-none"
                style={{
                  backgroundColor: 'var(--bg)',
                  borderColor: 'var(--border)',
                  color: 'var(--text)',
                }}
              />
            </label>

            <label className="block space-y-1">
              <span className="text-xs font-medium" style={{ color: 'var(--text-muted)' }}>
                密码
              </span>
              <input
                type="password"
                autoComplete={stage.mode === 'login' ? 'current-password' : 'new-password'}
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="至少 8 位密码"
                className="w-full rounded-xl border px-3 py-2 text-sm outline-none"
                style={{
                  backgroundColor: 'var(--bg)',
                  borderColor: 'var(--border)',
                  color: 'var(--text)',
                }}
              />
            </label>
          </div>

          {error && (
            <div
              className="rounded-xl px-3 py-2 text-xs"
              style={{ backgroundColor: 'var(--danger-soft)', color: 'var(--danger)' }}
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={busy}
            className="flex w-full items-center justify-center gap-2 rounded-xl py-2.5 text-sm font-medium text-white cursor-pointer disabled:opacity-60"
            style={{ backgroundColor: 'var(--accent)' }}
          >
            <Lock className="h-4 w-4" />
            {busy ? '正在验证…' : stage.mode === 'login' ? '继续' : '创建账号并继续'}
          </button>
        </form>
      )}

      {stage.kind === 'mfa_enroll' && (
        <div className="space-y-4">
          <div className="space-y-1">
            <h2 className="flex items-center gap-2 text-lg font-semibold">
              <ShieldCheck className="h-5 w-5" style={{ color: 'var(--accent)' }} />
              完成安全二次验证绑定
            </h2>
            <p className="text-sm" style={{ color: 'var(--text-muted)' }}>
              当前实例要求启用二步验证后才能进入控制台，请绑定手机验证器或生物识别通行密钥。
            </p>
          </div>

          {!totpSetup ? (
            <div className="space-y-3">
              {passkeyBrowserReady && (
                <div
                  className="space-y-2 rounded-xl border p-3.5"
                  style={{ borderColor: 'var(--border)', backgroundColor: 'var(--surface-subtle)' }}
                >
                  <div className="flex items-center gap-2 text-sm font-medium">
                    <Fingerprint className="h-4 w-4" style={{ color: 'var(--accent)' }} />
                    绑定生物识别通行密钥（推荐）
                  </div>
                  <input
                    type="text"
                    value={passkeyLabel}
                    onChange={(e) => setPasskeyLabel(e.target.value)}
                    placeholder="设备名称（如 MacBook Touch ID）"
                    className="w-full rounded-lg border px-2.5 py-1.5 text-xs outline-none"
                    style={{ backgroundColor: 'var(--surface)', borderColor: 'var(--border)' }}
                  />
                  <button
                    type="button"
                    disabled={busy}
                    onClick={handleEnrollPasskey}
                    className="w-full rounded-lg py-2 text-xs font-medium text-white cursor-pointer disabled:opacity-60"
                    style={{ backgroundColor: 'var(--accent)' }}
                  >
                    {busy ? '正在呼起系统验证…' : '添加生物识别通行密钥'}
                  </button>
                </div>
              )}

              <button
                type="button"
                disabled={busy}
                onClick={handleStartTotpEnroll}
                className="flex w-full items-center justify-center gap-2 rounded-xl border py-2.5 text-sm font-medium cursor-pointer"
                style={{ borderColor: 'var(--border)', backgroundColor: 'var(--bg)' }}
              >
                <Smartphone className="h-4 w-4" />
                使用验证器 App 扫码绑定（TOTP）
              </button>
            </div>
          ) : (
            <form onSubmit={handleConfirmTotpEnroll} className="space-y-4">
              <div className="flex flex-col items-center gap-3 rounded-xl p-4" style={{ backgroundColor: 'var(--surface-subtle)' }}>
                <QrMatrixSvg value={totpSetup.otpauthUri} />
                <div className="text-center text-xs" style={{ color: 'var(--text-muted)' }}>
                  或手动输入密钥：
                  <code className="select-text ml-1 font-mono font-semibold" style={{ color: 'var(--text)' }}>
                    {totpSetup.secretBase32}
                  </code>
                </div>
              </div>

              <label className="block space-y-1">
                <span className="text-xs font-medium" style={{ color: 'var(--text-muted)' }}>
                  输入验证器显示的 6 位动态码
                </span>
                <input
                  type="text"
                  inputMode="numeric"
                  autoComplete="one-time-code"
                  required
                  value={otpCode}
                  onChange={(e) => setOtpCode(e.target.value)}
                  placeholder="000000"
                  className="w-full rounded-xl border px-3 py-2 text-center font-mono text-base tracking-widest outline-none"
                  style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
                />
              </label>

              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={() => setTotpSetup(null)}
                  className="rounded-xl border px-3 py-2 text-xs cursor-pointer"
                  style={{ borderColor: 'var(--border)' }}
                >
                  返回
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="flex-1 rounded-xl py-2 text-sm font-medium text-white cursor-pointer disabled:opacity-60"
                  style={{ backgroundColor: 'var(--accent)' }}
                >
                  {busy ? '正在确认…' : '确认启用'}
                </button>
              </div>
            </form>
          )}

          {error && (
            <div
              className="rounded-xl px-3 py-2 text-xs"
              style={{ backgroundColor: 'var(--danger-soft)', color: 'var(--danger)' }}
            >
              {error}
            </div>
          )}
        </div>
      )}

      {stage.kind === 'mfa_verify' && (
        <div className="space-y-4">
          <div className="space-y-1">
            <h2 className="text-lg font-semibold">二步身份核验</h2>
            <p className="text-sm" style={{ color: 'var(--text-muted)' }}>
              请选择一种已绑定的方式完成本次管理员登录验证。
            </p>
          </div>

          <div className="flex flex-wrap gap-1.5">
            {stage.methods.includes('MFA_METHOD_PASSKEY') && passkeyBrowserReady && (
              <button
                type="button"
                onClick={() => {
                  setError('');
                  setVerifyTab('passkey');
                }}
                className="rounded-lg border px-2.5 py-1 text-xs cursor-pointer"
                style={{
                  borderColor: verifyTab === 'passkey' ? 'var(--accent)' : 'var(--border)',
                  backgroundColor: verifyTab === 'passkey' ? 'var(--accent-soft)' : 'transparent',
                }}
              >
                通行密钥
              </button>
            )}
            {stage.methods.includes('MFA_METHOD_TOTP') && (
              <button
                type="button"
                onClick={() => {
                  setError('');
                  setVerifyTab('totp');
                }}
                className="rounded-lg border px-2.5 py-1 text-xs cursor-pointer"
                style={{
                  borderColor: verifyTab === 'totp' ? 'var(--accent)' : 'var(--border)',
                  backgroundColor: verifyTab === 'totp' ? 'var(--accent-soft)' : 'transparent',
                }}
              >
                验证器动态码
              </button>
            )}
            <button
              type="button"
              onClick={() => {
                setError('');
                setVerifyTab('recovery');
              }}
              className="rounded-lg border px-2.5 py-1 text-xs cursor-pointer"
              style={{
                borderColor: verifyTab === 'recovery' ? 'var(--accent)' : 'var(--border)',
                backgroundColor: verifyTab === 'recovery' ? 'var(--accent-soft)' : 'transparent',
              }}
            >
              备用恢复码
            </button>
          </div>

          {verifyTab === 'passkey' ? (
            <div className="space-y-3">
              <button
                type="button"
                disabled={busy}
                onClick={handlePasskeyVerify}
                className="flex w-full items-center justify-center gap-2 rounded-xl py-2.5 text-sm font-medium text-white cursor-pointer disabled:opacity-60"
                style={{ backgroundColor: 'var(--accent)' }}
              >
                <Fingerprint className="h-4 w-4" />
                {busy ? '等待设备验证…' : '使用生物识别通行密钥登录'}
              </button>
            </div>
          ) : (
            <form onSubmit={handleVerifySubmit} className="space-y-3">
              <label className="block space-y-1">
                <span className="text-xs font-medium" style={{ color: 'var(--text-muted)' }}>
                  {verifyTab === 'totp' ? '输入 6 位验证器动态码' : '输入 8 位一次性备用恢复码'}
                </span>
                <input
                  type="text"
                  required
                  value={verifyTab === 'totp' ? otpCode : recoveryInput}
                  onChange={(e) =>
                    verifyTab === 'totp' ? setOtpCode(e.target.value) : setRecoveryInput(e.target.value)
                  }
                  placeholder={verifyTab === 'totp' ? '000000' : 'XXXX-XXXX'}
                  className="w-full rounded-xl border px-3 py-2 text-center font-mono text-base tracking-widest outline-none"
                  style={{ backgroundColor: 'var(--bg)', borderColor: 'var(--border)' }}
                />
              </label>
              <button
                type="submit"
                disabled={busy}
                className="w-full rounded-xl py-2.5 text-sm font-medium text-white cursor-pointer disabled:opacity-60"
                style={{ backgroundColor: 'var(--accent)' }}
              >
                {busy ? '正在核验…' : '验证并进入'}
              </button>
            </form>
          )}

          {error && (
            <div
              className="rounded-xl px-3 py-2 text-xs"
              style={{ backgroundColor: 'var(--danger-soft)', color: 'var(--danger)' }}
            >
              {error}
            </div>
          )}

          <button
            type="button"
            onClick={() => {
              setError('');
              setStage({ kind: 'credentials', mode: 'login' });
            }}
            className="text-xs underline cursor-pointer"
            style={{ color: 'var(--text-muted)' }}
          >
            切换账号重新登录
          </button>
        </div>
      )}

      {stage.kind === 'recovery_codes' && (
        <div className="space-y-4">
          <div className="space-y-1">
            <h2 className="flex items-center gap-2 text-lg font-semibold">
              <KeyRound className="h-5 w-5" style={{ color: 'var(--accent)' }} />
              请妥善保存一次性备用恢复码
            </h2>
            <p className="text-sm" style={{ color: 'var(--text-muted)' }}>
              以下恢复码仅展示这一次。手机或硬件密钥遗失时，每组恢复码可应急登录一次。
            </p>
          </div>
          <div
            className="select-text grid grid-cols-2 gap-2 rounded-xl border p-3 font-mono text-sm"
            style={{ backgroundColor: 'var(--surface-subtle)', borderColor: 'var(--border)' }}
          >
            {stage.codes.map((c) => (
              <div key={c} className="rounded px-2 py-1 text-center" style={{ backgroundColor: 'var(--surface)' }}>
                {c}
              </div>
            ))}
          </div>
          <button
            type="button"
            onClick={() => onAuthenticated(stage.tokens)}
            className="w-full rounded-xl py-2.5 text-sm font-medium text-white cursor-pointer"
            style={{ backgroundColor: 'var(--accent)' }}
          >
            我已妥善保存，进入控制台
          </button>
        </div>
      )}
    </div>
  );
};
