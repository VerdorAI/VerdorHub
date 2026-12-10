/**
 * `[Web]` VerdorHub 管理员认证与强制二次验证（MFA）独立安全闸组件。
 *
 * @remarks
 * 依据 `design/0033`、`spec/0007` 与方向 B 独立安全闸定稿，承接四阶段状态迁移：
 * 1. `credentials`：账号密码登录，或在 `REGISTRATION_MODE_OPEN` 下自助注册；
 * 2. `mfa_enroll`：强制 MFA 策略下首次绑定 Passkey 或验证器（`scope=mfa_enroll`）；
 * 3. `mfa_verify`：已绑因子账号执行 Passkey、6 格分段动态码或备用恢复码二次验证（`scope=mfa_verify`）；
 * 4. `recovery_codes`：首次启用 MFA 时一次性展示 10 组高熵备用恢复码并支持一键全部复制。
 *
 * @packageDocumentation
 */

import React from 'react';
import { Check, Copy, Fingerprint, KeyRound, Lock, ShieldCheck, Smartphone } from 'lucide-react';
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
import { BrandLockup } from './BrandLockup';
import { QrMatrixSvg } from './QrMatrixSvg';

// ==============================
// 私有组件属性与四阶段状态机类型
// ==============================

interface AuthScreenProps {
  /** 实例策略摘要（决定是否开放注册与 Passkey 可用性）。 */
  policy: ServerPolicy;
  /** 认证及必要 MFA 绑定/核验完成后的回调。 */
  onAuthenticated: (tokens: AuthTokens) => void;
}

type Stage =
  | { kind: 'credentials'; mode: 'login' | 'register' }
  | { kind: 'mfa_verify'; mfaToken: string; methods: MfaMethod[] }
  | { kind: 'mfa_enroll'; mfaToken: string; methods: MfaMethod[] }
  | { kind: 'recovery_codes'; codes: string[]; tokens: AuthTokens };

// ==============================
// 私有 6 格分段动态码输入组件
// ==============================

interface OtpSixCellsProps {
  value: string;
  onChange: (next: string) => void;
  disabled?: boolean;
}

const OtpSixCells: React.FC<OtpSixCellsProps> = ({ value, onChange, disabled }) => {
  const inputRefs = React.useRef<Array<HTMLInputElement | null>>([]);
  const digits = Array.from({ length: 6 }, (_, i) => value[i] ?? '');

  const setDigitAt = (index: number, raw: string) => {
    const cleaned = raw.replace(/\D/g, '');
    if (!cleaned) {
      const nextArr = [...digits];
      nextArr[index] = '';
      onChange(nextArr.join(''));
      return;
    }
    if (cleaned.length > 1) {
      const merged = cleaned.slice(0, 6);
      onChange(merged);
      const focusIdx = Math.min(5, merged.length - 1);
      inputRefs.current[focusIdx]?.focus();
      return;
    }
    const nextArr = [...digits];
    nextArr[index] = cleaned;
    onChange(nextArr.join(''));
    if (index < 5) {
      inputRefs.current[index + 1]?.focus();
    }
  };

  const handleKeyDown = (index: number, e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Backspace' && !digits[index] && index > 0) {
      inputRefs.current[index - 1]?.focus();
    } else if (e.key === 'ArrowLeft' && index > 0) {
      inputRefs.current[index - 1]?.focus();
    } else if (e.key === 'ArrowRight' && index < 5) {
      inputRefs.current[index + 1]?.focus();
    }
  };

  return (
    <div className="hub-otp-grid">
      {digits.map((ch, idx) => (
        <input
          key={idx}
          ref={(el) => {
            inputRefs.current[idx] = el;
          }}
          type="text"
          inputMode="numeric"
          autoComplete={idx === 0 ? 'one-time-code' : 'off'}
          maxLength={6}
          disabled={disabled}
          value={ch}
          aria-label={`动态码第 ${idx + 1} 位`}
          onChange={(e) => setDigitAt(idx, e.target.value)}
          onKeyDown={(e) => handleKeyDown(idx, e)}
          onFocus={(e) => e.currentTarget.select()}
          className="hub-otp-cell"
        />
      ))}
    </div>
  );
};

// ==============================
// 导出登录、注册与 MFA 流程组件
// ==============================

/**
 * 方向 B 独立安全闸风格的 VerdorHub 管理员认证与强制 MFA 交互视图。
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
  const [copiedRecovery, setCopiedRecovery] = React.useState(false);

  const canRegister = policy.registrationMode === 'REGISTRATION_MODE_OPEN';
  const passkeyBrowserReady = policy.passkeyEnabled && isPasskeySupported();
  const hostLabel = typeof window !== 'undefined' ? window.location.host : 'verdor-hub';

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

  const handleCopyRecoveryCodes = async (codes: string[]) => {
    try {
      await navigator.clipboard.writeText(codes.join('\n'));
      setCopiedRecovery(true);
      setTimeout(() => setCopiedRecovery(false), 1800);
    } catch {
      // Ignore clipboard failure.
    }
  };

  return (
    <div
      className="mx-auto w-full max-w-[440px] rounded-2xl border p-6 sm:p-7"
      style={{
        backgroundColor: 'var(--bg-surface)',
        borderColor: 'var(--border-hairline)',
        boxShadow: 'var(--shadow-float)',
      }}
    >
      {/* 卡片顶部锁字与运行模式标识 */}
      <div className="mb-5 flex items-center justify-between gap-3">
        <BrandLockup />
        <span className="hub-pill hub-pill-muted">
          {policy.registrationMode === 'REGISTRATION_MODE_CLOSED_SINGLE_OWNER' ? '单主账号受控' : '多账号开放'}
        </span>
      </div>

      {stage.kind === 'credentials' && (
        <form onSubmit={handleCredentialsSubmit} className="space-y-4">
          <div>
            <h2 className="text-[19px] font-bold" style={{ color: 'var(--text-primary)' }}>
              {stage.mode === 'login' ? '登录私有中继控制台' : '注册主账号'}
            </h2>
            <p className="mt-1 text-[13px]" style={{ color: 'var(--text-muted)' }}>
              实例 <span className="mono">{hostLabel}</span>
              {policy.mfaPolicy === 'MFA_POLICY_REQUIRED' ? ' · 已启用强制二步验证保护' : ''}
            </p>
          </div>

          {/* 方向 B 微缩接线桥接指示带 */}
          <div className="hub-gate-bridge">
            <span className="mono" style={{ color: 'var(--text-secondary)' }}>
              管理终端
            </span>
            <span className="hub-gate-bridge-line" />
            <span className="mono font-semibold" style={{ color: 'var(--accent)' }}>
              TLS 1.3 · 零明文
            </span>
            <span className="hub-gate-bridge-line" />
            <span className="mono" style={{ color: 'var(--text-secondary)' }}>
              盲转发核
            </span>
          </div>

          {canRegister && (
            <div
              className="grid grid-cols-2 gap-1 rounded-xl border p-1"
              style={{ backgroundColor: 'var(--bg-subtle)', borderColor: 'var(--border-hairline)' }}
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
                    backgroundColor: stage.mode === m ? 'var(--bg-surface)' : 'transparent',
                    color: stage.mode === m ? 'var(--text-primary)' : 'var(--text-muted)',
                    boxShadow: stage.mode === m ? '0 1px 2px rgba(30,29,26,0.06)' : 'none',
                  }}
                >
                  {m === 'login' ? '账号登录' : '注册新账号'}
                </button>
              ))}
            </div>
          )}

          <div className="space-y-3.5">
            <label className="block space-y-1.5">
              <span className="block text-xs font-medium" style={{ color: 'var(--text-secondary)' }}>
                主账号名
              </span>
              <input
                type="text"
                autoComplete="username"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="请输入用户名"
                className="hub-input mono"
              />
            </label>

            <label className="block space-y-1.5">
              <span className="block text-xs font-medium" style={{ color: 'var(--text-secondary)' }}>
                登录密码
              </span>
              <input
                type="password"
                autoComplete={stage.mode === 'login' ? 'current-password' : 'new-password'}
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="至少 8 位密码"
                className="hub-input"
              />
            </label>
          </div>

          {error && (
            <div
              className="rounded-xl border px-3.5 py-2.5 text-xs"
              style={{ backgroundColor: 'var(--danger-soft)', borderColor: 'var(--danger-border)', color: 'var(--danger)' }}
            >
              {error}
            </div>
          )}

          <button type="submit" disabled={busy} className="hub-btn-primary w-full" style={{ height: '40px', borderRadius: '10px' }}>
            <Lock className="h-4 w-4" />
            <span>{busy ? '正在验证…' : stage.mode === 'login' ? '继续并验证身份' : '创建账号并继续'}</span>
          </button>

          <p className="pt-1 text-center text-xs" style={{ color: 'var(--text-muted)' }}>
            零知识盲转发运行中 · 中继节点不解密也不留存您的工作区明文
          </p>
        </form>
      )}

      {stage.kind === 'mfa_enroll' && (
        <div className="space-y-4">
          <div className="space-y-1">
            <h2 className="flex items-center gap-2 text-[17px] font-bold">
              <ShieldCheck className="h-5 w-5" style={{ color: 'var(--accent)' }} />
              <span>完成安全二次验证绑定</span>
            </h2>
            <p className="text-[13px]" style={{ color: 'var(--text-muted)' }}>
              当前实例要求启用二步验证后才能进入控制台，请绑定生物识别通行密钥或验证器应用。
            </p>
          </div>

          {!totpSetup ? (
            <div className="space-y-3">
              {passkeyBrowserReady && (
                <div
                  className="space-y-2.5 rounded-xl border p-4"
                  style={{ borderColor: 'var(--border-hairline)', backgroundColor: 'var(--bg-subtle-alt)' }}
                >
                  <div className="flex items-center justify-between gap-2 text-[13.5px] font-semibold">
                    <span className="inline-flex items-center gap-2">
                      <Fingerprint className="h-4 w-4" style={{ color: 'var(--accent)' }} />
                      生物识别通行密钥
                    </span>
                    <span className="hub-pill hub-pill-online">推荐</span>
                  </div>
                  <input
                    type="text"
                    value={passkeyLabel}
                    onChange={(e) => setPasskeyLabel(e.target.value)}
                    placeholder="设备名称（如 MacBook Touch ID）"
                    className="hub-input"
                    style={{ height: '34px', fontSize: '12.5px' }}
                  />
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => void handleEnrollPasskey()}
                    className="hub-btn-primary w-full"
                    style={{ height: '34px' }}
                  >
                    {busy ? '正在呼起系统验证…' : '添加生物识别通行密钥'}
                  </button>
                </div>
              )}

              <button
                type="button"
                disabled={busy}
                onClick={() => void handleStartTotpEnroll()}
                className="hub-btn-secondary w-full"
                style={{ height: '38px' }}
              >
                <Smartphone className="h-4 w-4" />
                <span>使用验证器应用扫码绑定（TOTP）</span>
              </button>
            </div>
          ) : (
            <form onSubmit={handleConfirmTotpEnroll} className="space-y-4">
              <div
                className="flex flex-col items-center gap-3 rounded-xl border p-4"
                style={{ backgroundColor: 'var(--bg-subtle-alt)', borderColor: 'var(--border-hairline)' }}
              >
                <QrMatrixSvg value={totpSetup.otpauthUri} />
                <div className="text-center text-xs" style={{ color: 'var(--text-muted)' }}>
                  或手动输入密钥：
                  <code className="mono select-text ml-1 font-semibold" style={{ color: 'var(--text-primary)' }}>
                    {totpSetup.secretBase32}
                  </code>
                </div>
              </div>

              <div className="space-y-1.5">
                <span className="block text-xs font-medium" style={{ color: 'var(--text-secondary)' }}>
                  输入验证器显示的 6 位动态码
                </span>
                <OtpSixCells value={otpCode} onChange={setOtpCode} disabled={busy} />
              </div>

              <div className="flex gap-2">
                <button type="button" onClick={() => setTotpSetup(null)} className="hub-btn-secondary">
                  返回
                </button>
                <button type="submit" disabled={busy || otpCode.length < 6} className="hub-btn-primary flex-1">
                  {busy ? '正在确认…' : '确认启用'}
                </button>
              </div>
            </form>
          )}

          {error && (
            <div
              className="rounded-xl border px-3.5 py-2.5 text-xs"
              style={{ backgroundColor: 'var(--danger-soft)', borderColor: 'var(--danger-border)', color: 'var(--danger)' }}
            >
              {error}
            </div>
          )}
        </div>
      )}

      {stage.kind === 'mfa_verify' && (
        <div className="space-y-4">
          <div className="space-y-1">
            <h2 className="text-[18px] font-bold">二步身份核验</h2>
            <p className="text-[13px]" style={{ color: 'var(--text-muted)' }}>
              请选择一种已绑定的验证方式完成本次管理员登录。
            </p>
          </div>

          <div
            className="grid gap-1 rounded-xl border p-1"
            style={{
              gridTemplateColumns: `repeat(${(stage.methods.includes('MFA_METHOD_PASSKEY') && passkeyBrowserReady ? 1 : 0) + (stage.methods.includes('MFA_METHOD_TOTP') ? 1 : 0) + 1}, minmax(0, 1fr))`,
              backgroundColor: 'var(--bg-subtle)',
              borderColor: 'var(--border-hairline)',
            }}
          >
            {stage.methods.includes('MFA_METHOD_PASSKEY') && passkeyBrowserReady && (
              <button
                type="button"
                onClick={() => {
                  setError('');
                  setVerifyTab('passkey');
                }}
                className="rounded-lg py-1.5 text-xs font-medium cursor-pointer"
                style={{
                  backgroundColor: verifyTab === 'passkey' ? 'var(--bg-surface)' : 'transparent',
                  color: verifyTab === 'passkey' ? 'var(--text-primary)' : 'var(--text-muted)',
                  boxShadow: verifyTab === 'passkey' ? '0 1px 2px rgba(30,29,26,0.06)' : 'none',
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
                className="rounded-lg py-1.5 text-xs font-medium cursor-pointer"
                style={{
                  backgroundColor: verifyTab === 'totp' ? 'var(--bg-surface)' : 'transparent',
                  color: verifyTab === 'totp' ? 'var(--text-primary)' : 'var(--text-muted)',
                  boxShadow: verifyTab === 'totp' ? '0 1px 2px rgba(30,29,26,0.06)' : 'none',
                }}
              >
                6 位动态码
              </button>
            )}
            <button
              type="button"
              onClick={() => {
                setError('');
                setVerifyTab('recovery');
              }}
              className="rounded-lg py-1.5 text-xs font-medium cursor-pointer"
              style={{
                backgroundColor: verifyTab === 'recovery' ? 'var(--bg-surface)' : 'transparent',
                color: verifyTab === 'recovery' ? 'var(--text-primary)' : 'var(--text-muted)',
                boxShadow: verifyTab === 'recovery' ? '0 1px 2px rgba(30,29,26,0.06)' : 'none',
              }}
            >
              备用恢复码
            </button>
          </div>

          {verifyTab === 'passkey' ? (
            <div className="space-y-3">
              <div
                className="flex items-center justify-between gap-3 rounded-xl border px-3.5 py-3"
                style={{ backgroundColor: 'var(--bg-subtle-alt)', borderColor: 'var(--border-hairline)' }}
              >
                <div>
                  <div className="text-[13px] font-semibold">生物识别或硬件安全钥匙</div>
                  <div className="text-xs" style={{ color: 'var(--text-muted)' }}>
                    点击下方按钮后将唤醒本机通行密钥验证
                  </div>
                </div>
                <Fingerprint className="h-5 w-5 shrink-0" style={{ color: 'var(--accent)' }} />
              </div>
              <button
                type="button"
                disabled={busy}
                onClick={() => void handlePasskeyVerify()}
                className="hub-btn-primary w-full"
                style={{ height: '40px', borderRadius: '10px' }}
              >
                <Fingerprint className="h-4 w-4" />
                <span>{busy ? '等待设备验证…' : '使用通行密钥验证并进入'}</span>
              </button>
            </div>
          ) : (
            <form onSubmit={handleVerifySubmit} className="space-y-4">
              {verifyTab === 'totp' ? (
                <div className="space-y-1.5">
                  <span className="block text-xs font-medium" style={{ color: 'var(--text-secondary)' }}>
                    输入 6 位验证器动态码
                  </span>
                  <OtpSixCells value={otpCode} onChange={setOtpCode} disabled={busy} />
                </div>
              ) : (
                <label className="block space-y-1.5">
                  <span className="block text-xs font-medium" style={{ color: 'var(--text-secondary)' }}>
                    输入一次性备用恢复码
                  </span>
                  <input
                    type="text"
                    required
                    value={recoveryInput}
                    onChange={(e) => setRecoveryInput(e.target.value)}
                    placeholder="例如：XXXX-XXXX"
                    className="hub-input mono text-center tracking-widest"
                  />
                </label>
              )}

              <button
                type="submit"
                disabled={busy || (verifyTab === 'totp' && otpCode.length < 6)}
                className="hub-btn-primary w-full"
                style={{ height: '40px', borderRadius: '10px' }}
              >
                {busy ? '正在核验…' : '验证并进入 VerdorHub'}
              </button>
            </form>
          )}

          {error && (
            <div
              className="rounded-xl border px-3.5 py-2.5 text-xs"
              style={{ backgroundColor: 'var(--danger-soft)', borderColor: 'var(--danger-border)', color: 'var(--danger)' }}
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
            <h2 className="flex items-center gap-2 text-[17px] font-bold">
              <KeyRound className="h-5 w-5" style={{ color: 'var(--accent)' }} />
              <span>请妥善保存一次性备用恢复码</span>
            </h2>
            <p className="text-[13px]" style={{ color: 'var(--text-muted)' }}>
              以下恢复码仅展示这一次。设备遗失时，每组恢复码可应急解锁登录一次。
            </p>
          </div>
          <div
            className="select-text grid grid-cols-2 gap-2 rounded-xl border p-3.5 mono text-[13px]"
            style={{ backgroundColor: 'var(--bg-subtle-alt)', borderColor: 'var(--border-hairline)' }}
          >
            {stage.codes.map((c) => (
              <div
                key={c}
                className="rounded-md border px-2 py-1.5 text-center font-semibold"
                style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-hairline)' }}
              >
                {c}
              </div>
            ))}
          </div>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => void handleCopyRecoveryCodes(stage.codes)}
              className="hub-btn-secondary"
              style={{ height: '38px' }}
            >
              {copiedRecovery ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              <span>{copiedRecovery ? '已全部复制' : '复制全部'}</span>
            </button>
            <button
              type="button"
              onClick={() => onAuthenticated(stage.tokens)}
              className="hub-btn-primary flex-1"
              style={{ height: '38px' }}
            >
              我已妥善保存，进入控制台
            </button>
          </div>
        </div>
      )}
    </div>
  );
};
