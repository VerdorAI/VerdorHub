/**
 * `[Web]` VerdorHub Connect-JSON RPC 客户端、令牌会话管理与浏览器 WebAuthn Passkey 封装。
 *
 * @remarks
 * 本模块运行于浏览器前端沙盒，依据 `design/0004`、`design/0033`、`spec/0007` 与 `spec/0014 §3.5` 实现：
 * - 通过轻量 `fetch`（`Connect-Protocol-Version: 1` + `application/json`）直调 `verdor.hub.v1.*` 接口，
 *   不引入厚重 gRPC-Web 运行时或 `verdor.core.v1` 契约；
 * - 短期 Access Token 仅驻留模块内存变量，Refresh Token（`vhr_`）与脱敏用户资料存 `sessionStorage`，
 *   关闭标签页自动清除，绝不写入 `localStorage`；
 * - 集中执行并发刷新去重（`refreshPromise`）、401 自动续期重试与面向用户自然语言的中文错误映射。
 *
 * @packageDocumentation
 */

// ==============================
// 导出协议枚举与响应类型
// ==============================

/** 实例账号注册策略枚举（对应 `verdor.hub.v1.RegistrationMode`）。 */
export type RegistrationMode =
  | 'REGISTRATION_MODE_UNSPECIFIED'
  | 'REGISTRATION_MODE_OPEN'
  | 'REGISTRATION_MODE_CLOSED_SINGLE_OWNER';

/** 实例二次验证（MFA）强制策略枚举（对应 `verdor.hub.v1.MfaPolicy`）。 */
export type MfaPolicy =
  | 'MFA_POLICY_UNSPECIFIED'
  | 'MFA_POLICY_OPTIONAL'
  | 'MFA_POLICY_REQUIRED';

/** 支持的二次验证方式枚举（对应 `verdor.hub.v1.MfaMethod`）。 */
export type MfaMethod =
  | 'MFA_METHOD_UNSPECIFIED'
  | 'MFA_METHOD_TOTP'
  | 'MFA_METHOD_PASSKEY'
  | 'MFA_METHOD_RECOVERY_CODE';

/** 登录账号脱敏基础档案。 */
export interface UserProfile {
  /** 账号唯一 UUID。 */
  userId: string;
  /** 归一化用户名。 */
  username: string;
  /** 账号角色（`owner` 或 `user`）。 */
  role: string;
}

/** 认证成功后返回的双令牌对与用户档案。 */
export interface AuthTokens {
  /** 短期 JWT Access Token。 */
  accessToken: string;
  /** Access Token 过期时间戳（Unix 毫秒，JSON 整型兼容 string/number）。 */
  accessExpiresMs: string | number;
  /** 可轮换 `vhr_` Refresh Token 明文。 */
  refreshToken: string;
  /** Refresh Token 过期时间戳（Unix 毫秒）。 */
  refreshExpiresMs: string | number;
  /** 关联的账号档案。 */
  user?: UserProfile;
}

/** 服务端公开策略摘要（由 `AuthService/GetServerPolicy` 返回）。 */
export interface ServerPolicy {
  /** 注册开放模式。 */
  registrationMode: RegistrationMode;
  /** 是否已初始化唯一主账号或任意账号。 */
  ownerInitialized: boolean;
  /** VerdorHub 实例版本号。 */
  hubVersion: string;
  /** 实例强制 MFA 策略。 */
  mfaPolicy: MfaPolicy;
  /** 服务端是否已配置有效的 WebAuthn RP 参数。 */
  passkeyEnabled: boolean;
  /** 已配置的 WebAuthn RP ID（未启用时为空字符串）。 */
  webauthnRpId: string;
}

/** 密码校验后的登录响应，按 MFA 策略返回正式双令牌或受限临时票据。 */
export interface LoginResponse {
  /** 免 MFA 放行时的正式双令牌。 */
  tokens?: AuthTokens;
  /** 是否需要进入二次验证步骤（`scope=mfa_verify`）。 */
  mfaRequired?: boolean;
  /** 是否因强制 MFA 且未绑定因子而需先完成首次绑定（`scope=mfa_enroll`）。 */
  mfaSetupRequired?: boolean;
  /** 受限 MFA 临时 JWT 票据。 */
  mfaToken?: string;
  /** 临时票据过期时间戳（Unix 毫秒）。 */
  mfaExpiresMs?: string | number;
  /** 当前可用的二次验证或绑定方式列表。 */
  availableMethods?: MfaMethod[];
}

/** 已绑定的 Passkey 通行密钥脱敏摘要。 */
export interface PasskeyInfo {
  /** Passkey 记录 UUID。 */
  passkeyId: string;
  /** 用户可读设备名称。 */
  label: string;
  /** 注册时间戳（Unix 毫秒）。 */
  createdAtMs: string | number;
  /** 最近一次使用时间戳（Unix 毫秒，0 表示尚未使用）。 */
  lastUsedAtMs: string | number;
}

/** 当前账号的 MFA 绑定状态摘要。 */
export interface MfaStatus {
  /** 当前实例 MFA 策略。 */
  mfaPolicy: MfaPolicy;
  /** 是否已启用验证器应用（TOTP）。 */
  totpEnabled: boolean;
  /** 服务端是否启用 Passkey 能力。 */
  passkeyEnabled: boolean;
  /** 已绑定的 Passkey 列表。 */
  passkeys?: PasskeyInfo[];
  /** 剩余可用的一次性备用恢复码数量。 */
  recoveryCodesRemaining: number;
  /** 当前可用的验证或绑定方式。 */
  availableMethods?: MfaMethod[];
}

/** 启动 TOTP 绑定时返回的一次性密钥与二维码 URI。 */
export interface TotpEnrollment {
  /** 无填充大写 Base32 密钥。 */
  secretBase32: string;
  /** 标准 `otpauth://totp/...` 二维码内容。 */
  otpauthUri: string;
  /** 验证器展示的发行方名称。 */
  issuer: string;
  /** 验证器展示的账号名。 */
  accountName: string;
}

/** Relay 中心长期节点令牌（`vhub_`）脱敏元数据。 */
export interface RelayTokenInfo {
  /** 令牌 UUID。 */
  tokenId: string;
  /** 节点令牌备注名。 */
  label: string;
  /** 脱敏展示前缀（如 `vhub_Ab12Cd34`）。 */
  tokenPrefix: string;
  /** 创建时间戳（Unix 毫秒）。 */
  createdAtMs: string | number;
  /** 过期时间戳（Unix 毫秒，0 表示永不过期）。 */
  expiresAtMs: string | number;
  /** 吊销时间戳（Unix 毫秒，0 表示未吊销）。 */
  revokedAtMs: string | number;
  /** 最近一次活跃使用时间戳（Unix 毫秒）。 */
  lastUsedAtMs: string | number;
}

/** 融合持久化目录与实时在线态的 Daemon 节点视图。 */
export interface NodeInfo {
  /** 节点稳定标识。 */
  daemonId: string;
  /** 宿主机名。 */
  hostname: string;
  /** 操作系统与 CPU 架构（如 `darwin/arm64`）。 */
  osArch: string;
  /** 8 位人类可读短指纹（`XXXX-XXXX`，用于核对 TOFU）。 */
  pubkeyFingerprint: string;
  /** 当前是否持有活跃的控制面 WebSocket 连接。 */
  online: boolean;
  /** 最近活跃时间戳（Unix 毫秒）。 */
  lastSeenUnixMs: string | number;
  /** 关联的 Relay 中心令牌 ID。 */
  relayTokenId: string;
}

/** 守护端一次性临时配对链接（`vhubn_`）脱敏记录。 */
export interface DaemonPairingLinkInfo {
  /** 配对链接 UUID。 */
  linkId: string;
  /** 用户预设的节点备注名。 */
  label: string;
  /** 临时码脱敏前缀（如 `vhubn_Ab12Cd34`）。 */
  codePrefix: string;
  /** 创建时间戳（Unix 毫秒）。 */
  createdAtMs: string | number;
  /** 过期时间戳（Unix 毫秒）。 */
  expiresAtMs: string | number;
  /** 兑换时间戳（Unix 毫秒，0 表示尚未兑换）。 */
  consumedAtMs: string | number;
  /** 主动吊销时间戳（Unix 毫秒，0 表示未作废）。 */
  revokedAtMs: string | number;
  /** 兑换后关联签发的长期 `vhub_` 令牌 ID。 */
  issuedTokenId: string;
}

/** 纯控制端或移动端通过 OAuth2 PKCE 授权的设备会话记录。 */
export interface OAuthGrantInfo {
  /** 授权记录 UUID。 */
  grantId: string;
  /** 公开客户端标识（如 `verdor-desktop` / `verdor-cli` / `verdor-mobile`）。 */
  clientId: string;
  /** 客户端上报的设备名称。 */
  deviceName: string;
  /** 运行平台。 */
  platform: string;
  /** 授权作用域（`relay`）。 */
  scope: string;
  /** 授权创建时间戳（Unix 毫秒）。 */
  createdAtMs: string | number;
  /** 最近使用或刷新时间戳（Unix 毫秒）。 */
  lastUsedAtMs: string | number;
  /** 吊销时间戳（Unix 毫秒，0 表示有效）。 */
  revokedAtMs: string | number;
}

/** 发起 `OAuthService/CreateOAuthAuthorizationCode` 的请求载荷。 */
export interface CreateOAuthAuthorizationCodeInput {
  /** OAuth2 公开客户端标识。 */
  clientId: string;
  /** 回调地址。 */
  redirectUri: string;
  /** PKCE S256 摘要。 */
  codeChallenge: string;
  /** 挑战方法（固定 `S256`）。 */
  codeChallengeMethod: string;
  /** 防 CSRF 状态参数。 */
  state: string;
  /** 请求作用域。 */
  scope: string;
  /** 客户端设备展示名。 */
  deviceName: string;
}

/** `OAuthService/CreateOAuthAuthorizationCode` 返回的授权码与安全回调地址。 */
export interface CreateOAuthAuthorizationCodeResponse {
  /** 120 秒一次性 `vhuba_` 授权码。 */
  code: string;
  /** 已拼接 `?code=...&state=...` 的回调地址。 */
  redirectTo: string;
  /** 授权码过期时间戳（Unix 毫秒）。 */
  expiresAtMs: string | number;
}

/**
 * 表示 Connect-JSON RPC 调用失败的结构化错误。
 *
 * @remarks
 * `message` 已通过内部中文错误映射转为面向用户的自然提示，同时保留底层 `code` 与 HTTP `status`。
 */
export class HubRpcError extends Error {
  /** Connect 错误码（如 `unauthenticated`、`permission_denied`）。 */
  readonly code: string;
  /** HTTP 响应状态码。 */
  readonly status: number;

  constructor(code: string, message: string, status: number) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

// ==============================
// 私有内存令牌状态与底层 RPC 请求实现
// ==============================

const STORAGE_REFRESH_KEY = 'verdor_hub_admin_refresh';
const STORAGE_USER_KEY = 'verdor_hub_admin_user';

let accessTokenMem = '';
let accessExpMs = 0;
let refreshPromise: Promise<AuthTokens> | null = null;

// ==============================
// 导出会话持久化与 RPC 客户端入口
// ==============================

/**
 * 读取当前浏览器标签页 `sessionStorage` 中保存的刷新令牌与脱敏用户信息。
 *
 * @returns 包含 `refreshToken` 与 `user` 的元数据；存储异常时返回空串与 `null`
 */
export function getSavedSessionMeta(): { refreshToken: string; user: UserProfile | null } {
  try {
    const refreshToken = sessionStorage.getItem(STORAGE_REFRESH_KEY) || '';
    const rawUser = sessionStorage.getItem(STORAGE_USER_KEY);
    const user = rawUser ? (JSON.parse(rawUser) as UserProfile) : null;
    return { refreshToken, user };
  } catch {
    return { refreshToken: '', user: null };
  }
}

/**
 * 将新签发的 Access Token 写入内存变量，并将 Refresh Token 与用户档案写入 `sessionStorage`。
 *
 * @remarks
 * 依据 `design/0033` 会话安全边界，Access Token 永不落入 `localStorage` 或 `sessionStorage`。
 *
 * @param tokens - 认证成功后返回的双令牌对
 */
export function persistTokens(tokens: AuthTokens): void {
  accessTokenMem = tokens.accessToken;
  accessExpMs = Number(tokens.accessExpiresMs || 0);
  try {
    sessionStorage.setItem(STORAGE_REFRESH_KEY, tokens.refreshToken);
    if (tokens.user) {
      sessionStorage.setItem(STORAGE_USER_KEY, JSON.stringify(tokens.user));
    }
  } catch {
    // Ignore storage quota errors cleanly.
  }
}

/**
 * 清空内存中的 Access Token 与 `sessionStorage` 中的刷新令牌及用户档案。
 */
export function clearPersistedTokens(): void {
  accessTokenMem = '';
  accessExpMs = 0;
  try {
    sessionStorage.removeItem(STORAGE_REFRESH_KEY);
    sessionStorage.removeItem(STORAGE_USER_KEY);
  } catch {
    // Ignore.
  }
}

// ==============================
// 私有 Connect-JSON 请求与自动续期助手
// ==============================

async function rawCall<TReq, TRes>(
  service: string,
  method: string,
  body: TReq,
  bearerToken?: string,
): Promise<TRes> {
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    'Connect-Protocol-Version': '1',
  };
  if (bearerToken) {
    headers['Authorization'] = `Bearer ${bearerToken}`;
  }
  const resp = await fetch(`/${service}/${method}`, {
    method: 'POST',
    headers,
    body: JSON.stringify(body ?? {}),
  });
  const text = await resp.text();
  let parsed: Record<string, unknown> = {};
  if (text) {
    try {
      parsed = JSON.parse(text) as Record<string, unknown>;
    } catch {
      if (!resp.ok) {
        throw new HubRpcError('unknown', `请求失败（HTTP ${resp.status}）`, resp.status);
      }
    }
  }
  if (!resp.ok) {
    const code = typeof parsed.code === 'string' ? parsed.code : 'unknown';
    const rawMsg = typeof parsed.message === 'string' ? parsed.message : `请求失败（HTTP ${resp.status}）`;
    throw new HubRpcError(code, translateError(code, rawMsg), resp.status);
  }
  return parsed as unknown as TRes;
}

function translateError(code: string, msg: string): string {
  if (msg.includes('invalid credentials') || code === 'unauthenticated') {
    if (msg.includes('mfa code')) return '验证码不正确，请核对后重试';
    if (msg.includes('invalidated')) return '验证会话已失效，请重新登录';
    return '账号或密码不正确，或登录会话已过期';
  }
  if (msg.includes('last') || msg.includes('remaining')) {
    return '当前已开启强制二步验证，至少需保留一种可用验证方式';
  }
  if (msg.includes('registration closed')) {
    return '当前实例已关闭公开注册，请使用管理员账号登录';
  }
  if (msg.includes('already exists') || code === 'already_exists') {
    return '该名称或凭据已存在，请换用其他名称';
  }
  if (code === 'resource_exhausted') {
    return '请求过于频繁，请稍后再试';
  }
  return msg;
}

async function ensureFreshAccessToken(): Promise<string> {
  const now = Date.now();
  if (accessTokenMem && (!accessExpMs || accessExpMs - now > 15_000)) {
    return accessTokenMem;
  }
  const { refreshToken } = getSavedSessionMeta();
  if (!refreshToken) {
    throw new HubRpcError('unauthenticated', '请先登录管理员账号', 401);
  }
  if (!refreshPromise) {
    refreshPromise = rawCall<{ refreshToken: string }, { tokens: AuthTokens }>(
      'verdor.hub.v1.AuthService',
      'RefreshToken',
      { refreshToken },
    )
      .then((res) => {
        persistTokens(res.tokens);
        return res.tokens;
      })
      .catch((err) => {
        clearPersistedTokens();
        throw err;
      })
      .finally(() => {
        refreshPromise = null;
      });
  }
  const tokens = await refreshPromise;
  return tokens.accessToken;
}

async function authedCall<TReq, TRes>(
  service: string,
  method: string,
  body: TReq,
  overrideToken?: string,
): Promise<TRes> {
  if (overrideToken) {
    return rawCall<TReq, TRes>(service, method, body, overrideToken);
  }
  const token = await ensureFreshAccessToken();
  try {
    return await rawCall<TReq, TRes>(service, method, body, token);
  } catch (err) {
    if (err instanceof HubRpcError && err.code === 'unauthenticated') {
      accessTokenMem = '';
      accessExpMs = 0;
      const refreshed = await ensureFreshAccessToken();
      return rawCall<TReq, TRes>(service, method, body, refreshed);
    }
    throw err;
  }
}

// ==============================
// 导出 Connect-JSON RPC 客户端集合
// ==============================

/**
 * VerdorHub 控制面 Connect-JSON RPC 客户端方法集合。
 *
 * @remarks
 * 所有受保护方法自动附带当前有效 `full` Access Token，并在即将过期或遇 `unauthenticated` 时
 * 通过 {@link ensureFreshAccessToken} 合并并发续期；MFA 流程方法支持显式传入 `scopedToken`。
 */
export const hubApi = {
  getServerPolicy: () =>
    rawCall<Record<string, never>, ServerPolicy>('verdor.hub.v1.AuthService', 'GetServerPolicy', {}),

  login: (username: string, password: string) =>
    rawCall<{ username: string; password: string }, LoginResponse>('verdor.hub.v1.AuthService', 'Login', {
      username,
      password,
    }),

  register: (username: string, password: string) =>
    rawCall<{ username: string; password: string }, { tokens?: AuthTokens }>('verdor.hub.v1.AuthService', 'Register', {
      username,
      password,
    }),

  refreshSession: async () => ensureFreshAccessToken(),

  logout: async () => {
    const { refreshToken } = getSavedSessionMeta();
    clearPersistedTokens();
    if (refreshToken) {
      await rawCall('verdor.hub.v1.AuthService', 'Logout', { refreshToken }).catch(() => undefined);
    }
  },

  changePassword: (currentPassword: string, newPassword: string) =>
    authedCall<{ currentPassword: string; newPassword: string }, Record<string, never>>(
      'verdor.hub.v1.AuthService',
      'ChangePassword',
      { currentPassword, newPassword },
    ),

  getMfaStatus: (scopedToken?: string) =>
    authedCall<Record<string, never>, MfaStatus>('verdor.hub.v1.MfaService', 'GetMfaStatus', {}, scopedToken),

  beginTotpEnroll: (scopedToken?: string) =>
    authedCall<Record<string, never>, TotpEnrollment>('verdor.hub.v1.MfaService', 'BeginTotpEnroll', {}, scopedToken),

  confirmTotpEnroll: (code: string, scopedToken?: string) =>
    authedCall<{ code: string }, { tokens?: AuthTokens; recoveryCodes?: string[] }>(
      'verdor.hub.v1.MfaService',
      'ConfirmTotpEnroll',
      { code },
      scopedToken,
    ),

  disableTotp: (currentPassword: string, totpCode: string) =>
    authedCall<{ currentPassword: string; totpCode: string }, Record<string, never>>(
      'verdor.hub.v1.MfaService',
      'DisableTotp',
      { currentPassword, totpCode },
    ),

  verifyTotp: (code: string, mfaToken: string) =>
    authedCall<{ code: string }, { tokens: AuthTokens }>('verdor.hub.v1.MfaService', 'VerifyTotp', { code }, mfaToken),

  verifyRecoveryCode: (code: string, mfaToken: string) =>
    authedCall<{ code: string }, { tokens: AuthTokens }>(
      'verdor.hub.v1.MfaService',
      'VerifyRecoveryCode',
      { code },
      mfaToken,
    ),

  beginPasskeyRegister: (label: string, scopedToken?: string) =>
    authedCall<{ label: string }, { challengeId: string; optionsJson: string }>(
      'verdor.hub.v1.MfaService',
      'BeginPasskeyRegister',
      { label },
      scopedToken,
    ),

  finishPasskeyRegister: (challengeId: string, label: string, credentialJson: string, scopedToken?: string) =>
    authedCall<
      { challengeId: string; label: string; credentialJson: string },
      { passkey: PasskeyInfo; tokens?: AuthTokens; recoveryCodes?: string[] }
    >('verdor.hub.v1.MfaService', 'FinishPasskeyRegister', { challengeId, label, credentialJson }, scopedToken),

  beginPasskeyLogin: (mfaToken: string) =>
    authedCall<Record<string, never>, { challengeId: string; optionsJson: string }>(
      'verdor.hub.v1.MfaService',
      'BeginPasskeyLogin',
      {},
      mfaToken,
    ),

  finishPasskeyLogin: (challengeId: string, credentialJson: string, mfaToken: string) =>
    authedCall<{ challengeId: string; credentialJson: string }, { tokens: AuthTokens }>(
      'verdor.hub.v1.MfaService',
      'FinishPasskeyLogin',
      { challengeId, credentialJson },
      mfaToken,
    ),

  deletePasskey: (passkeyId: string) =>
    authedCall<{ passkeyId: string }, Record<string, never>>('verdor.hub.v1.MfaService', 'DeletePasskey', {
      passkeyId,
    }),

  regenerateRecoveryCodes: (currentPassword: string, totpCode: string) =>
    authedCall<{ currentPassword: string; totpCode: string }, { recoveryCodes: string[] }>(
      'verdor.hub.v1.MfaService',
      'RegenerateRecoveryCodes',
      { currentPassword, totpCode },
    ),

  listRelayTokens: () =>
    authedCall<Record<string, never>, { tokens?: RelayTokenInfo[] }>(
      'verdor.hub.v1.RelayTokenService',
      'ListRelayTokens',
      {},
    ),

  revokeRelayToken: (tokenId: string) =>
    authedCall<{ tokenId: string }, Record<string, never>>('verdor.hub.v1.RelayTokenService', 'RevokeRelayToken', {
      tokenId,
    }),

  listMyNodes: () =>
    authedCall<Record<string, never>, { nodes?: NodeInfo[] }>('verdor.hub.v1.NodeDirectoryService', 'ListMyNodes', {}),

  removeMyNode: (daemonId: string) =>
    authedCall<{ daemonId: string }, Record<string, never>>('verdor.hub.v1.NodeDirectoryService', 'RemoveMyNode', {
      daemonId,
    }),

  createDaemonPairingLink: (label: string, ttlSec: number) =>
    authedCall<{ label: string; ttlSec: number }, { link: DaemonPairingLinkInfo; plaintextCode: string }>(
      'verdor.hub.v1.DaemonPairingService',
      'CreateDaemonPairingLink',
      { label, ttlSec },
    ),

  listDaemonPairingLinks: () =>
    authedCall<Record<string, never>, { links?: DaemonPairingLinkInfo[] }>(
      'verdor.hub.v1.DaemonPairingService',
      'ListDaemonPairingLinks',
      {},
    ),

  revokeDaemonPairingLink: (linkId: string) =>
    authedCall<{ linkId: string }, Record<string, never>>(
      'verdor.hub.v1.DaemonPairingService',
      'RevokeDaemonPairingLink',
      { linkId },
    ),

  createOAuthAuthorizationCode: (input: CreateOAuthAuthorizationCodeInput) =>
    authedCall<CreateOAuthAuthorizationCodeInput, CreateOAuthAuthorizationCodeResponse>(
      'verdor.hub.v1.OAuthService',
      'CreateOAuthAuthorizationCode',
      input,
    ),

  listOAuthGrants: () =>
    authedCall<Record<string, never>, { grants?: OAuthGrantInfo[] }>(
      'verdor.hub.v1.OAuthService',
      'ListOAuthGrants',
      {},
    ),

  revokeOAuthGrant: (grantId: string) =>
    authedCall<{ grantId: string }, Record<string, never>>(
      'verdor.hub.v1.OAuthService',
      'RevokeOAuthGrant',
      { grantId },
    ),
};

// ==============================
// 导出 WebAuthn Passkey 浏览器封装
// ==============================

/**
 * 检查当前浏览器环境是否处于安全上下文并支持 WebAuthn Passkey 凭据接口。
 *
 * @returns 满足 `window.isSecureContext` 且存在 `PublicKeyCredential` 时返回 `true`
 */
export function isPasskeySupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    window.isSecureContext &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator.credentials?.create === 'function'
  );
}

// ==============================
// 私有 Base64URL 编解码助手
// ==============================

function base64UrlToBuffer(b64u: string): ArrayBuffer {
  const padded = b64u.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((b64u.length + 3) % 4);
  const bin = atob(padded);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes.buffer;
}

function bufferToBase64Url(buf: ArrayBuffer | null | undefined): string {
  if (!buf) return '';
  const bytes = new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// ==============================
// 导出 WebAuthn 注册与断言执行函数
// ==============================

/**
 * 调起浏览器生物识别/硬件安全密钥创建新的 Passkey，并序列化为与 `go-webauthn` 兼容的 JSON 字符串。
 *
 * @param optionsJson - 后端 `BeginPasskeyRegister` 返回的标准 `CreationOptions` JSON 文本
 * @returns 序列化后的 `AuthenticatorAttestationResponse` JSON 文本
 * @throws 当用户取消操作或浏览器未返回凭据时抛出错误
 */
export async function runPasskeyRegistration(optionsJson: string): Promise<string> {
  const raw = JSON.parse(optionsJson) as { publicKey?: Record<string, unknown> } & Record<string, unknown>;
  const pk = (raw.publicKey ?? raw) as Record<string, unknown>;
  const pkCred = window.PublicKeyCredential as unknown as {
    parseCreationOptionsFromJSON?: (o: unknown) => PublicKeyCredentialCreationOptions;
  };
  let publicKey: PublicKeyCredentialCreationOptions;
  if (typeof pkCred.parseCreationOptionsFromJSON === 'function') {
    publicKey = pkCred.parseCreationOptionsFromJSON(pk);
  } else {
    const user = pk.user as { id: string; name: string; displayName: string };
    const exclude = Array.isArray(pk.excludeCredentials)
      ? (pk.excludeCredentials as Array<{ id: string; type: PublicKeyCredentialType }>).map((c) => ({
          ...c,
          id: base64UrlToBuffer(c.id),
        }))
      : undefined;
    publicKey = {
      ...(pk as unknown as PublicKeyCredentialCreationOptions),
      challenge: base64UrlToBuffer(String(pk.challenge)),
      user: { ...user, id: base64UrlToBuffer(user.id) },
      excludeCredentials: exclude,
    };
  }
  const cred = (await navigator.credentials.create({ publicKey })) as PublicKeyCredential | null;
  if (!cred) throw new Error('未完成生物识别通行密钥创建');
  const withToJson = cred as PublicKeyCredential & { toJSON?: () => unknown };
  if (typeof withToJson.toJSON === 'function') {
    return JSON.stringify(withToJson.toJSON());
  }
  const resp = cred.response as AuthenticatorAttestationResponse;
  return JSON.stringify({
    id: cred.id,
    rawId: bufferToBase64Url(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    clientExtensionResults: cred.getClientExtensionResults(),
    response: {
      clientDataJSON: bufferToBase64Url(resp.clientDataJSON),
      attestationObject: bufferToBase64Url(resp.attestationObject),
      transports: typeof resp.getTransports === 'function' ? resp.getTransports() : [],
    },
  });
}

/**
 * 调起浏览器 Passkey 登录断言验签，并序列化为与 `go-webauthn` 兼容的 JSON 字符串。
 *
 * @param optionsJson - 后端 `BeginPasskeyLogin` 返回的标准 `RequestOptions` JSON 文本
 * @returns 序列化后的 `AuthenticatorAssertionResponse` JSON 文本
 * @throws 当用户取消操作或浏览器未返回断言时抛出错误
 */
export async function runPasskeyAssertion(optionsJson: string): Promise<string> {
  const raw = JSON.parse(optionsJson) as { publicKey?: Record<string, unknown> } & Record<string, unknown>;
  const pk = (raw.publicKey ?? raw) as Record<string, unknown>;
  const pkCred = window.PublicKeyCredential as unknown as {
    parseRequestOptionsFromJSON?: (o: unknown) => PublicKeyCredentialRequestOptions;
  };
  let publicKey: PublicKeyCredentialRequestOptions;
  if (typeof pkCred.parseRequestOptionsFromJSON === 'function') {
    publicKey = pkCred.parseRequestOptionsFromJSON(pk);
  } else {
    const allow = Array.isArray(pk.allowCredentials)
      ? (pk.allowCredentials as Array<{ id: string; type: PublicKeyCredentialType }>).map((c) => ({
          ...c,
          id: base64UrlToBuffer(c.id),
        }))
      : undefined;
    publicKey = {
      ...(pk as unknown as PublicKeyCredentialRequestOptions),
      challenge: base64UrlToBuffer(String(pk.challenge)),
      allowCredentials: allow,
    };
  }
  const cred = (await navigator.credentials.get({ publicKey })) as PublicKeyCredential | null;
  if (!cred) throw new Error('未完成通行密钥验证');
  const withToJson = cred as PublicKeyCredential & { toJSON?: () => unknown };
  if (typeof withToJson.toJSON === 'function') {
    return JSON.stringify(withToJson.toJSON());
  }
  const resp = cred.response as AuthenticatorAssertionResponse;
  return JSON.stringify({
    id: cred.id,
    rawId: bufferToBase64Url(cred.rawId),
    type: cred.type,
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
    clientExtensionResults: cred.getClientExtensionResults(),
    response: {
      clientDataJSON: bufferToBase64Url(resp.clientDataJSON),
      authenticatorData: bufferToBase64Url(resp.authenticatorData),
      signature: bufferToBase64Url(resp.signature),
      userHandle: resp.userHandle ? bufferToBase64Url(resp.userHandle) : null,
    },
  });
}
