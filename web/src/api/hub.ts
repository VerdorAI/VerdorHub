export type RegistrationMode =
  | 'REGISTRATION_MODE_UNSPECIFIED'
  | 'REGISTRATION_MODE_OPEN'
  | 'REGISTRATION_MODE_CLOSED_SINGLE_OWNER';

export type MfaPolicy =
  | 'MFA_POLICY_UNSPECIFIED'
  | 'MFA_POLICY_OPTIONAL'
  | 'MFA_POLICY_REQUIRED';

export type MfaMethod =
  | 'MFA_METHOD_UNSPECIFIED'
  | 'MFA_METHOD_TOTP'
  | 'MFA_METHOD_PASSKEY'
  | 'MFA_METHOD_RECOVERY_CODE';

export interface UserProfile {
  userId: string;
  username: string;
  role: string;
}

export interface AuthTokens {
  accessToken: string;
  accessExpiresMs: string | number;
  refreshToken: string;
  refreshExpiresMs: string | number;
  user?: UserProfile;
}

export interface ServerPolicy {
  registrationMode: RegistrationMode;
  ownerInitialized: boolean;
  hubVersion: string;
  mfaPolicy: MfaPolicy;
  passkeyEnabled: boolean;
  webauthnRpId: string;
}

export interface LoginResponse {
  tokens?: AuthTokens;
  mfaRequired?: boolean;
  mfaSetupRequired?: boolean;
  mfaToken?: string;
  mfaExpiresMs?: string | number;
  availableMethods?: MfaMethod[];
}

export interface PasskeyInfo {
  passkeyId: string;
  label: string;
  createdAtMs: string | number;
  lastUsedAtMs: string | number;
}

export interface MfaStatus {
  mfaPolicy: MfaPolicy;
  totpEnabled: boolean;
  passkeyEnabled: boolean;
  passkeys?: PasskeyInfo[];
  recoveryCodesRemaining: number;
  availableMethods?: MfaMethod[];
}

export interface TotpEnrollment {
  secretBase32: string;
  otpauthUri: string;
  issuer: string;
  accountName: string;
}

export interface RelayTokenInfo {
  tokenId: string;
  label: string;
  tokenPrefix: string;
  createdAtMs: string | number;
  expiresAtMs: string | number;
  revokedAtMs: string | number;
  lastUsedAtMs: string | number;
}

export interface NodeInfo {
  daemonId: string;
  hostname: string;
  osArch: string;
  pubkeyFingerprint: string;
  online: boolean;
  lastSeenUnixMs: string | number;
  relayTokenId: string;
}

export interface DaemonPairingLinkInfo {
  linkId: string;
  label: string;
  codePrefix: string;
  createdAtMs: string | number;
  expiresAtMs: string | number;
  consumedAtMs: string | number;
  revokedAtMs: string | number;
  issuedTokenId: string;
}

export interface OAuthGrantInfo {
  grantId: string;
  clientId: string;
  deviceName: string;
  platform: string;
  scope: string;
  createdAtMs: string | number;
  lastUsedAtMs: string | number;
  revokedAtMs: string | number;
}

export interface CreateOAuthAuthorizationCodeInput {
  clientId: string;
  redirectUri: string;
  codeChallenge: string;
  codeChallengeMethod: string;
  state: string;
  scope: string;
  deviceName: string;
}

export interface CreateOAuthAuthorizationCodeResponse {
  code: string;
  redirectTo: string;
  expiresAtMs: string | number;
}

export class HubRpcError extends Error {
  readonly code: string;
  readonly status: number;
  constructor(code: string, message: string, status: number) {
    super(message);
    this.code = code;
    this.status = status;
  }
}

const STORAGE_REFRESH_KEY = 'verdor_hub_admin_refresh';
const STORAGE_USER_KEY = 'verdor_hub_admin_user';

let accessTokenMem = '';
let accessExpMs = 0;
let refreshPromise: Promise<AuthTokens> | null = null;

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

// WebAuthn 浏览器生物识别辅助（仅安全上下文使用，对齐 go-webauthn JSON 契约）
export function isPasskeySupported(): boolean {
  return (
    typeof window !== 'undefined' &&
    window.isSecureContext &&
    typeof window.PublicKeyCredential !== 'undefined' &&
    typeof navigator.credentials?.create === 'function'
  );
}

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
