/**
 * `[Web]` `verdor://` 系统魔术地址构造与识别纯辅助模块。
 *
 * @remarks
 * 依据 `design/0047 §二.1` 与 `§三.3`：
 * - 统一构造 `verdor://hub/pair?hub=<encodeURIComponent(origin)>#<vhubn_...>` 一次性节点配对魔术地址；
 * - 仅允许 `https://` 或本机回环 `http://127.0.0.1|localhost|[::1]` 作为目标 Hub 地址；
 * - 严格按需在用户点击瞬间基于内存 `pairingCode` 拼装，严禁将返回结果写入 DOM `data-*` 或持久化存储。
 *
 * @packageDocumentation
 */

// ==============================
// 私有正则常量
// ==============================

const PAIRING_CODE_RE = /^vhubn_[A-Za-z0-9_.-]{2,250}$/;

// ==============================
// 导出纯辅助函数
// ==============================

/**
 * 判断给定地址字符串是否属于 `verdor://` 系统魔术地址（大小写不敏感）。
 */
export function isVerdorSchemeUrl(raw: string): boolean {
  return String(raw ?? '')
    .trim()
    .toLowerCase()
    .startsWith('verdor://');
}

/**
 * 基于当前 VerdorHub 源地址与内存中的 `vhubn_` 一次性临时配对码构造 `verdor://hub/pair` 魔术地址。
 *
 * @param origin - 当前 VerdorHub 服务根地址（如 `window.location.origin`）
 * @param pairingCode - 以 `vhubn_` 开头的一次性节点临时配对码
 * @param label - 可选节点显示备注（截断至 64 字符并 URL 编码）
 * @returns 校验通过时返回完整的 `verdor://hub/pair?hub=...#vhubn_...`；参数不合法时返回空串
 */
export function buildHubPairMagicUrl(origin: string, pairingCode: string, label?: string): string {
  const code = String(pairingCode ?? '').trim();
  if (!PAIRING_CODE_RE.test(code)) {
    return '';
  }

  const normalizedOrigin = normalizeSafeHubOrigin(origin);
  if (!normalizedOrigin) {
    return '';
  }

  const params = new URLSearchParams();
  params.set('hub', normalizedOrigin);
  const cleanLabel = String(label ?? '')
    .replace(/[\r\n\t]+/g, ' ')
    .trim()
    .slice(0, 64);
  if (cleanLabel) {
    params.set('label', cleanLabel);
  }

  return `verdor://hub/pair?${params.toString()}#${code}`;
}

// ==============================
// 私有地址安全校验辅助
// ==============================

function normalizeSafeHubOrigin(rawOrigin: string): string {
  const trimmed = String(rawOrigin ?? '').trim();
  if (!trimmed) return '';
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return '';
  }
  if (parsed.username || parsed.password) {
    return '';
  }
  const proto = parsed.protocol.toLowerCase();
  if (proto === 'https:') {
    return `${proto}//${parsed.host.toLowerCase()}`;
  }
  if (proto === 'http:') {
    const hostname = parsed.hostname.toLowerCase();
    if (hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]' || hostname === '::1') {
      return `${proto}//${parsed.host.toLowerCase()}`;
    }
  }
  return '';
}
