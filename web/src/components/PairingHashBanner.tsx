/**
 * `[Web]` 检测到 URL `#vhubn_*` 一次性节点配对片段时展示的安全引导横幅。
 *
 * @remarks
 * 依据 `design/0033 §一` 与 `design/0047`，地址栏中的 `#vhubn_...` 在入口初始化时即已被
 * `history.replaceState` 抹除，本横幅仅基于内存中的 `pairingCode` 提供 `verdor://hub/pair`
 * 一键唤起桌面端、一键复制与脱敏前缀核对，防止密钥滞留浏览器历史记录。
 *
 * @packageDocumentation
 */

import React from 'react';
import { Check, Copy, ExternalLink, Link2, X } from 'lucide-react';
import { buildHubPairMagicUrl } from '../lib/magicLink';

// ==============================
// 私有组件属性
// ==============================

interface PairingHashBannerProps {
  /** 已从 URL Fragment 提取进内存的 `vhubn_*` 临时配对码。 */
  pairingCode: string;
  /** 关闭横幅回调。 */
  onDismiss: () => void;
}

// ==============================
// 导出一次性节点配对链接提示横幅组件
// ==============================

/**
 * 接线台风格的一次性节点配对链接提示横幅。
 */
export const PairingHashBanner: React.FC<PairingHashBannerProps> = ({ pairingCode, onDismiss }) => {
  const [copied, setCopied] = React.useState(false);
  const [launchedDesktop, setLaunchedDesktop] = React.useState(false);
  const fullLink = React.useMemo(() => `${window.location.origin}#${pairingCode}`, [pairingCode]);

  const handleOpenInDesktop = () => {
    const magicUrl = buildHubPairMagicUrl(window.location.origin, pairingCode);
    if (!magicUrl) return;
    setLaunchedDesktop(true);
    window.location.assign(magicUrl);
  };

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(fullLink);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard fallback ignored.
    }
  };

  return (
    <div
      className="mb-5 rounded-xl border px-4 py-3.5"
      style={{
        backgroundColor: 'var(--amber-soft)',
        borderColor: 'var(--amber-border)',
      }}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <div
            className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg"
            style={{ backgroundColor: 'var(--bg-surface)', color: 'var(--amber)', border: '1px solid var(--amber-border)' }}
          >
            <Link2 className="h-4 w-4" />
          </div>
          <div className="space-y-1.5 text-[13px]">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold" style={{ color: 'var(--text-primary)' }}>
                检测到守护节点一次性配对链接
              </span>
              <span className="hub-index-code">已从地址栏抹除</span>
            </div>
            <p className="text-xs leading-relaxed" style={{ color: 'var(--text-secondary)' }}>
              请将此链接粘贴至宿主机上的 <strong>幽篁桌面端</strong> 或终端{' '}
              <code className="mono rounded px-1 py-0.5" style={{ backgroundColor: 'var(--bg-surface)' }}>
                verdor-cli hub pair
              </code>{' '}
              兑换唯一的长期 <code className="mono">vhub_</code> 节点令牌。临时码仅驻留于当前标签页内存中。
            </p>
            <div className="flex flex-wrap items-center gap-2 pt-1">
              <button
                type="button"
                onClick={handleOpenInDesktop}
                className="hub-btn-primary"
                style={{ height: '30px', fontSize: '12px' }}
              >
                <ExternalLink className="h-3.5 w-3.5" />
                <span>在幽篁桌面端打开</span>
              </button>
              <button
                type="button"
                onClick={() => void handleCopy()}
                className="hub-btn-secondary"
                style={{ height: '30px', fontSize: '12px' }}
              >
                {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                <span>{copied ? '已复制完整配对链接' : '重新复制完整配对链接'}</span>
              </button>
              <code
                className="mono select-text rounded-md border px-2.5 py-1 text-xs"
                style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border-hairline)', color: 'var(--text-muted)' }}
              >
                {pairingCode.slice(0, 14)}••••
              </code>
            </div>
            {launchedDesktop && (
              <p className="text-[11.5px] leading-relaxed" style={{ color: 'var(--text-muted)' }}>
                已请求系统唤起幽篁桌面端。若浏览器拦截或本机未安装桌面端，可点击「重新复制完整配对链接」手动粘贴。
              </p>
            )}
          </div>
        </div>
        <button
          type="button"
          onClick={onDismiss}
          aria-label="关闭提示"
          className="hub-btn-ghost"
          style={{ height: '28px', width: '28px', padding: 0 }}
        >
          <X className="h-4 w-4" />
        </button>
      </div>
    </div>
  );
};
