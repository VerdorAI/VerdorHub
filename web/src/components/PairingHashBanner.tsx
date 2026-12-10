import React from 'react';
import { Check, Copy, Link2, X } from 'lucide-react';

// ==============================
// 私有组件属性
// ==============================

interface PairingHashBannerProps {
  pairingCode: string;  // 已从 URL Fragment 提取进内存的 vhubn_* 临时配对码
  onDismiss: () => void; // 关闭横幅回调
}

// ==============================
// 导出一次性节点配对链接提示横幅组件
// ==============================

/**
 * 检测到 URL `#vhubn_*` 片段时展示的引导横幅组件。
 *
 * @remarks
 * 依据 `design/0033 §一`，地址栏中的 `#vhubn_...` 在入口初始化时即已被抹除，
 * 本横幅仅基于内存中的 `pairingCode` 提供一键重新复制与脱敏前缀展示，提示用户粘贴至宿主机桌面端或 CLI 兑换长期 `vhub_` 令牌。
 */
export const PairingHashBanner: React.FC<PairingHashBannerProps> = ({ pairingCode, onDismiss }) => {
  const [copied, setCopied] = React.useState(false);
  const fullLink = React.useMemo(() => `${window.location.origin}#${pairingCode}`, [pairingCode]);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(fullLink);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Fallback ignored.
    }
  };

  return (
    <div
      className="mb-6 rounded-xl border p-4"
      style={{
        backgroundColor: 'var(--accent-soft)',
        borderColor: 'var(--accent)',
      }}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="flex items-start gap-3">
          <Link2 className="mt-0.5 h-5 w-5 shrink-0" style={{ color: 'var(--accent)' }} />
          <div className="space-y-1.5 text-sm">
            <p className="font-medium">检测到守护节点一次性接入链接</p>
            <p style={{ color: 'var(--text-muted)' }}>
              此链接用于让目标宿主机上的 <strong>幽篁桌面端</strong> 或终端 <code>verdor-cli hub pair</code>{' '}
              兑换唯一的长期 <code>vhub_</code> 节点令牌，密钥仅保留在当前浏览器内存中并已从地址栏抹除。
            </p>
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleCopy}
                className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-medium text-white cursor-pointer"
                style={{ backgroundColor: 'var(--accent)' }}
              >
                {copied ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copied ? '已复制完整配对链接' : '重新复制完整配对链接'}
              </button>
              <code
                className="select-text rounded-md px-2.5 py-1 text-xs"
                style={{ backgroundColor: 'var(--surface)', color: 'var(--text-muted)' }}
              >
                {pairingCode.slice(0, 14)}••••
              </code>
            </div>
          </div>
        </div>
        <button
          type="button"
          onClick={onDismiss}
          aria-label="关闭提示"
          className="rounded-lg p-1 cursor-pointer hover:opacity-75"
          style={{ color: 'var(--text-muted)' }}
        >
          <X className="h-4 w-4" />
        </button>
      </div>
    </div>
  );
};
