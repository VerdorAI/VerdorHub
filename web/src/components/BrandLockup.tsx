/**
 * `[Web]` VerdorHub 品牌锁字徽章与三态主题切换器。
 *
 * @remarks
 * 依据 `design/0033`、`spec/0004` 与方向 B「零知识加密接线台」定稿：
 * - 统一使用官方 `verdor-icon.png` 微标搭配静态 `Verdor` 字标与低调 `HUB` 印章；
 * - 提供「跟随系统 / 日和竹影 / 墨竹夜露」三态循环切换按钮。
 *
 * @packageDocumentation
 */

import React from 'react';
import { Monitor, Moon, Sun } from 'lucide-react';
import verdorIconUrl from '../assets/verdor-icon.png';

// ==============================
// 导出主题类型
// ==============================

/** 前端支持的双主题与系统跟随模式。 */
export type ThemeMode = 'system' | 'light' | 'dark';

// ==============================
// 私有组件属性
// ==============================

interface BrandLockupProps {
  /** 可选额外副标题（仅用于紧凑场合）。 */
  subtitle?: string;
}

interface ThemeToggleButtonProps {
  /** 当前生效的主题偏好模式。 */
  theme: ThemeMode;
  /** 点击切换下一主题档位的回调。 */
  onCycle: () => void;
}

// ==============================
// 导出品牌锁字与主题切换组件
// ==============================

/**
 * 静态不可点击的 VerdorHub 品牌锁字徽章（官方圆角图标 + `Verdor` + `HUB` 印章）。
 */
export const BrandLockup: React.FC<BrandLockupProps> = ({ subtitle }) => (
  <div className="hub-brand-lockup">
    <div className="hub-brand-icon">
      <img src={verdorIconUrl} alt="Verdor 幽篁标志" />
    </div>
    <div>
      <div className="flex items-center gap-1.5">
        <span className="hub-brand-name">Verdor</span>
        <span className="hub-brand-seal">HUB</span>
      </div>
      {subtitle && (
        <div className="text-[11px]" style={{ color: 'var(--text-muted)' }}>
          {subtitle}
        </div>
      )}
    </div>
  </div>
);

/**
 * 三态主题切换按钮（跟随系统 → 日和竹影 → 墨竹夜露）。
 */
export const ThemeToggleButton: React.FC<ThemeToggleButtonProps> = ({ theme, onCycle }) => {
  const label = theme === 'system' ? '跟随系统' : theme === 'light' ? '日和竹影' : '墨竹夜露';
  const Icon = theme === 'dark' ? Moon : theme === 'light' ? Sun : Monitor;

  return (
    <button
      type="button"
      onClick={onCycle}
      title="切换日和竹影 / 墨竹夜露主题"
      className="hub-btn-secondary"
      style={{ height: '32px', borderRadius: '9px' }}
    >
      <Icon className="h-3.5 w-3.5" style={{ color: 'var(--text-muted)' }} />
      <span>{label}</span>
    </button>
  );
};
