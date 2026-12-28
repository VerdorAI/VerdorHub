/**
 * `[Web]` TOTP 二维码本地 SVG 矩阵渲染组件。
 *
 * @remarks
 * 依据 `design/0033` 与 `spec/0014 §3.5`：基于已锁定的零依赖 `uqr` 库在浏览器本地
 * 将 `otpauth://totp/...` URI 编码为纯 SVG 矢量矩阵，确保 TOTP 共享密钥绝不外泄至任何第三方服务。
 *
 * @packageDocumentation
 */

import React from 'react';
import { encode } from 'uqr';

// ==============================
// 私有组件属性
// ==============================

interface QrMatrixSvgProps {
  value: string; // 待编码的 otpauth://totp/... URI 文本
  size?: number; // 输出 SVG 正方形边长（像素），默认 176
}

// ==============================
// 导出 TOTP 二维码 SVG 渲染组件
// ==============================

/**
 * 基于 `uqr` 的纯 SVG 二维码矩阵渲染组件，用于展示 TOTP 验证器绑定二维码。
 *
 * @remarks
 * 依据 `spec/0014 §3.5` 复用已锁定的零依赖 `uqr` 库在前端本地生成矢量矩阵（ECC 级别 `M`、静默区 `border=2`），
 * 绝不向第三方二维码服务外泄 `otpauth://` 种子。
 */
export const QrMatrixSvg: React.FC<QrMatrixSvgProps> = ({ value, size = 176 }) => {
  const matrix = React.useMemo(() => encode(value, { ecc: 'M', border: 2 }), [value]);
  const count = matrix.size;

  return (
    <svg
      width={size}
      height={size}
      viewBox={`0 0 ${count} ${count}`}
      role="img"
      aria-label="验证器绑定二维码"
      className="rounded-lg bg-white p-1"
    >
      <rect width={count} height={count} fill="#ffffff" />
      {matrix.data.map((row, y) =>
        row.map((cell, x) =>
          cell ? <rect key={`${x}-${y}`} x={x} y={y} width={1} height={1} fill="#141518" /> : null,
        ),
      )}
    </svg>
  );
};
