import React from 'react';
import { encode } from 'uqr';

interface QrMatrixSvgProps {
  value: string;
  size?: number;
}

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
