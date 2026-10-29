import React from 'react';

interface StatusDotProps {
  status?: 'online' | 'offline' | 'warning' | 'stale';
  className?: string;
  size?: number;
}

export const StatusDot: React.FC<StatusDotProps> = ({
  status = 'online',
  className = '',
  size = 8,
}) => {
  const colorVar =
    status === 'online'
      ? 'var(--sig)'
      : status === 'warning' || status === 'stale'
      ? 'var(--amb)'
      : 'var(--rest)';

  return (
    <span
      className={`inline-block rounded-full flex-none transition-all duration-300 ${className}`}
      style={{
        width: `${size}px`,
        height: `${size}px`,
        backgroundColor: colorVar,
        boxShadow: `0 0 0 ${Math.max(3, Math.round(size / 2))}px color-mix(in srgb, ${colorVar} 25%, transparent)`,
      }}
      aria-hidden="true"
    />
  );
};
