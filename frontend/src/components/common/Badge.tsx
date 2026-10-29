import React from 'react';
import type { FreshnessStatus } from '../../types/api';

interface BadgeProps {
  children: React.ReactNode;
  variant?: 'default' | 'online' | 'stale' | 'offline' | 'unknown' | 'counter' | 'gauge' | 'outline' | 'accent';
  size?: 'sm' | 'md';
  dot?: boolean;
  className?: string;
}

export const Badge: React.FC<BadgeProps> = ({
  children,
  variant = 'default',
  size = 'md',
  dot = false,
  className = '',
}) => {
  const sizeClasses = size === 'sm' ? 'px-2 py-0.5 text-xs' : 'px-2.5 py-1 text-xs font-medium';

  const variantClasses = {
    default: 'bg-[var(--gl)] text-[var(--mu)] border border-[var(--ln)]',
    online: 'bg-[color-mix(in_srgb,var(--sig)_12%,transparent)] text-[var(--sig)] border border-[color-mix(in_srgb,var(--sig)_30%,transparent)] shadow-[0_0_8px_color-mix(in_srgb,var(--sig)_12%,transparent)]',
    stale: 'bg-[color-mix(in_srgb,var(--amb)_12%,transparent)] text-[var(--amb)] border border-[color-mix(in_srgb,var(--amb)_30%,transparent)] shadow-[0_0_8px_color-mix(in_srgb,var(--amb)_12%,transparent)]',
    offline: 'bg-[color-mix(in_srgb,var(--rest)_12%,transparent)] text-[var(--rest)] border border-[color-mix(in_srgb,var(--rest)_30%,transparent)] shadow-[0_0_8px_color-mix(in_srgb,var(--rest)_12%,transparent)]',
    unknown: 'bg-[var(--gl)] text-[var(--mu)] border border-[var(--ln)]',
    counter: 'bg-[color-mix(in_srgb,var(--vio)_12%,transparent)] text-[var(--vio)] border border-[color-mix(in_srgb,var(--vio)_30%,transparent)]',
    gauge: 'bg-[color-mix(in_srgb,var(--sig)_12%,transparent)] text-[var(--sig)] border border-[color-mix(in_srgb,var(--sig)_30%,transparent)]',
    accent: 'bg-[color-mix(in_srgb,var(--sig)_12%,transparent)] text-[var(--sig)] border border-[color-mix(in_srgb,var(--sig)_40%,transparent)] shadow-[0_0_8px_color-mix(in_srgb,var(--sig)_12%,transparent)]',
    outline: 'bg-transparent text-[var(--mu)] border border-[var(--ln)]',
  }[variant];

  const dotColor = {
    default: 'bg-[var(--mu)]',
    online: 'bg-[var(--sig)] animate-pulse',
    stale: 'bg-[var(--amb)]',
    offline: 'bg-[var(--rest)]',
    unknown: 'bg-[var(--mu)]',
    counter: 'bg-[var(--vio)]',
    gauge: 'bg-[var(--sig)]',
    accent: 'bg-[var(--sig)]',
    outline: 'bg-[var(--mu)]',
  }[variant];

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full font-mono transition-colors ${sizeClasses} ${variantClasses} ${className}`}
    >
      {dot && <span className={`w-1.5 h-1.5 rounded-full ${dotColor}`} aria-hidden="true" />}
      {children}
    </span>
  );
};

export const FreshnessBadge: React.FC<{ status: FreshnessStatus; ageSeconds?: number }> = ({
  status,
  ageSeconds,
}) => {
  const label =
    status === 'online'
      ? `Online ${ageSeconds !== undefined ? `(${Math.round(ageSeconds)}s)` : ''}`
      : status === 'stale'
      ? `Stale ${ageSeconds !== undefined ? `(${Math.round(ageSeconds)}s)` : ''}`
      : status === 'unknown'
      ? `Unknown ${ageSeconds !== undefined ? `(${Math.round(ageSeconds)}s)` : ''}`
      : `Offline ${ageSeconds !== undefined ? `(${Math.round(ageSeconds)}s)` : ''}`;

  return (
    <Badge variant={status} dot>
      {label}
    </Badge>
  );
};
