import React from 'react';
import type { Confidence, PostureStatus } from '../../../types/api';
import { CONFIDENCE_TEXT, POSTURE_STYLE } from './constants';
import { parseUtcTimestamp } from '../../../services/api';
import { agoText } from '../../../utils/status';
import { formatHumanDuration } from '../../../utils/formatters';

export const ConfidencePill: React.FC<{ c: Confidence; className?: string }> = ({ c, className = '' }) => (
  <span className={`inline-flex items-center rounded-full border border-[var(--ln)] px-2.5 py-0.5 text-xs text-[var(--mu)] ${className}`} title="How sure the detection is. Separate from how serious it would be.">
    {CONFIDENCE_TEXT[c]}
  </span>
);

export const StatusPill: React.FC<{ status: PostureStatus }> = ({ status }) => {
  const { Icon, color, word } = POSTURE_STYLE[status] ?? POSTURE_STYLE.unknown;
  return (
    <span className="inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-semibold uppercase tracking-wide" style={{ background: `color-mix(in srgb, ${color} 14%, transparent)`, color }}>
      <Icon className="w-3 h-3" aria-hidden="true" />
      {word}
    </span>
  );
};

export const Time: React.FC<{ iso: string | null | undefined; prefix?: string }> = ({ iso, prefix }) => {
  if (!iso) return <span className="text-[var(--mu)]">—</span>;
  const t = parseUtcTimestamp(iso);
  const ahead = !Number.isNaN(t) && t - Date.now() > 5000;
  return (
    <time dateTime={iso} title={Number.isNaN(t) ? iso : new Date(t).toLocaleString()} className="tabular-nums">
      {prefix}
      {ahead ? `in ${formatHumanDuration(t - Date.now())}` : agoText(iso)}
    </time>
  );
};

export const Mono: React.FC<{ children: React.ReactNode }> = ({ children }) => <span className="font-mono text-[13px] break-all">{children}</span>;

export const Chip: React.FC<{ label: string; value: React.ReactNode }> = ({ label, value }) => (
  <div className="rounded-lg bg-[color-mix(in_srgb,var(--tx)_6%,transparent)] px-2.5 py-1 text-xs">
    <span className="text-[var(--mu)]">{label}: </span>
    <span className="font-medium text-[var(--tx)] break-all">{value}</span>
  </div>
);

export const Table: React.FC<{ head: string[]; children: React.ReactNode; caption: string }> = ({ head, children, caption }) => (
  <div className="overflow-x-auto">
    <table className="w-full text-sm text-left">
      <caption className="sr-only">{caption}</caption>
      <thead>
        <tr className="text-xs uppercase tracking-wide text-[var(--mu)]">
          {head.map((h) => (
            <th key={h} scope="col" className="py-2 pr-4 font-semibold whitespace-nowrap">{h}</th>
          ))}
        </tr>
      </thead>
      <tbody className="divide-y divide-[var(--ln)] text-[var(--tx)]">{children}</tbody>
    </table>
  </div>
);

export const Empty: React.FC<{ title: string; children?: React.ReactNode }> = ({ title, children }) => (
  <div className="rounded-2xl border border-dashed border-[var(--ln)] p-6 text-center">
    <div className="text-sm font-semibold text-[var(--tx)]">{title}</div>
    {children && <div className="mt-1 text-sm text-[var(--mu)] max-w-[56ch] mx-auto">{children}</div>}
  </div>
);

export const Limits: React.FC<{ items: string[]; title?: string }> = ({ items, title = 'What this cannot see' }) => (
  <details className="rounded-2xl border border-[var(--ln)] p-4">
    <summary className="cursor-pointer text-sm font-semibold text-[var(--tx)]">{title}</summary>
    <ul className="mt-2 ml-5 list-disc space-y-1.5 text-sm text-[var(--mu)] leading-relaxed">
      {items.map((t) => (
        <li key={t}>{t}</li>
      ))}
    </ul>
  </details>
);
