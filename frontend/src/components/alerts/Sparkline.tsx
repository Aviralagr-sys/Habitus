import React from 'react';

interface SparklineProps {
  values: (number | null)[];
  warn?: number;
  crit?: number;
  label: string;
  unit?: string;
}

/** Last-hour trend, 0–100 scale. A dashed line marks the warning threshold so "close to the limit" is visible. */
export const Sparkline: React.FC<SparklineProps> = ({ values, warn, crit, label, unit = '%' }) => {
  const W = 320;
  const H = 72;
  const pts = values.map((v, i) => (v === null ? null : [(i / Math.max(1, values.length - 1)) * W, H - (Math.min(100, Math.max(0, v)) / 100) * H] as const));
  const valid = pts.filter((p): p is readonly [number, number] => p !== null);
  const last = [...values].reverse().find((v) => v !== null) ?? null;
  const hot = last !== null && crit !== undefined && last >= crit;
  const warm = last !== null && warn !== undefined && last >= warn;
  const color = hot ? 'var(--rest)' : warm ? 'var(--amb)' : 'var(--sig)';
  const line = valid.map((p, i) => `${i === 0 ? 'M' : 'L'}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(' ');
  const area = valid.length > 1 ? `${line} L${valid[valid.length - 1][0].toFixed(1)},${H} L${valid[0][0].toFixed(1)},${H} Z` : '';
  return (
    <figure className="m-0">
      <figcaption className="flex items-baseline justify-between mb-1">
        <span className="text-sm text-[var(--mu)]">{label}</span>
        <span className="text-sm font-semibold tabular-nums" style={{ color }}>
          {last === null ? '—' : `${last.toFixed(0)}${unit}`}
        </span>
      </figcaption>
      {valid.length < 2 ? (
        <div className="h-[72px] flex items-center text-xs text-[var(--mu)]">Not enough samples in the last hour.</div>
      ) : (
        <svg viewBox={`0 0 ${W} ${H}`} className="w-full h-[72px]" role="img" aria-label={`${label}, last hour`} preserveAspectRatio="none">
          {warn !== undefined && (
            <line x1="0" x2={W} y1={H - (warn / 100) * H} y2={H - (warn / 100) * H} stroke="var(--amb)" strokeWidth="1" strokeDasharray="4 4" opacity="0.6" />
          )}
          <path d={area} fill={color} opacity="0.14" />
          <path d={line} fill="none" stroke={color} strokeWidth="2" strokeLinejoin="round" strokeLinecap="round" vectorEffect="non-scaling-stroke" />
        </svg>
      )}
    </figure>
  );
};
