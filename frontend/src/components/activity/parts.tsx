import React from 'react';
import { Gamepad2, Globe, Code2, Clapperboard, Video, Palette, FileText, MessageCircle, Boxes, Moon, Coffee, Cog, ShieldAlert, HelpCircle } from 'lucide-react';
import { activityColor, formatMb, KIND_LABEL } from '../../utils/activity';

const ICONS: Record<string, React.FC<{ className?: string }>> = {
  gaming: Gamepad2,
  launcher: Gamepad2,
  browser: Globe,
  coding: Code2,
  media: Clapperboard,
  video_call: Video,
  creative: Palette,
  office: FileText,
  chat: MessageCircle,
  vm: Boxes,
  away: Moon,
  light: Coffee,
  system: Cog,
  security: Cog,
  sync: Cog,
  interpreter: ShieldAlert,
  unknown: HelpCircle,
};

export const ActivityIcon: React.FC<{ kind: string; className?: string }> = ({ kind, className = 'w-5 h-5' }) => {
  const Icon = ICONS[kind] ?? HelpCircle;
  return <Icon className={className} />;
};

/** A round coloured badge holding the activity's icon. */
export const ActivityMark: React.FC<{ kind: string; size?: number }> = ({ kind, size = 56 }) => {
  const c = activityColor(kind);
  return (
    <div
      className="flex-none rounded-2xl flex items-center justify-center"
      style={{ width: size, height: size, background: `color-mix(in srgb, ${c} 18%, transparent)`, color: c }}
      aria-hidden="true"
    >
      <ActivityIcon kind={kind} className={size >= 48 ? 'w-7 h-7' : 'w-5 h-5'} />
    </div>
  );
};

interface Row {
  app: string;
  label: string;
  kind: string;
  procs: number;
  mem_mb: number;
  cpu_pct: number;
  risk: 'ok' | 'suspect';
}

/** Programs ranked by what they use, with a bar scaled to the biggest one. */
export const AppBars: React.FC<{ rows: Row[]; metric?: 'mem' | 'cpu'; limit?: number; totalMb?: number }> = ({ rows, metric = 'mem', limit = 5, totalMb }) => {
  const shown = rows.filter((r) => r.kind !== 'other').slice(0, limit);
  const max = Math.max(1, ...shown.map((r) => (metric === 'mem' ? r.mem_mb : r.cpu_pct)));
  if (shown.length === 0) return <p className="text-sm text-[var(--mu)]">Nothing measurable is running.</p>;
  return (
    <ul className="space-y-3">
      {shown.map((r) => {
        const v = metric === 'mem' ? r.mem_mb : r.cpu_pct;
        const c = r.risk === 'suspect' ? 'var(--rest)' : activityColor(r.kind);
        return (
          <li key={r.app}>
            <div className="flex items-baseline justify-between gap-3 text-sm">
              <span className="min-w-0 truncate text-[var(--tx)]">
                <span className="font-medium">{r.label}</span>
                {r.procs > 1 && <span className="text-[var(--mu)]"> · {r.procs} processes</span>}
                <span className="text-[var(--mu)]"> · {KIND_LABEL[r.kind] ?? r.kind}</span>
              </span>
              <span className="flex-none tabular-nums text-[var(--tx)]">
                {metric === 'mem' ? formatMb(r.mem_mb) : `${r.cpu_pct.toFixed(0)}% CPU`}
                {metric === 'mem' && totalMb ? <span className="text-[var(--mu)]"> · {Math.round((r.mem_mb / totalMb) * 100)}%</span> : null}
              </span>
            </div>
            <div className="mt-1 h-1.5 rounded-full bg-[color-mix(in_srgb,var(--tx)_10%,transparent)]">
              <div className="h-full rounded-full" style={{ width: `${Math.max(2, (v / max) * 100)}%`, background: c }} />
            </div>
            {r.risk === 'suspect' && (
              <p className="mt-1 text-xs" style={{ color: 'var(--rest)' }}>
                Running from a temporary or Downloads folder, which is where malware usually starts. Check it is yours.
              </p>
            )}
          </li>
        );
      })}
    </ul>
  );
};
