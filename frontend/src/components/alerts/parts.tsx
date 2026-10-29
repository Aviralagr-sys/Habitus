import React from 'react';
import { ShieldAlert, AppWindow, MonitorCog, UserRound, HelpCircle, Gauge } from 'lucide-react';
import type { Advisory, AdvisoryCause } from '../../types/api';
import { durText } from '../../utils/status';
import { ACTIVITY_DOING } from '../../utils/activity';
import { AppBars } from '../activity/parts';

const CAUSE: Record<AdvisoryCause, { label: string; color: string; Icon: React.FC<{ className?: string }> }> = {
  user: { label: 'Your activity', color: 'var(--sig)', Icon: UserRound },
  app: { label: 'One of your apps', color: 'var(--sig)', Icon: AppWindow },
  os: { label: 'Windows', color: 'var(--vio)', Icon: MonitorCog },
  threat: { label: 'Unexplained — possible threat', color: 'var(--rest)', Icon: ShieldAlert },
  unknown: { label: 'Cause unknown', color: 'var(--amb)', Icon: HelpCircle },
  static: { label: 'Steady condition', color: 'var(--mu)', Icon: Gauge },
};

export const CausePill: React.FC<{ cause: AdvisoryCause; detail?: string }> = ({ cause, detail }) => {
  const c = CAUSE[cause] ?? CAUSE.unknown;
  return (
    <span
      className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium border"
      style={{
        color: c.color,
        borderColor: `color-mix(in srgb, ${c.color} 35%, transparent)`,
        background: `color-mix(in srgb, ${c.color} 10%, transparent)`,
      }}
    >
      <c.Icon className="w-3.5 h-3.5" />
      {c.label}
      {detail && <span className="font-normal opacity-80">· {detail}</span>}
    </span>
  );
};

export const LevelPill: React.FC<{ level: 'warn' | 'crit' }> = ({ level }) => (
  <span
    className="rounded-full px-2.5 py-1 text-xs font-semibold uppercase tracking-wide"
    style={{
      color: level === 'crit' ? 'var(--rest)' : 'var(--amb)',
      background: `color-mix(in srgb, ${level === 'crit' ? 'var(--rest)' : 'var(--amb)'} 14%, transparent)`,
    }}
  >
    {level === 'crit' ? 'Critical' : 'Warning'}
  </span>
);

/** One threshold advisory: what happened, why, and what to do about it. */
export const AdvisoryCard: React.FC<{ a: Advisory; compact?: boolean }> = ({ a, compact = false }) => {
  const accent = a.cause === 'threat' || a.level === 'crit' ? 'var(--rest)' : 'var(--amb)';
  const steps = a.steps ?? [];
  const shown = compact ? steps.slice(0, 2) : steps;
  return (
    <article
      className="relative rounded-[20px] border border-[var(--ln)] bg-[color-mix(in_srgb,var(--bg)_72%,transparent)] backdrop-blur-xl p-5 pl-6 overflow-hidden"
      style={{ boxShadow: `inset 4px 0 0 ${accent}` }}
    >
      <header className="flex flex-wrap items-center gap-2 mb-2">
        <LevelPill level={a.level} />
        <CausePill cause={a.cause} detail={a.activity && (a.cause === 'user' || a.cause === 'app') ? `you were ${ACTIVITY_DOING[a.activity.activity] ?? a.activity.label.toLowerCase()}` : undefined} />
        <span className="ml-auto text-xs text-[var(--mu)] tabular-nums">
          {a.device_id} · for {durText(a.first_seen)}
        </span>
      </header>
      <h3 className="text-[17px] font-semibold text-[var(--tx)] sora leading-snug">{a.title ?? a.label ?? a.metric}</h3>
      {a.summary && <p className="mt-1.5 text-sm text-[var(--mu)] leading-relaxed">{a.summary}</p>}
      {!compact && a.why && a.why.length > 0 && (
        <div className="mt-4">
          <div className="text-xs font-semibold uppercase tracking-wider text-[var(--mu)] mb-2">Why this fired</div>
          <ul className="space-y-1.5 text-sm text-[var(--tx)] leading-relaxed list-disc pl-5">
            {a.why.map((w, i) => <li key={i}>{w}</li>)}
          </ul>
        </div>
      )}
      {!compact && a.consumers && a.consumers.length > 0 && (
        <div className="mt-4">
          <div className="text-xs font-semibold uppercase tracking-wider text-[var(--mu)] mb-2">What was using it</div>
          <AppBars rows={a.consumers} metric={a.metric.startsWith('cpu') || a.metric.startsWith('sys.temp') ? 'cpu' : 'mem'} limit={4} />
        </div>
      )}
      {!compact && a.cause_reasons && a.cause === 'threat' && a.cause_reasons.length > 0 && (
        <p className="mt-3 text-sm" style={{ color: 'var(--rest)' }}>{a.cause_reasons[0]}.</p>
      )}
      {shown.length > 0 && (
        <div className="mt-4">
          <div className="text-xs font-semibold uppercase tracking-wider text-[var(--mu)] mb-2">What to do</div>
          <ol className="space-y-2">
            {shown.map((s, i) => (
              <li key={i} className="flex gap-3 text-sm text-[var(--tx)] leading-relaxed">
                <span
                  className="flex-none w-5 h-5 mt-0.5 rounded-full text-[11px] font-semibold flex items-center justify-center tabular-nums"
                  style={{ background: `color-mix(in srgb, ${accent} 18%, transparent)`, color: accent }}
                >
                  {i + 1}
                </span>
                <span>{s}</span>
              </li>
            ))}
          </ol>
        </div>
      )}
    </article>
  );
};
