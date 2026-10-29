import React, { useState } from 'react';
import { CheckCircle2, CircleAlert, CircleHelp, ExternalLink, OctagonAlert, RotateCcw, Undo2 } from 'lucide-react';
import type { SecurityAction, SecurityCheck, SecurityFinding, SecuritySeverity } from '../../types/api';
import { SEVERITY_COLOR, SEVERITY_LABEL } from '../../utils/security';
import { agoText } from '../../utils/status';
import { safeUrl } from './sections/constants';

export const SeverityPill: React.FC<{ severity: SecuritySeverity }> = ({ severity }) => {
  const c = SEVERITY_COLOR[severity];
  return (
    <span
      className="inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-semibold uppercase tracking-wide"
      style={{ background: `color-mix(in srgb, ${c} 16%, transparent)`, color: c }}
    >
      <OctagonAlert className="w-3 h-3" aria-hidden="true" />
      {SEVERITY_LABEL[severity]}
    </span>
  );
};

const CHECK_ICON = {
  ok: { Icon: CheckCircle2, color: 'var(--sig)', word: 'OK' },
  warn: { Icon: CircleAlert, color: 'var(--amb)', word: 'Check' },
  bad: { Icon: OctagonAlert, color: 'var(--rest)', word: 'Problem' },
  unknown: { Icon: CircleHelp, color: 'var(--mu)', word: 'Not checked' },
} as const;

export const CheckRow: React.FC<{ c: SecurityCheck }> = ({ c }) => {
  const { Icon, color, word } = CHECK_ICON[c.state];
  return (
    <li className="flex gap-3 rounded-2xl border border-[var(--ln)] p-3.5">
      <Icon className="w-5 h-5 mt-0.5 flex-none" style={{ color }} aria-hidden="true" />
      <div className="min-w-0 flex-1">
        <div className="flex items-baseline justify-between gap-3">
          <span className="text-sm font-medium text-[var(--tx)]">{c.label}</span>
          <span className="text-xs font-semibold uppercase tracking-wide flex-none" style={{ color }}>{word}</span>
        </div>
        <div className="mt-0.5 text-sm text-[var(--mu)] leading-snug">{c.detail}</div>
      </div>
    </li>
  );
};

export const ScoreRing: React.FC<{ score: number; color: string }> = ({ score, color }) => {
  const r = 34;
  const len = 2 * Math.PI * r;
  const s = Math.max(0, Math.min(100, score));
  return (
    <div className="relative flex-none w-[88px] h-[88px]" role="img" aria-label={`Security score ${s} out of 100`}>
      <svg viewBox="0 0 88 88" className="w-full h-full -rotate-90">
        <circle cx="44" cy="44" r={r} fill="none" stroke="var(--ln)" strokeWidth="8" />
        <circle cx="44" cy="44" r={r} fill="none" stroke={color} strokeWidth="8" strokeLinecap="round" strokeDasharray={`${(s / 100) * len} ${len}`} />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-2xl font-semibold sora tabular-nums text-[var(--tx)] leading-none">{s}</span>
        <span className="text-[10px] uppercase tracking-wider text-[var(--mu)] mt-0.5">of 100</span>
      </div>
    </div>
  );
};

interface CardProps {
  f: SecurityFinding;
  busy: boolean;
  onAct: (id: number, action: SecurityAction) => void;
  /** Steps start open for the first few findings only, so a long list stays scannable. */
  expanded?: boolean;
}

export const FindingCard: React.FC<CardProps> = ({ f, busy, onAct, expanded = false }) => {
  const [confirmSafe, setConfirmSafe] = useState(false);
  const reviewed = f.status === 'acknowledged' || f.status === 'safe';
  const c = SEVERITY_COLOR[f.severity];

  return (
    <article
      className="rounded-[20px] border bg-[color-mix(in_srgb,var(--bg)_72%,transparent)] backdrop-blur-xl p-5 sm:p-6"
      style={{ borderColor: f.status === 'open' ? `color-mix(in srgb, ${c} 45%, var(--ln))` : 'var(--ln)' }}
      aria-label={f.title}
    >
      <div className="flex flex-wrap items-center gap-2">
        <SeverityPill severity={f.severity} />
        {f.status === 'acknowledged' && <span className="text-xs rounded-full px-2.5 py-0.5 border border-[var(--ln)] text-[var(--mu)]">Reviewed</span>}
        {f.status === 'safe' && <span className="text-xs rounded-full px-2.5 py-0.5 border border-[var(--ln)] text-[var(--mu)]">Marked safe</span>}
        {f.status === 'resolved' && <span className="text-xs rounded-full px-2.5 py-0.5 border border-[var(--ln)] text-[var(--mu)]">Resolved</span>}
        {f.confidence !== 'high' && <span className="text-xs text-[var(--mu)]">{f.confidence === 'medium' ? 'Fairly sure' : 'Best guess'}</span>}
        <span className="ml-auto text-xs text-[var(--mu)] tabular-nums">
          {f.status === 'resolved' && f.resolved_at ? `Resolved ${agoText(f.resolved_at)}` : `First seen ${agoText(f.first_seen)}`}
        </span>
      </div>

      <h3 className="mt-3 text-lg font-semibold sora text-[var(--tx)] leading-snug break-words">{f.title}</h3>
      <p className="mt-1 text-[15px] text-[var(--mu)] leading-relaxed max-w-[68ch]">{f.summary}</p>

      {f.evidence.length > 0 && (
        <dl className="mt-3 flex flex-wrap gap-2">
          {f.evidence.map((e) => (
            <div key={e.label} className="rounded-lg bg-[color-mix(in_srgb,var(--tx)_6%,transparent)] px-2.5 py-1 text-xs">
              <dt className="inline text-[var(--mu)]">{e.label}: </dt>
              <dd className="inline font-medium text-[var(--tx)] break-all">{e.value}</dd>
            </div>
          ))}
        </dl>
      )}

      {f.steps.length > 0 && f.status !== 'resolved' && (
        <details className="mt-4 group" open={expanded && f.status === 'open'}>
          <summary className="cursor-pointer text-sm font-semibold text-[var(--tx)]">What to do</summary>
          <ol className="mt-2 ml-5 list-decimal space-y-1.5 text-sm text-[var(--tx)] leading-relaxed">
            {f.steps.map((s) => (
              <li key={s}>{s}</li>
            ))}
          </ol>
        </details>
      )}

      <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-2 text-xs text-[var(--mu)]">
        {f.mitre && safeUrl(f.mitre.url) && (
          <a
            href={safeUrl(f.mitre.url) as string}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 text-[var(--mu)] hover:text-[var(--tx)] underline-offset-2 hover:underline"
            title={f.mitre.name}
          >
            MITRE ATT&amp;CK {f.mitre.id} <ExternalLink className="w-3 h-3" aria-hidden="true" />
          </a>
        )}
        <span>{f.kind === 'state' ? 'Clears itself once it is fixed' : 'Stays until you review it'}</span>
      </div>

      {f.status !== 'resolved' && (
        <div className="mt-4 flex flex-wrap items-center gap-2">
          {f.status === 'open' && (
            <>
              <button type="button" disabled={busy} onClick={() => onAct(f.id, 'acknowledge')} className="btn-pill disabled:opacity-50">
                <CheckCircle2 className="w-4 h-4" /> I have seen this
              </button>
              {f.can_mark_safe && !confirmSafe && (
                <button type="button" disabled={busy} onClick={() => setConfirmSafe(true)} className="btn-pill disabled:opacity-50">
                  Mark as safe
                </button>
              )}
              {f.can_mark_safe && confirmSafe && (
                <span className="inline-flex flex-wrap items-center gap-2 text-sm text-[var(--tx)]">
                  Treat this as normal from now on?
                  <button type="button" disabled={busy} onClick={() => { setConfirmSafe(false); onAct(f.id, 'safe'); }} className="btn-pill btn-main">Yes, it is safe</button>
                  <button type="button" onClick={() => setConfirmSafe(false)} className="btn-pill">Cancel</button>
                </span>
              )}
            </>
          )}
          {reviewed && (
            <button type="button" disabled={busy} onClick={() => onAct(f.id, 'reopen')} className="btn-pill disabled:opacity-50">
              {f.status === 'safe' ? <Undo2 className="w-4 h-4" /> : <RotateCcw className="w-4 h-4" />} Reopen
            </button>
          )}
        </div>
      )}
    </article>
  );
};
