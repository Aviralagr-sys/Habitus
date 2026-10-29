import React, { useEffect, useState } from 'react';
import { CheckCircle2, CircleDashed, CircleHelp, ChevronDown } from 'lucide-react';
import { useAuth } from '../../hooks/useAuth';
import { telemetryApi } from '../../services/api';
import type { CoverageItem, CoverageStatus, ThreatCoverage as Coverage } from '../../types/api';

const STATUS: Record<CoverageStatus, { label: string; color: string; Icon: typeof CheckCircle2 }> = {
  detects: { label: 'Detected', color: 'var(--sig)', Icon: CheckCircle2 },
  partial: { label: 'Partly', color: 'var(--amb)', Icon: CircleHelp },
  none: { label: 'Not covered', color: 'var(--mu)', Icon: CircleDashed },
};

const Row: React.FC<{ it: CoverageItem }> = ({ it }) => {
  const { label, color, Icon } = STATUS[it.status];
  return (
    <li className="rounded-2xl border border-[var(--ln)] p-3.5">
      <div className="flex items-start gap-3">
        <Icon className="w-5 h-5 flex-none mt-0.5" style={{ color }} aria-hidden="true" />
        <div className="min-w-0">
          <p className="text-sm font-semibold text-[var(--tx)]">
            {it.threat} <span className="ml-1 text-xs font-semibold uppercase tracking-wide" style={{ color }}>{label}</span>
          </p>
          <p className="mt-1 text-sm text-[var(--tx)] leading-relaxed">{it.how}</p>
          <p className="mt-1 text-sm text-[var(--mu)] leading-relaxed"><strong>Limits:</strong> {it.limits}</p>
          <p className="mt-1 text-sm text-[var(--mu)] leading-relaxed"><strong>What you can do:</strong> {it.action}</p>
        </div>
      </div>
    </li>
  );
};

/** What Habitus protects against, and what it does not. Read from the server so it can't drift from the code. */
export const ThreatCoverage: React.FC = () => {
  const { apiKey } = useAuth();
  const [data, setData] = useState<Coverage | null>(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    if (!apiKey) return;
    const ctl = new AbortController();
    telemetryApi.getSecurityCoverage(apiKey, ctl.signal).then(setData).catch(() => setFailed(true));
    return () => ctl.abort();
  }, [apiKey]);

  const all = data?.groups.flatMap((g) => g.items) ?? [];
  const n = (s: CoverageStatus) => all.filter((i) => i.status === s).length;
  if (failed) return null;
  return (
    <details className="rounded-[20px] border border-[var(--ln)] bg-[color-mix(in_srgb,var(--bg)_72%,transparent)] backdrop-blur-xl p-5 sm:p-6 group" aria-label="What Habitus protects you from">
      <summary className="cursor-pointer list-none flex items-center justify-between gap-3">
        <span>
          <span className="block text-base font-semibold sora text-[var(--tx)]">What Habitus protects you from, and what it doesn’t</span>
          <span className="block mt-1 text-sm text-[var(--mu)]">
            {data ? `${n('detects')} threats detected · ${n('partial')} partly · ${n('none')} not covered` : 'Loading…'}
          </span>
        </span>
        <ChevronDown className="w-5 h-5 flex-none text-[var(--mu)] transition-transform group-open:rotate-180" aria-hidden="true" />
      </summary>
      {data && (
        <div className="mt-5 space-y-6">
          <p className="text-sm text-[var(--mu)] max-w-[70ch]">
            Habitus warns you about suspicious activity; it is not an antivirus and cannot promise protection from every attack. “Not covered” items are listed on purpose so you know where to rely on other tools.
          </p>
          {data.groups.map((g) => (
            <section key={g.id} aria-label={g.title}>
              <h3 className="text-sm font-semibold uppercase tracking-wide text-[var(--mu)] mb-2">{g.title}</h3>
              <ul className="space-y-2">{g.items.map((it) => <Row key={it.threat} it={it} />)}</ul>
            </section>
          ))}
        </div>
      )}
    </details>
  );
};
