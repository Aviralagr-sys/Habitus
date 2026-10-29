import React from 'react';
import { card } from '../../views/ActivityView';
import { ThreatCoverage } from '../ThreatCoverage';
import { Frame, H2 } from './Frame';
import { useSecurityData } from '../useSecurityData';
import { telemetryApi } from '../../../services/api';
import type { CoverageLive } from '../../../types/api';

/** The static map ("what each rule is for") plus, per rule, whether the data it needs is being read on this device right now. */
export const CoverageSection: React.FC<{ apiKey: string; device: string; refreshKey: number }> = ({ apiKey, device, refreshKey }) => {
  const { load, reload } = useSecurityData<CoverageLive>((s) => telemetryApi.getSecurityView<CoverageLive>(apiKey, 'coverage/live', device, s), [apiKey, device, refreshKey], 30000);
  return (
    <div className="space-y-5">
      <Frame load={load} reload={reload} label="live coverage">
        {(d) => {
          const rules = Object.entries(d.rules);
          const active = rules.filter(([, r]) => r.active).length;
          return (
            <>
              <H2 hint="A detection only protects you while the reader behind it is working on this laptop. This is the live state of each one.">Threat coverage on this device</H2>
              <section className={`${card} p-5`} aria-label="Live coverage">
                <p className="text-sm text-[var(--tx)]"><strong>{active} of {rules.length}</strong> detections have the data they need right now.</p>
                <ul className="mt-3 grid gap-2 md:grid-cols-2">
                  {rules.map(([id, r]) => (
                    <li key={id} className="rounded-xl border border-[var(--ln)] p-3 text-sm">
                      <div className="flex items-center justify-between gap-2"><span className="font-mono text-[13px] text-[var(--tx)]">{id}</span><span className="text-xs font-semibold uppercase tracking-wide" style={{ color: r.active ? 'var(--sig)' : 'var(--amb)' }}>{r.active ? 'Active' : 'Not active'}</span></div>
                      {r.reason && <p className="mt-1 text-[var(--mu)] leading-snug">{r.reason}</p>}
                    </li>
                  ))}
                </ul>
              </section>
            </>
          );
        }}
      </Frame>
      <ThreatCoverage />
    </div>
  );
};
