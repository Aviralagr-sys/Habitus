import React from 'react';
import { card } from '../../views/ActivityView';
import { SeverityPill } from '../parts';
import { Chip, ConfidencePill, StatusPill, Time } from './Shared';
import { Frame } from './Frame';
import { useSecurityData } from '../useSecurityData';
import { telemetryApi } from '../../../services/api';
import type { SectionId } from '../sectionList';
import type { PostureStatus, SecuritySummary } from '../../../types/api';

const ORDER: PostureStatus[] = ['failed', 'warning', 'unknown', 'unsupported', 'healthy'];

export const OverviewSummary: React.FC<{ apiKey: string; device: string; refreshKey: number; go: (s: SectionId, incident?: number) => void }> = ({ apiKey, device, refreshKey, go }) => {
  const { load, reload } = useSecurityData<SecuritySummary>((s) => telemetryApi.getSecurityView<SecuritySummary>(apiKey, 'summary', device, s), [apiKey, device, refreshKey], 20000);
  return (
    <Frame load={load} reload={reload} label="security summary">
      {(d) => (
        <section className="grid gap-4 md:grid-cols-2" aria-label="Security at a glance">
          <div className={`${card} p-5`}>
            <h3 className="text-base font-semibold sora text-[var(--tx)]">Incidents</h3>
            {d.incidents.open === 0 ? (
              <p className="mt-2 text-sm text-[var(--mu)]">{d.state === 'ok' ? 'No open incident. Nothing has combined into a pattern worth investigating.' : 'Not known: the sampler is not reporting.'}</p>
            ) : (
              <ul className="mt-2 space-y-2">
                {d.incidents.newest.map((i) => (
                  <li key={i.id}><button type="button" onClick={() => go('incidents', i.id)} className="w-full text-left rounded-xl border border-[var(--ln)] p-3 cursor-pointer hover:border-[var(--tx)]"><div className="flex flex-wrap items-center gap-2"><SeverityPill severity={i.severity} /><ConfidencePill c={i.confidence} /></div><div className="mt-1 text-sm font-medium text-[var(--tx)]">{i.title}</div><div className="text-xs text-[var(--mu)]"><Time iso={i.last_seen} prefix="Latest sign " /></div></button></li>
                ))}
              </ul>
            )}
            {d.incidents.open > 3 && <button type="button" onClick={() => go('incidents')} className="mt-2 btn-pill">See all {d.incidents.open}</button>}
          </div>

          <div className={`${card} p-5`}>
            <h3 className="text-base font-semibold sora text-[var(--tx)]">Security posture</h3>
            {d.posture.total === 0 ? <p className="mt-2 text-sm text-[var(--mu)]">No settings have been read yet.</p> : (
              <>
                <div className="mt-2 flex flex-wrap gap-2">{ORDER.filter((s) => (d.posture.counts[s] ?? 0) > 0).map((s) => <span key={s} className="inline-flex items-center gap-1.5"><StatusPill status={s} /><span className="text-sm tabular-nums text-[var(--tx)]">{d.posture.counts[s]}</span></span>)}</div>
                {d.posture.worst.length > 0 && <ul className="mt-3 space-y-1 text-sm text-[var(--tx)]">{d.posture.worst.map((w) => <li key={w.id} className="flex items-center gap-2"><StatusPill status={w.status} /> {w.label}</li>)}</ul>}
              </>
            )}
            <button type="button" onClick={() => go('posture')} className="mt-3 btn-pill">Open posture</button>
          </div>

          <div className={`${card} p-5`}>
            <h3 className="text-base font-semibold sora text-[var(--tx)]">Ransomware indicators</h3>
            <p className="mt-2 text-sm text-[var(--mu)]">{d.ransomware.watcher.note}</p>
            {d.ransomware.current && <div className="mt-2 flex flex-wrap gap-2"><Chip label="Changes in the last minute" value={d.ransomware.current.changes} /><Chip label="Renamed" value={d.ransomware.current.renamed} /><Chip label="Level" value={d.ransomware.current.level ?? 'below alert level'} /></div>}
            <button type="button" onClick={() => go('ransomware')} className="mt-3 btn-pill">Open indicators</button>
          </div>

          <div className={`${card} p-5`}>
            <h3 className="text-base font-semibold sora text-[var(--tx)]">What is not being watched</h3>
            {d.coverage_gaps.length === 0 ? <p className="mt-2 text-sm text-[var(--mu)]">{d.state === 'ok' ? 'Every reader returned data on the last check.' : 'Not known: the sampler is not reporting.'}</p> : (
              <ul className="mt-2 space-y-1.5 text-sm text-[var(--tx)]">{d.coverage_gaps.map((g) => <li key={g.id}><strong>{g.label}: </strong><span className="text-[var(--mu)]">{g.why}</span></li>)}</ul>
            )}
            <button type="button" onClick={() => go('agent')} className="mt-3 btn-pill">Agent health</button>
          </div>
        </section>
      )}
    </Frame>
  );
};
