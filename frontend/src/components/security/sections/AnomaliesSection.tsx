import React from 'react';
import { card } from '../../views/ActivityView';
import { Chip, Empty, Table, Time } from './Shared';
import { Frame, H2, Note } from './Frame';
import { useSecurityData } from '../useSecurityData';
import { telemetryApi } from '../../../services/api';
import type { AnomaliesView } from '../../../types/api';
import { Info } from 'lucide-react';

export const AnomaliesSection: React.FC<{ apiKey: string; device: string; refreshKey: number }> = ({ apiKey, device, refreshKey }) => {
  const { load, reload } = useSecurityData<AnomaliesView>((s) => telemetryApi.getSecurityView<AnomaliesView>(apiKey, 'anomalies', device, s), [apiKey, device, refreshKey], 30000);
  return (
    <Frame load={load} reload={reload} label="resource anomalies">
      {(d) => (
        <>
          <H2 hint="Sudden or extreme use of CPU, memory, disk, network or temperature, judged against this laptop’s own recent normal. A spike is reported on its own: it does not need another security signal.">Resource anomalies</H2>
          {d.note && <Note tone="warn" icon={<Info className="w-4 h-4" />}>{d.note}</Note>}
          <section className={`${card} p-5`} aria-label="Recent spikes">
            <h3 className="text-base font-semibold sora text-[var(--tx)] mb-2">Recent spikes</h3>
            {d.events.length === 0 ? <Empty title="No spike recorded">Nothing has gone far above its normal level recently.</Empty> : (
              <ul className="divide-y divide-[var(--ln)]">
                {d.events.map((e) => (
                  <li key={e.id} className="py-3 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-medium text-[var(--tx)]">{e.title ?? e.label}</span>
                      <span className="rounded-full border border-[var(--ln)] px-2 py-0.5 text-xs text-[var(--mu)]">{e.state === 'open' ? 'Happening now' : 'Ended'}</span>
                      {e.suppressed ? <span className="text-xs text-[var(--mu)]">Kept as evidence; the threshold alert covers it</span> : null}
                      <span className="ml-auto text-xs text-[var(--mu)]"><Time iso={e.last_seen} prefix="Last " /></span>
                    </div>
                    <div className="flex flex-wrap gap-2"><Chip label="Peak" value={e.display.peak} /><Chip label="Normal" value={e.display.normal ?? 'still learning'} /><Chip label="Alerts above" value={e.display.trigger} />{e.recurrences > 0 && <Chip label="Repeats" value={e.recurrences} />}</div>
                    <p className="text-sm text-[var(--mu)] leading-relaxed">{e.summary}</p>
                  </li>
                ))}
              </ul>
            )}
          </section>
          <section className={`${card} p-5`} aria-label="Learned baselines">
            <h3 className="text-base font-semibold sora text-[var(--tx)] mb-2">What is normal here</h3>
            {d.baselines === null ? <Empty title="Baselines are not available">They could not be computed right now. This is not the same as “normal”.</Empty> : (
              <Table head={['Measure', 'Normal', 'Alerts above', 'Samples']} caption="Learned baselines per measure">
                {d.baselines.map((b) => (
                  <tr key={b.metric}><td className="py-2 pr-4">{b.label}</td><td className="py-2 pr-4 tabular-nums">{b.learning ? 'still learning' : b.normal}</td><td className="py-2 pr-4 tabular-nums">{b.learning ? '—' : b.trigger}</td><td className="py-2 pr-4 tabular-nums">{b.samples}</td></tr>
                ))}
              </Table>
            )}
          </section>
          <details className="rounded-2xl border border-[var(--ln)] p-4"><summary className="cursor-pointer text-sm font-semibold text-[var(--tx)]">How a spike is decided</summary><ul className="mt-2 ml-5 list-disc space-y-1.5 text-sm text-[var(--mu)]">{d.how.map((h) => <li key={h}>{h}</li>)}</ul></details>
        </>
      )}
    </Frame>
  );
};
