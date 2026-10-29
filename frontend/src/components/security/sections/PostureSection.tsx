import React from 'react';
import { card } from '../../views/ActivityView';
import { Chip, Empty, StatusPill, Time } from './Shared';
import { Frame, H2 } from './Frame';
import { useSecurityData } from '../useSecurityData';
import { telemetryApi } from '../../../services/api';
import type { PostureView } from '../../../types/api';

export const PostureSection: React.FC<{ apiKey: string; device: string; refreshKey: number }> = ({ apiKey, device, refreshKey }) => {
  const { load, reload } = useSecurityData<PostureView>((s) => telemetryApi.getSecurityView<PostureView>(apiKey, 'posture', device, s), [apiKey, device, refreshKey], 30000);
  return (
    <Frame load={load} reload={reload} label="security posture">
      {(d) => (
        <>
          <H2 hint="Each setting is read from Windows, with the evidence and the time it was read. A setting that could not be read is never shown as healthy.">Security posture</H2>
          <div className="flex flex-wrap gap-2" aria-label="Totals">
            {d.statuses.map((s) => (
              <span key={s} className="inline-flex items-center gap-1.5">
                <StatusPill status={s} />
                <span className="text-sm tabular-nums text-[var(--tx)]">{d.counts[s] ?? 0}</span>
              </span>
            ))}
          </div>
          {d.checks.length === 0 ? (
            <Empty title="No settings have been read">The posture reader has not reported. Check the Agent health tab.</Empty>
          ) : (
            d.groups.map((g) => (
              <section key={g.name} className={`${card} p-5`} aria-label={g.name}>
                <h3 className="text-base font-semibold sora text-[var(--tx)]">{g.name}</h3>
                <ul className="mt-3 divide-y divide-[var(--ln)]">
                  {g.checks.map((c) => (
                    <li key={c.id} className="py-3 space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-medium text-[var(--tx)]">{c.label}</span>
                        <StatusPill status={c.status} />
                        {c.needs && <Chip label="Needs" value={c.needs.replace(/_/g, ' ')} />}
                        <span className="ml-auto text-xs text-[var(--mu)]">Read <Time iso={c.observed_at} /></span>
                      </div>
                      <p className="text-sm text-[var(--tx)]"><span className="text-[var(--mu)]">Evidence: </span>{c.evidence}</p>
                      <p className="text-sm text-[var(--mu)] leading-relaxed">{c.why}</p>
                      {c.remediation && c.status !== 'healthy' && (
                        <p className="text-sm text-[var(--tx)] leading-relaxed"><strong>What to do: </strong>{c.remediation}</p>
                      )}
                    </li>
                  ))}
                </ul>
              </section>
            ))
          )}
        </>
      )}
    </Frame>
  );
};
