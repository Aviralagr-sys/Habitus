import React from 'react';
import { card } from '../../views/ActivityView';
import { Chip, Empty, Time } from './Shared';
import { Frame, H2, Note } from './Frame';
import { SourceList } from './EventsSection';
import { useSecurityData } from '../useSecurityData';
import { telemetryApi } from '../../../services/api';
import type { AgentView, CollectorRow } from '../../../types/api';
import { KeyRound } from 'lucide-react';

const COLL: Record<CollectorRow['status'], { word: string; color: string }> = {
  reading: { word: 'Reading', color: 'var(--sig)' },
  stale: { word: 'Stale', color: 'var(--amb)' },
  off: { word: 'Off', color: 'var(--mu)' },
  needs_admin: { word: 'Needs administrator', color: 'var(--amb)' },
  not_reported: { word: 'Not supported by this sampler', color: 'var(--mu)' },
  not_reading: { word: 'Not reading', color: 'var(--rest)' },
};

export const AgentSection: React.FC<{ apiKey: string; device: string; refreshKey: number }> = ({ apiKey, device, refreshKey }) => {
  const { load, reload } = useSecurityData<AgentView>((s) => telemetryApi.getSecurityView<AgentView>(apiKey, 'agent-health', device, s), [apiKey, device, refreshKey], 20000);
  return (
    <Frame load={load} reload={reload} label="agent health">
      {(d) => (
        <>
          <H2 hint="Whether the sampler on the laptop is running and which of its readers are actually producing data. A reader that is not reading means that protection is not active.">Agent health</H2>
          <section className={`${card} p-5`} aria-label="Sampler">
            <h3 className="text-base font-semibold sora text-[var(--tx)]">Sampler</h3>
            {d.agent === null ? <div className="mt-3"><Empty title="No sampler has reported" /></div> : (
              <div className="mt-3 flex flex-wrap gap-2">
                <Chip label="Last report" value={<Time iso={d.last_seen} />} />
                <Chip label="Version" value={d.agent.version ?? 'unknown (older sampler)'} />
                <Chip label="Platform" value={d.agent.platform ?? 'unknown'} />
                <Chip label="Administrator" value={d.agent.is_admin === null ? 'unknown' : d.agent.is_admin ? 'yes' : 'no'} />
                <Chip label="Privacy notice" value={`v${d.agent.notice_version} (current v${d.agent.current_notice_version})`} />
                {d.agent.sampler_errors !== null && <Chip label="Read errors" value={d.agent.sampler_errors} />}
                {d.agent.uptime_s !== null && <Chip label="Running for" value={`${Math.round(d.agent.uptime_s / 60)} min`} />}
              </div>
            )}
          </section>
          {d.agent?.is_admin === false && <Note tone="warn" icon={<KeyRound className="w-4 h-4" />}><strong>The sampler is not running as administrator.</strong> The Security event log, BitLocker, TPM and restore points cannot be read; they are shown as “needs administrator”, never as healthy. To read them, stop the background services, open PowerShell with “Run as administrator”, and run <code className="font-mono">server_data\start_background_services.ps1</code>. Habitus cannot raise its own rights.</Note>}
          <section className={`${card} p-5`} aria-label="Readers">
            <h3 className="text-base font-semibold sora text-[var(--tx)]">Readers</h3>
            <ul className="mt-2 divide-y divide-[var(--ln)]">
              {d.collectors.map((c) => (
                <li key={c.id} className="py-2.5 flex flex-wrap items-baseline gap-x-3">
                  <span className="text-sm font-medium text-[var(--tx)] min-w-[200px]">{c.label}</span>
                  <span className="text-xs font-semibold uppercase tracking-wide" style={{ color: COLL[c.status].color }}>{COLL[c.status].word}</span>
                  <span className="text-sm text-[var(--mu)] basis-full sm:basis-auto">{c.detail}</span>
                </li>
              ))}
            </ul>
          </section>
          <section className={`${card} p-5`} aria-label="Event logs">
            <h3 className="text-base font-semibold sora text-[var(--tx)]">Windows event logs</h3>
            <SourceList sources={d.event_sources.length ? d.event_sources : []} />
            {d.event_sources.length === 0 && <p className="mt-2 text-sm text-[var(--mu)]">No report yet.</p>}
          </section>
        </>
      )}
    </Frame>
  );
};
