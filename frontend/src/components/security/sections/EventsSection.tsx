import React from 'react';
import { card } from '../../views/ActivityView';
import { SeverityPill } from '../parts';
import { ConfidencePill, Empty, Table, Time } from './Shared';
import { Frame, H2, Note } from './Frame';
import { useSecurityData } from '../useSecurityData';
import { telemetryApi } from '../../../services/api';
import type { EventSource, EventsView } from '../../../types/api';
import { CircleCheck, CircleSlash, KeyRound } from 'lucide-react';

const SRC: Record<EventSource['status'], { word: string; color: string }> = {
  available: { word: 'Readable', color: 'var(--sig)' },
  needs_admin: { word: 'Needs administrator', color: 'var(--amb)' },
  disabled: { word: 'Switched off in Windows', color: 'var(--amb)' },
  unavailable: { word: 'Not available', color: 'var(--mu)' },
  not_reported: { word: 'Not reported yet', color: 'var(--mu)' },
};

export const SourceList: React.FC<{ sources: EventSource[] }> = ({ sources }) => (
  <ul className="divide-y divide-[var(--ln)]">
    {sources.map((s) => (
      <li key={s.id} className="py-3 flex gap-3">
        {s.status === 'available' ? <CircleCheck className="w-5 h-5 flex-none mt-0.5" style={{ color: SRC.available.color }} aria-hidden="true" /> : s.status === 'needs_admin' ? <KeyRound className="w-5 h-5 flex-none mt-0.5" style={{ color: SRC.needs_admin.color }} aria-hidden="true" /> : <CircleSlash className="w-5 h-5 flex-none mt-0.5 text-[var(--mu)]" aria-hidden="true" />}
        <div className="min-w-0">
          <div className="flex flex-wrap items-baseline gap-x-3"><span className="text-sm font-medium text-[var(--tx)]">{s.label}</span><span className="text-xs font-semibold uppercase tracking-wide" style={{ color: SRC[s.status].color }}>{SRC[s.status].word}</span></div>
          <p className="text-sm text-[var(--mu)] leading-snug">{s.detail}</p>
          {s.status !== 'available' && s.needs && <p className="text-xs text-[var(--mu)] mt-0.5">Needs: {s.needs}</p>}
        </div>
      </li>
    ))}
  </ul>
);

export const EventsSection: React.FC<{ apiKey: string; device: string; refreshKey: number }> = ({ apiKey, device, refreshKey }) => {
  const { load, reload } = useSecurityData<EventsView>((s) => telemetryApi.getSecurityView<EventsView>(apiKey, 'events', device, s), [apiKey, device, refreshKey], 30000);
  return (
    <Frame load={load} reload={reload} label="Windows security events">
      {(d) => (
        <>
          <H2 hint="Counts of security-relevant Windows events such as a cleared log, a new service or account change. Account names, messages and script text are never read.">Windows security events</H2>
          {d.reading === 'none' && <Note tone="warn" icon={<CircleSlash className="w-4 h-4" />} role="alert"><strong>No event log can be read right now.</strong> Events cannot be detected until at least one log below is readable. A quiet list does not mean nothing happened.</Note>}
          {d.reading === 'partial' && <Note tone="warn" icon={<KeyRound className="w-4 h-4" />}><strong>Only {d.sources_readable} of {d.sources_total} event logs are being read.</strong> Events in the others are not seen.{d.admin === false ? ' To read the Security log, start the background services from an administrator PowerShell, or add your Windows user to the “Event Log Readers” group and sign in again.' : ''}</Note>}

          <section className={`${card} p-5`} aria-label="Event sources"><h3 className="text-base font-semibold sora text-[var(--tx)] mb-1">Event sources</h3><SourceList sources={d.sources} /></section>

          <section className={`${card} p-5`} aria-label="Recent events">
            <h3 className="text-base font-semibold sora text-[var(--tx)] mb-2">Recent events</h3>
            {d.events.length === 0 ? (
              <Empty title={d.reading === 'none' || d.reading === 'unknown' ? 'Nothing is known' : 'No security events counted'}>{d.reading === 'all' ? 'All the logs are readable and nothing of interest happened recently.' : 'Only the readable logs were checked.'}</Empty>
            ) : (
              <Table head={['When', 'What happened', 'Count', 'Severity', 'Confidence', 'ATT&CK']} caption="Recent Windows security events">
                {d.events.map((e) => (
                  <tr key={`${e.type}-${e.event_ts}`}>
                    <td className="py-2 pr-4 whitespace-nowrap"><Time iso={e.time} /></td>
                    <td className="py-2 pr-4">{e.title}</td>
                    <td className="py-2 pr-4 tabular-nums">{e.n}</td>
                    <td className="py-2 pr-4"><SeverityPill severity={e.severity} /></td>
                    <td className="py-2 pr-4"><ConfidencePill c={e.confidence} /></td>
                    <td className="py-2 pr-4 text-[var(--mu)]">{e.mitre ?? '—'}</td>
                  </tr>
                ))}
              </Table>
            )}
            <p className="mt-3 text-xs text-[var(--mu)]">{d.note}</p>
          </section>
        </>
      )}
    </Frame>
  );
};
