import React, { useMemo, useState } from 'react';
import { card } from '../../views/ActivityView';
import { SeverityPill } from '../parts';
import { Empty, Mono } from './Shared';
import { Frame, H2 } from './Frame';
import { useSecurityData } from '../useSecurityData';
import { telemetryApi } from '../../../services/api';
import type { ProcessesView } from '../../../types/api';

export const ProcessesSection: React.FC<{ apiKey: string; device: string; refreshKey: number }> = ({ apiKey, device, refreshKey }) => {
  const { load, reload } = useSecurityData<ProcessesView>((s) => telemetryApi.getSecurityView<ProcessesView>(apiKey, 'processes', device, s), [apiKey, device, refreshKey], 30000);
  const [q, setQ] = useState('');
  const [flaggedOnly, setFlaggedOnly] = useState(false);
  return (
    <Frame load={load} reload={reload} label="processes">
      {(d) => <Body d={d} q={q} setQ={setQ} flaggedOnly={flaggedOnly} setFlaggedOnly={setFlaggedOnly} />}
    </Frame>
  );
};

const Body: React.FC<{ d: ProcessesView; q: string; setQ: (v: string) => void; flaggedOnly: boolean; setFlaggedOnly: (v: boolean) => void }> = ({ d, q, setQ, flaggedOnly, setFlaggedOnly }) => {
  const rows = useMemo(() => d.processes.filter((p) => (!flaggedOnly || p.flags.length > 0) && (!q || p.proc.toLowerCase().includes(q.toLowerCase()))), [d.processes, q, flaggedOnly]);
  return (
    <>
      <H2 hint={d.note}>Process explorer</H2>
      <div className="flex flex-wrap items-center gap-3">
        <label className="text-sm text-[var(--tx)]">
          <span className="sr-only">Filter by program name</span>
          <input value={q} onChange={(e) => setQ(e.target.value.slice(0, 64))} placeholder="Filter by name" className="rounded-full border border-[var(--ln)] bg-transparent px-4 py-1.5 text-sm text-[var(--tx)] w-56" />
        </label>
        <label className="inline-flex items-center gap-2 text-sm text-[var(--tx)] cursor-pointer"><input type="checkbox" checked={flaggedOnly} onChange={(e) => setFlaggedOnly(e.target.checked)} className="accent-[var(--sig)]" /> Only flagged</label>
        <span className="text-xs text-[var(--mu)] tabular-nums">{rows.length} of {d.processes.length}</span>
      </div>
      {d.processes.length === 0 ? (
        <Empty title={d.state === 'ok' ? 'No program stands out' : 'Nothing known'}>{d.state === 'ok' ? 'No listening program, risky startup entry, shell chain, unusual outbound connection or heavy writer was seen on the last check.' : 'The sampler has not reported, so this list is empty because nothing is known.'}</Empty>
      ) : rows.length === 0 ? (
        <Empty title="No program matches the filter" />
      ) : (
        <ul className="space-y-3">
          {rows.map((p) => (
            <li key={p.proc} className={`${card} p-4`}>
              <div className="flex flex-wrap items-center gap-2">
                <Mono>{p.proc}</Mono>
                {p.risk && <SeverityPill severity={p.risk} />}
                {p.loc && <span className="text-xs text-[var(--mu)]">from {p.loc.replace(/_/g, ' ')}</span>}
                {p.sig && <span className="text-xs text-[var(--mu)]">signature: {p.sig}</span>}
              </div>
              {p.seen_as.length > 0 && <p className="mt-1.5 text-sm text-[var(--tx)]">{p.seen_as.join(' · ')}</p>}
              <div className="mt-1.5 flex flex-wrap gap-x-4 text-xs text-[var(--mu)] tabular-nums">
                {p.ports.length > 0 && <span>Ports {p.ports.join(', ')}</span>}
                {p.connections > 0 && <span>{p.connections} connections to {p.hosts} hosts</span>}
                {p.written_mb > 0 && <span>Wrote {p.written_mb} MB during file bursts</span>}
              </div>
              {p.flags.length > 0 && (
                <ul className="mt-2 space-y-1">{p.flags.map((f) => <li key={f.finding_id} className="text-sm text-[var(--tx)] flex items-center gap-2"><SeverityPill severity={f.severity} /> {f.title}</li>)}</ul>
              )}
            </li>
          ))}
        </ul>
      )}
    </>
  );
};
