import React from 'react';
import { card } from '../../views/ActivityView';
import { Chip, Table } from './Shared';
import { Frame, H2, Note } from './Frame';
import { useSecurityData } from '../useSecurityData';
import { telemetryApi } from '../../../services/api';
import type { SecurityConfig } from '../../../types/api';
import { FileCode } from 'lucide-react';

const Sect: React.FC<{ title: string; children: React.ReactNode }> = ({ title, children }) => <section className={`${card} p-5`} aria-label={title}><h3 className="text-base font-semibold sora text-[var(--tx)] mb-2">{title}</h3>{children}</section>;
const scalar = (v: unknown) => (Array.isArray(v) ? v.join(', ') : typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v));

export const ConfigSection: React.FC<{ apiKey: string }> = ({ apiKey }) => {
  const { load, reload } = useSecurityData<SecurityConfig>((s) => telemetryApi.getSecurityConfig(apiKey, s), [apiKey], 0);
  return (
    <Frame load={load} reload={reload} label="configuration">
      {(c) => (
        <>
          <H2 hint="Every number the detections use, shown read-only so it can be audited.">Configuration</H2>
          <Note icon={<FileCode className="w-4 h-4" />}>{c.note}</Note>
          <Sect title="Retention and learning"><div className="flex flex-wrap gap-2">{Object.entries(c.retention).filter(([k]) => k !== 'note').map(([k, v]) => <Chip key={k} label={k.replace(/_/g, ' ')} value={scalar(v)} />)}<Chip label="Learning period" value={`${c.learning.minutes} min`} /></div><p className="mt-2 text-sm text-[var(--mu)]">{String(c.retention.note)} {c.learning.note}</p></Sect>
          <Sect title="Notifications"><ul className="space-y-1.5 text-sm text-[var(--tx)]">{Object.entries(c.notifications).map(([k, v]) => <li key={k}><strong className="capitalize">{k}: </strong><span className="text-[var(--mu)]">{v}</span></li>)}</ul></Sect>
          <Sect title="Ransomware thresholds"><div className="flex flex-wrap gap-2">{Object.entries((c.ransomware.levels ?? {}) as Record<string, { min_score: number }>).map(([k, v]) => <Chip key={k} label={`${k} at score`} value={v.min_score} />)}<Chip label="Judged window" value={`${String(c.ransomware.judged_window_s)} s`} /></div><p className="mt-2 text-sm text-[var(--mu)]">Watched folders: {scalar(c.ransomware.default_folders)}. Skipped folder names: {scalar(c.ransomware.excluded_folder_names)}. Change them on the laptop in <code className="font-mono">{String(c.ransomware.agent_config_file)}</code>, for example <code className="font-mono break-all">{String(c.ransomware.agent_config_example)}</code></p></Sect>
          <Sect title="Resource spike thresholds"><Table head={['Measure', 'Minimum level', 'Minimum rise', 'Samples in a row', 'Alerts alone at']} caption="Spike thresholds">{c.spikes.map((s) => <tr key={s.metric}><td className="py-2 pr-4">{s.label}</td><td className="py-2 pr-4 tabular-nums">{s.min_absolute} {s.unit}</td><td className="py-2 pr-4 tabular-nums">{s.min_rise}</td><td className="py-2 pr-4 tabular-nums">{s.sustain_samples}</td><td className="py-2 pr-4 tabular-nums">{s.alert_alone_at ?? '—'}</td></tr>)}</Table></Sect>
          <Sect title="Windows events it recognises"><Table head={['Event', 'Severity', 'Confidence']} caption="Recognised Windows events">{c.events.map((e) => <tr key={e.type}><td className="py-2 pr-4">{e.title}</td><td className="py-2 pr-4 capitalize">{e.severity}</td><td className="py-2 pr-4 capitalize">{e.confidence}</td></tr>)}</Table></Sect>
          <Sect title="Event logs read"><ul className="space-y-1 text-sm text-[var(--tx)]">{c.event_sources.map((s) => <li key={s.id}><strong>{s.log}</strong> <span className="text-[var(--mu)]">needs {s.needs}</span></li>)}</ul></Sect>
          <Sect title="Incident rules"><ul className="space-y-1.5 text-sm text-[var(--tx)]">{Object.entries(c.incidents).map(([k, v]) => <li key={k}><strong>{k.replace(/_/g, ' ')}: </strong><span className="text-[var(--mu)]">{String(v)}</span></li>)}</ul></Sect>
          <Sect title="Posture thresholds"><div className="flex flex-wrap gap-2">{Object.entries(c.posture).map(([k, v]) => <Chip key={k} label={k.replace(/_/g, ' ')} value={v} />)}</div></Sect>
        </>
      )}
    </Frame>
  );
};
