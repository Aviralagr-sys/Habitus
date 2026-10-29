import React from 'react';
import { card } from '../../views/ActivityView';
import { SeverityPill } from '../parts';
import { Chip, ConfidencePill, Empty, Limits, StatusPill, Time } from './Shared';
import { Frame, H2, Note } from './Frame';
import { useSecurityData } from '../useSecurityData';
import { telemetryApi } from '../../../services/api';
import type { RansomwareView } from '../../../types/api';
import { Eye, EyeOff } from 'lucide-react';

const WATCHER_TONE: Record<RansomwareView['watcher']['status'], 'info' | 'warn'> = { watching: 'info', stale: 'warn', watcher_off: 'warn', not_reporting: 'warn', not_watching: 'warn' };

const Bars: React.FC<{ series: RansomwareView['series'] }> = ({ series }) => {
  const max = Math.max(1, ...series.map((s) => s.changes));
  const w = 6;
  return (
    <figure>
      <svg viewBox={`0 0 ${Math.max(1, series.length) * w} 60`} className="w-full h-24" role="img" aria-label={`File changes per 10 seconds over the last 30 minutes. Highest ${max}.`} preserveAspectRatio="none">
        {series.map((s, i) => {
          const h = Math.max(1, (s.changes / max) * 56);
          const r = Math.min(h, (s.renamed / max) * 56);
          return (
            <g key={s.start}>
              <rect x={i * w + 0.5} y={58 - h} width={w - 1} height={h} fill="var(--mu)" opacity="0.55"><title>{`${s.start}: ${s.changes} changes, ${s.renamed} renamed`}</title></rect>
              {r > 0 && <rect x={i * w + 0.5} y={58 - r} width={w - 1} height={r} fill="var(--rest)" />}
            </g>
          );
        })}
      </svg>
      <figcaption className="mt-1 text-xs text-[var(--mu)]">Each bar is 10 seconds of counts: grey is all changes, red the part that were renames. Highest bar: {max}. File names are never read.</figcaption>
    </figure>
  );
};

export const RansomwareSection: React.FC<{ apiKey: string; device: string; refreshKey: number }> = ({ apiKey, device, refreshKey }) => {
  const { load, reload } = useSecurityData<RansomwareView>((s) => telemetryApi.getSecurityView<RansomwareView>(apiKey, 'ransomware', device, s), [apiKey, device, refreshKey], 15000);
  return (
    <Frame load={load} reload={reload} label="ransomware indicators">
      {(d) => (
        <>
          <H2 hint="Counts how fast files change in your folders and how they change. It reports evidence and a confidence level, never a verdict, and it cannot stop or undo anything.">Ransomware indicators</H2>
          <Note tone={WATCHER_TONE[d.watcher.status]} icon={d.watcher.status === 'watching' ? <Eye className="w-4 h-4" /> : <EyeOff className="w-4 h-4" />}>
            <strong>{{ watching: 'Watching', stale: 'Stopped reporting', watcher_off: 'Folder watcher is off', not_reporting: 'Not supported by this sampler', not_watching: 'Not watching' }[d.watcher.status]}.</strong> {d.watcher.note}
            <div className="mt-2 flex flex-wrap gap-2">
              {d.watcher.mode && <Chip label="Backend" value={d.watcher.mode} />}
              {d.watcher.unsent !== null && <Chip label="Waiting to send" value={d.watcher.unsent} />}
              {d.watcher.dropped !== null && <Chip label="Dropped (queue full)" value={d.watcher.dropped} />}
            </div>
          </Note>

          <section className={`${card} p-5`} aria-label="Last 30 minutes">
            <h3 className="text-base font-semibold sora text-[var(--tx)]">Last 30 minutes</h3>
            {d.series.length === 0 ? (
              <div className="mt-3"><Empty title={d.watcher.status === 'watching' ? 'No file changes were counted' : 'No counts available'}>{d.watcher.status === 'watching' ? 'Quiet folders. This is a real zero: the watcher is running.' : 'There is nothing to show because the watcher is not reporting. This is not the same as quiet folders.'}</Empty></div>
            ) : (
              <div className="mt-3"><Bars series={d.series} /></div>
            )}
            {d.current && (
              <div className="mt-4 space-y-2">
                <div className="flex flex-wrap items-center gap-2 text-sm text-[var(--tx)]">
                  <strong>Last minute:</strong> score {d.current.score}
                  {d.current.level ? <span className="rounded-full border border-[var(--ln)] px-2 py-0.5 text-xs uppercase">{d.current.level} indicator</span> : <span className="text-[var(--mu)]">below the alert level ({Math.min(...Object.values(d.thresholds.levels))})</span>}
                </div>
                <div className="flex flex-wrap gap-2">
                  <Chip label="Changes" value={d.current.changes} />
                  <Chip label="Renamed" value={d.current.renamed} />
                  <Chip label="Created" value={d.current.created} />
                  <Chip label="Deleted" value={d.current.deleted} />
                  <Chip label="Folders touched" value={d.current.dirs} />
                </div>
                {d.current.signals.length > 0 && <p className="text-xs text-[var(--mu)]">Contributing signals: {d.current.signals.map((s) => `${s.id.replace(/_/g, ' ')} (+${s.points})`).join(', ')}.</p>}
              </div>
            )}
          </section>

          <section aria-label="Indicators raised" className="space-y-3">
            <h3 className="text-base font-semibold sora text-[var(--tx)]">Indicators raised</h3>
            {d.findings.length === 0 ? (
              <Empty title={d.watcher.status === 'watching' ? 'No ransomware indicator raised' : 'Nothing known'}>{d.watcher.status === 'watching' ? 'Behaviour in the watched folders has looked ordinary.' : 'Indicators cannot be raised while the watcher is not reporting.'}</Empty>
            ) : (
              d.findings.map((f) => (
                <article key={f.id} className={`${card} p-5`}>
                  <div className="flex flex-wrap items-center gap-2"><SeverityPill severity={f.severity} /><ConfidencePill c={f.confidence} /><span className="ml-auto text-xs text-[var(--mu)]"><Time iso={f.last_seen} prefix="Last " /></span></div>
                  <h4 className="mt-2 text-base font-semibold text-[var(--tx)]">{f.title}</h4>
                  <p className="mt-1 text-sm text-[var(--mu)] leading-relaxed">{f.summary}</p>
                  {f.signals && f.signals.length > 0 && <ul className="mt-2 ml-5 list-disc text-sm text-[var(--tx)] space-y-1">{f.signals.map((s) => <li key={s.id}>{s.text}</li>)}</ul>}
                  {f.benign && f.benign.length > 0 && (
                    <details className="mt-3"><summary className="cursor-pointer text-sm font-semibold text-[var(--tx)]">Harmless explanations</summary><ul className="mt-2 ml-5 list-disc text-sm text-[var(--mu)] space-y-1">{f.benign.map((b) => <li key={b}>{b}</li>)}</ul></details>
                  )}
                </article>
              ))
            )}
          </section>

          <section className={`${card} p-5`} aria-label="Protections against ransomware">
            <h3 className="text-base font-semibold sora text-[var(--tx)]">Related protections</h3>
            {d.protections.length === 0 ? <p className="mt-2 text-sm text-[var(--mu)]">Not read yet.</p> : (
              <ul className="mt-2 divide-y divide-[var(--ln)]">
                {d.protections.map((p) => (
                  <li key={p.id} className="py-2.5"><div className="flex flex-wrap items-center gap-2"><span className="text-sm font-medium text-[var(--tx)]">{p.label}</span><StatusPill status={p.status} /></div><p className="mt-1 text-sm text-[var(--mu)]">{p.evidence} {p.status !== 'healthy' && p.remediation}</p></li>
                ))}
              </ul>
            )}
          </section>
          <Limits items={d.limits} />
        </>
      )}
    </Frame>
  );
};
