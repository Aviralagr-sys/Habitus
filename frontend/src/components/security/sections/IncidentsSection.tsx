import React, { useEffect, useState } from 'react';
import { card } from '../../views/ActivityView';
import { SeverityPill } from '../parts';
import { Chip, ConfidencePill, Empty, Mono, Time } from './Shared';
import { Frame, H2, Note } from './Frame';
import { ProposeForm, ResponseCard } from './ResponsePanels';
import { describeError, useSecurityData } from '../useSecurityData';
import { telemetryApi } from '../../../services/api';
import type { IncidentDetail, IncidentList, IncidentStatus, ResponsesView } from '../../../types/api';
import { ArrowLeft, TriangleAlert } from 'lucide-react';

const STATUS_WORD: Record<IncidentStatus, string> = { open: 'Open', investigating: 'Investigating', resolved: 'Resolved', false_positive: 'False positive', accepted_risk: 'Accepted risk' };
const CATEGORY: Record<string, string> = { execution: 'Execution', persistence: 'Persistence', evasion: 'Defence evasion', impact: 'Impact', network: 'Network', credential: 'Credentials', discovery: 'Discovery', resource: 'Resources' };

export const IncidentsSection: React.FC<{ apiKey: string; device: string; refreshKey: number; openId: number | null; onOpen: (id: number | null) => void }> = ({ apiKey, device, refreshKey, openId, onOpen }) => {
  const [filter, setFilter] = useState<'active' | 'all'>('active');
  const { load, reload } = useSecurityData<IncidentList>((s) => telemetryApi.getSecurityView<IncidentList>(apiKey, 'incidents', device, s, `&status=${filter}`), [apiKey, device, refreshKey, filter], 20000);
  if (openId !== null) return <Detail apiKey={apiKey} device={device} id={openId} onBack={() => { onOpen(null); reload(); }} />;
  return (
    <Frame load={load} reload={reload} label="incidents">
      {(d) => (
        <>
          <H2 hint="An incident groups signs that appear to belong together: for example a document starting a shell and then a new startup entry. Severity (how bad it would be) and confidence (how sure the detection is) are separate.">Incidents</H2>
          <div role="tablist" aria-label="Incident filter" className="inline-flex gap-1 p-1 rounded-full border border-[var(--ln)] bg-[var(--gl)]">
            {(['active', 'all'] as const).map((f) => <button key={f} role="tab" aria-selected={filter === f} onClick={() => setFilter(f)} className={`px-3.5 py-1.5 rounded-full text-sm font-medium border-none cursor-pointer ${filter === f ? 'bg-[var(--tx)] text-[var(--bg)]' : 'bg-transparent text-[var(--mu)] hover:text-[var(--tx)]'}`}>{f === 'active' ? 'Needs attention' : 'All, including closed'}</button>)}
          </div>
          {d.incidents.length === 0 ? (
            <Empty title={d.state === 'ok' ? (filter === 'active' ? 'No open incident' : 'No incident recorded') : 'Nothing known'}>
              {d.state === 'ok' ? 'No group of signs has met the bar for an incident. Single findings are still listed on the Overview tab.' : 'Incidents cannot be built until the sampler is reporting.'}
            </Empty>
          ) : (
            <ul className="space-y-3">
              {d.incidents.map((i) => (
                <li key={i.id}>
                  <button type="button" onClick={() => onOpen(i.id)} className={`${card} w-full text-left p-4 hover:border-[var(--tx)] cursor-pointer`} aria-label={`Open incident ${i.id}: ${i.title}`}>
                    <div className="flex flex-wrap items-center gap-2"><SeverityPill severity={i.severity} /><ConfidencePill c={i.confidence} /><span className="rounded-full border border-[var(--ln)] px-2.5 py-0.5 text-xs text-[var(--mu)]">{STATUS_WORD[i.status]}</span><span className="ml-auto text-xs text-[var(--mu)]"><Time iso={i.last_seen} prefix="Last sign " /></span></div>
                    <div className="mt-2 text-base font-semibold text-[var(--tx)]">{i.title}</div>
                    <div className="mt-0.5 text-sm text-[var(--mu)]">{i.signals} {i.signals === 1 ? 'sign' : 'signs'} · opened <Time iso={i.opened_at} /></div>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </>
      )}
    </Frame>
  );
};

const Detail: React.FC<{ apiKey: string; device: string; id: number; onBack: () => void }> = ({ apiKey, device, id, onBack }) => {
  const [rev, setRev] = useState(0);
  const { load, reload } = useSecurityData<IncidentDetail>((s) => telemetryApi.getIncident(apiKey, device, id, s), [apiKey, device, id, rev], 15000);
  const resp = useSecurityData<ResponsesView>((s) => telemetryApi.getSecurityView<ResponsesView>(apiKey, 'responses', device, s), [apiKey, device, rev], 0);
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => setErr(null), [id]);
  const changed = () => { setRev((n) => n + 1); reload(); };
  const run = async (f: () => Promise<unknown>) => {
    setBusy(true);
    setErr(null);
    try { await f(); changed(); } catch (e) { setErr(describeError(e).message); } finally { setBusy(false); }
  };
  return (
    <div className="space-y-5">
      <button type="button" onClick={onBack} className="btn-pill"><ArrowLeft className="w-4 h-4" /> All incidents</button>
      <Frame load={load} reload={reload} label={`incident ${id}`}>
        {(d) => (
          <>
            <header className={`${card} p-5 space-y-2`}>
              <div className="flex flex-wrap items-center gap-2"><SeverityPill severity={d.severity} /><ConfidencePill c={d.confidence} /><span className="rounded-full border border-[var(--ln)] px-2.5 py-0.5 text-xs text-[var(--mu)]">{STATUS_WORD[d.status]}</span></div>
              <h2 className="text-xl font-semibold sora text-[var(--tx)]">{d.title}</h2>
              <p className="text-sm text-[var(--mu)]">Opened <Time iso={d.opened_at} /> · first sign <Time iso={d.first_seen} /> · latest sign <Time iso={d.last_seen} />{d.resolved_at ? <> · closed <Time iso={d.resolved_at} /></> : null}</p>
              <dl className="grid gap-1 text-sm"><div><dt className="inline font-semibold text-[var(--tx)]">Why this severity: </dt><dd className="inline text-[var(--mu)]">{d.why.severity}</dd></div><div><dt className="inline font-semibold text-[var(--tx)]">Why this confidence: </dt><dd className="inline text-[var(--mu)]">{d.why.confidence}</dd></div></dl>
              <p className="text-xs text-[var(--mu)]">This is evidence of behaviour that often accompanies an attack. It is not proof that one happened.</p>
            </header>

            <section className={`${card} p-5 space-y-3`} aria-label="Status">
              <h3 className="text-base font-semibold sora text-[var(--tx)]">Your decision</h3>
              <label className="block text-sm text-[var(--tx)]">Note (optional, kept in the history)
                <input value={note} maxLength={300} onChange={(e) => setNote(e.target.value)} className="mt-1 block w-full max-w-[520px] rounded-xl border border-[var(--ln)] bg-transparent px-3 py-2 text-sm" />
              </label>
              <div className="flex flex-wrap gap-2">
                {(['open', 'investigating', 'resolved', 'false_positive', 'accepted_risk'] as const).filter((s) => s !== d.status && (s === 'open' ? d.status !== 'open' : true)).map((s) => (
                  <button key={s} type="button" disabled={busy} onClick={() => void run(async () => { await telemetryApi.setIncidentStatus(apiKey, device, id, s, note); setNote(''); })} className="btn-pill disabled:opacity-50">{s === 'open' ? 'Reopen' : `Mark ${STATUS_WORD[s].toLowerCase()}`}</button>
                ))}
              </div>
              {err && <Note tone="bad" role="alert" icon={<TriangleAlert className="w-4 h-4" />}>{err}</Note>}
            </section>

            <section className={`${card} p-5`} aria-label="Timeline">
              <h3 className="text-base font-semibold sora text-[var(--tx)] mb-3">Timeline</h3>
              <ol className="relative border-l border-[var(--ln)] ml-2 space-y-4">
                {d.timeline.map((t, i) => (
                  <li key={`${t.ref}-${i}`} className="ml-4">
                    <div className="flex flex-wrap items-center gap-2"><span className="text-xs text-[var(--mu)]"><Time iso={t.ts} /></span><SeverityPill severity={t.severity} /><ConfidencePill c={t.confidence} /><span className="text-xs text-[var(--mu)]">{CATEGORY[t.category] ?? t.category}{t.role === 'lead' ? ' · main sign' : ' · supporting'}</span></div>
                    <p className="mt-1 text-sm text-[var(--tx)]">{t.label}</p>
                    {t.processes && t.processes.length > 0 && <p className="text-xs text-[var(--mu)]">Programs: {t.processes.map((p) => <span key={p} className="mr-2"><Mono>{p}</Mono></span>)}</p>}
                  </li>
                ))}
              </ol>
            </section>

            {(d.processes.length > 0 || d.metrics.length > 0 || d.network.length > 0) && (
              <section className={`${card} p-5 space-y-2`} aria-label="Evidence">
                <h3 className="text-base font-semibold sora text-[var(--tx)]">Evidence</h3>
                {d.processes.length > 0 && <div className="flex flex-wrap gap-2">{d.processes.map((p) => <Chip key={p} label="Program" value={<Mono>{p}</Mono>} />)}</div>}
                {d.process_note && <p className="text-xs text-[var(--mu)]">{d.process_note}</p>}
                {d.metrics.map((m) => <div key={m.label} className="flex flex-wrap gap-2"><Chip label="Window" value={m.label} />{m.changes !== undefined && <Chip label="Changes" value={m.changes} />}{m.renamed !== undefined && <Chip label="Renamed" value={m.renamed} />}{m.created !== undefined && <Chip label="Created" value={m.created} />}{m.dirs !== undefined && <Chip label="Folders" value={m.dirs} />}</div>)}
                {d.network.map((n) => <div key={n.label} className="flex flex-wrap gap-2"><Chip label="Network" value={n.label} />{n.port !== undefined && <Chip label="Port" value={n.port} />}</div>)}
              </section>
            )}

            {d.benign_explanations.length > 0 && <details className={`${card} p-5`}><summary className="cursor-pointer text-sm font-semibold text-[var(--tx)]">Harmless explanations to rule out first</summary><ul className="mt-2 ml-5 list-disc space-y-1.5 text-sm text-[var(--mu)]">{d.benign_explanations.map((b) => <li key={b}>{b}</li>)}</ul></details>}

            <section className={`${card} p-5`} aria-label="What to do"><h3 className="text-base font-semibold sora text-[var(--tx)]">What to do</h3><p className="mt-0.5 text-sm text-[var(--mu)]">Steps you carry out yourself. Tick each one so the history shows what was done.</p>
              <ul className="mt-3 space-y-2">{d.manual_steps.map((m) => (
                <li key={m.index}><label className="flex items-start gap-3 text-sm text-[var(--tx)] cursor-pointer"><input type="checkbox" checked={m.done} disabled={busy} onChange={(e) => void run(() => telemetryApi.tickManualStep(apiKey, device, id, m.index, e.target.checked))} className="mt-1 accent-[var(--sig)]" /><span className={m.done ? 'line-through text-[var(--mu)]' : ''}>{m.text}</span></label></li>
              ))}</ul>
              {d.investigation_steps.length > 0 && <details className="mt-3"><summary className="cursor-pointer text-sm font-semibold text-[var(--tx)]">Investigation notes</summary><ol className="mt-2 ml-5 list-decimal space-y-1.5 text-sm text-[var(--mu)]">{d.investigation_steps.map((s) => <li key={s}>{s}</li>)}</ol></details>}
            </section>

            <section className={`${card} p-5 space-y-3`} aria-label="Responses"><h3 className="text-base font-semibold sora text-[var(--tx)]">Controlled responses</h3>
              <p className="text-sm text-[var(--mu)]">Nothing runs on its own except preserving evidence. Each action below needs the policy switched on, your explicit approval, and is recorded.</p>
              {d.responses.map((r) => <ResponseCard key={r.id} r={r} apiKey={apiKey} device={device} onChange={changed} />)}
              {resp.load.status === 'ready' ? (
                d.status === 'resolved' || d.status === 'false_positive' ? <p className="text-sm text-[var(--mu)]">This incident is closed. Reopen it to propose an action.</p> : <details><summary className="cursor-pointer text-sm font-semibold text-[var(--tx)]">Propose an action…</summary><div className="mt-3"><ProposeForm apiKey={apiKey} device={device} incidentId={id} data={resp.load.data} onDone={changed} /></div></details>
              ) : resp.load.status === 'loading' ? <p className="text-sm text-[var(--mu)]">Loading…</p> : <p className="text-sm text-[var(--mu)]">Response options could not be loaded.</p>}
            </section>

            <section className={`${card} p-5`} aria-label="History"><h3 className="text-base font-semibold sora text-[var(--tx)] mb-2">History</h3>
              <ul className="divide-y divide-[var(--ln)] text-sm">{[...d.history].reverse().map((h, i) => <li key={`${h.ts}-${i}`} className="py-2 flex flex-wrap gap-x-3"><span className="text-[var(--mu)] tabular-nums"><Time iso={h.ts} /></span><span className="text-[var(--tx)]">{h.event.replace(/_/g, ' ')}</span><span className="text-[var(--mu)]">by {h.actor}</span>{typeof h.note === 'string' && h.note && <span className="text-[var(--tx)] break-words">“{h.note}”</span>}</li>)}</ul>
            </section>
          </>
        )}
      </Frame>
    </div>
  );
};
