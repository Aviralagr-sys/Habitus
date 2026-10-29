import React, { useState } from 'react';
import { card } from '../../views/ActivityView';
import { Chip, Mono, Time } from './Shared';
import { Note } from './Frame';
import { describeError, useSecurityData } from '../useSecurityData';
import { telemetryApi } from '../../../services/api';
import { OUTCOME_TEXT, RESPONSE_WORD } from './responseText';
import type { ProcessesView, ResponseActionInfo, ResponseRow, ResponsesView, ResponseTarget } from '../../../types/api';
import { ShieldAlert, TriangleAlert } from 'lucide-react';


export const ResponseCard: React.FC<{ r: ResponseRow; apiKey: string; device: string; onChange: () => void }> = ({ r, apiKey, device, onChange }) => {
  const [typed, setTyped] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const act = async (decision: 'approve' | 'reject' | 'cancel') => {
    setBusy(true);
    setErr(null);
    try {
      await telemetryApi.decideResponse(apiKey, device, r.id, decision, decision === 'approve' ? typed : undefined);
      setTyped('');
      onChange();
    } catch (e) {
      setErr(describeError(e).message);
    } finally {
      setBusy(false);
    }
  };
  const live = r.status === 'proposed' || r.status === 'approved';
  return (
    <article className={`${card} p-4 space-y-2`} aria-label={`${r.label} #${r.id}`}>
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-semibold text-[var(--tx)]">{r.label}</span>
        <span className="rounded-full border border-[var(--ln)] px-2.5 py-0.5 text-xs text-[var(--mu)]">{RESPONSE_WORD[r.status]}</span>
        {r.incident_id !== null && <span className="text-xs text-[var(--mu)]">for incident #{r.incident_id}</span>}
        <span className="ml-auto text-xs text-[var(--mu)]"><Time iso={r.created} prefix="Proposed " /></span>
      </div>
      {r.target?.proc && <div className="flex flex-wrap gap-2"><Chip label="Program" value={<Mono>{r.target.proc}</Mono>} /><Chip label="Run from" value={(r.target.loc ?? 'unknown').replace(/_/g, ' ')} /><Chip label="Signature" value={r.target.sig} /></div>}
      <p className="text-sm text-[var(--tx)] leading-relaxed"><strong>It will: </strong>{r.does}</p>
      <p className="text-sm text-[var(--mu)] leading-relaxed"><strong>It will never: </strong>{r.never}</p>
      <p className="text-sm text-[var(--mu)] leading-relaxed"><strong>Undo: </strong>{r.rollback.reversible ? 'Reversible. ' : 'Cannot be undone. '}{r.rollback.why}</p>
      {!r.rollback.reversible && r.rollback.instead.length > 0 && <ul className="ml-5 list-disc text-sm text-[var(--mu)] space-y-0.5">{r.rollback.instead.map((s) => <li key={s}>{s}</li>)}</ul>}
      {r.approved_at && <p className="text-xs text-[var(--mu)]">Approved <Time iso={r.approved_at} /> by {r.approved_by}.</p>}
      {r.result && <p className="text-sm text-[var(--tx)]" role="status"><strong>Result: </strong>{OUTCOME_TEXT[r.result.outcome] ?? r.result.outcome}{r.result.ok && r.result.count > 0 ? ` (${r.result.count})` : ''}</p>}
      {r.status === 'proposed' && (
        <div className="flex flex-wrap items-center gap-2 pt-1">
          <label className="text-sm text-[var(--tx)]">To approve, type <code className="font-mono">{r.action}</code>
            <input value={typed} onChange={(e) => setTyped(e.target.value.slice(0, 40))} autoComplete="off" spellCheck={false} className="ml-2 rounded-full border border-[var(--ln)] bg-transparent px-3 py-1 text-sm w-52 font-mono" />
          </label>
          <button type="button" disabled={busy || typed !== r.action} onClick={() => void act('approve')} className="btn-pill btn-main disabled:opacity-40">Approve</button>
          <button type="button" disabled={busy} onClick={() => void act('reject')} className="btn-pill">Reject</button>
          <span className="text-xs text-[var(--mu)]">Expires <Time iso={r.expires} /></span>
        </div>
      )}
      {r.status === 'approved' && <button type="button" disabled={busy} onClick={() => void act('cancel')} className="btn-pill">Cancel before it is picked up</button>}
      {live && r.status === 'approved' && <p className="text-xs text-[var(--mu)]">The laptop checks for approved actions every few seconds while the sampler runs.</p>}
      {err && <p role="alert" className="text-sm" style={{ color: 'var(--rest)' }}>{err}</p>}
    </article>
  );
};

/** Proposes one action. The server rechecks everything; the choices here only show what can be valid. */
export const ProposeForm: React.FC<{ apiKey: string; device: string; incidentId: number | null; data: ResponsesView; onDone: () => void }> = ({ apiKey, device, incidentId, data, onDone }) => {
  const [action, setAction] = useState('defender_scan');
  const [proc, setProc] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const procs = useSecurityData<ProcessesView>((s) => telemetryApi.getSecurityView<ProcessesView>(apiKey, 'processes', device, s), [apiKey, device], 0);
  const info: ResponseActionInfo | undefined = data.actions[action];
  const allowed = action === 'terminate_process' ? data.policy.allow_terminate_process : data.policy.allow_defender_scan;
  const candidates = procs.load.status === 'ready' ? procs.load.data.processes.filter((p) => p.loc && p.sig && p.flags.length > 0) : [];
  const chosen = candidates.find((p) => p.proc === proc);
  const submit = async () => {
    setBusy(true);
    setErr(null);
    try {
      const target: ResponseTarget | null = action === 'terminate_process' && chosen ? { proc: chosen.proc, loc: chosen.loc as string, sig: chosen.sig as string } : null;
      await telemetryApi.proposeResponse(apiKey, device, action, target, incidentId);
      onDone();
    } catch (e) {
      setErr(describeError(e).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-3 items-end">
        <label className="text-sm text-[var(--tx)] block">Action
          <select value={action} onChange={(e) => { setAction(e.target.value); setProc(''); }} className="mt-1 block rounded-full border border-[var(--ln)] bg-[var(--bg)] text-[var(--tx)] px-3 py-1.5 text-sm">
            {Object.entries(data.actions).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
          </select>
        </label>
        {action === 'terminate_process' && (
          <label className="text-sm text-[var(--tx)] block">Program
            <select value={proc} onChange={(e) => setProc(e.target.value)} className="mt-1 block rounded-full border border-[var(--ln)] bg-[var(--bg)] text-[var(--tx)] px-3 py-1.5 text-sm min-w-[220px]">
              <option value="">Choose a flagged program…</option>
              {candidates.map((p) => <option key={p.proc} value={p.proc}>{p.proc} ({(p.loc ?? '').replace(/_/g, ' ')}, {p.sig})</option>)}
            </select>
          </label>
        )}
        <button type="button" disabled={busy || !allowed || (action === 'terminate_process' && !chosen)} onClick={() => void submit()} className="btn-pill btn-main disabled:opacity-40">Propose</button>
      </div>
      {info && <p className="text-sm text-[var(--mu)] leading-relaxed">{info.does}</p>}
      {!allowed && <Note tone="warn" icon={<ShieldAlert className="w-4 h-4" />}>This action is switched off in the response policy. Turn it on in the Response tab first; nothing runs without a separate approval of each action.</Note>}
      {action === 'terminate_process' && procs.load.status === 'ready' && candidates.length === 0 && <p className="text-sm text-[var(--mu)]">No flagged program is available to choose. Protected, trusted and signed programs can never be ended from here.</p>}
      {err && <Note tone="bad" role="alert" icon={<TriangleAlert className="w-4 h-4" />}>{err}</Note>}
    </div>
  );
};
