import React, { useState } from 'react';
import { card } from '../../views/ActivityView';
import { Chip, Empty, Mono, Time } from './Shared';
import { Frame, H2, Note } from './Frame';
import { ProposeForm, ResponseCard } from './ResponsePanels';
import { describeError, useSecurityData } from '../useSecurityData';
import { telemetryApi } from '../../../services/api';
import type { EvidenceDetail, ResponsePolicy, ResponsesView } from '../../../types/api';
import { SeverityPill } from '../parts';
import { Lock, ShieldCheck, TriangleAlert } from 'lucide-react';

type PolicyKey = 'auto_preserve_evidence' | 'allow_terminate_process' | 'allow_defender_scan';
const POLICY_ROWS: { key: PolicyKey; title: string; text: string; sensitive: boolean }[] = [
  { key: 'auto_preserve_evidence', title: 'Preserve evidence automatically', text: 'When an incident is rated high or critical, save a sealed, tamper-evident copy of its counts and timeline on the server. Nothing is changed on the laptop.', sensitive: false },
  { key: 'allow_defender_scan', title: 'Allow proposing a Defender quick scan', text: 'Lets you propose a scan. It still runs only after you approve it, and it only reads files.', sensitive: true },
  { key: 'allow_terminate_process', title: 'Allow proposing to end a program', text: 'Lets you propose ending one flagged program. It can lose that program’s unsaved work and cannot be undone. Protected and signed Windows programs are always refused, and each action needs your approval.', sensitive: true },
];

const Policy: React.FC<{ apiKey: string; device: string; p: ResponsePolicy; onChange: () => void }> = ({ apiKey, device, p, onChange }) => {
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [asking, setAsking] = useState<PolicyKey | null>(null);
  const save = async (key: PolicyKey, value: boolean) => {
    setBusy(true);
    setErr(null);
    try {
      await telemetryApi.setResponsePolicy(apiKey, device, { auto_preserve_evidence: p.auto_preserve_evidence, allow_terminate_process: p.allow_terminate_process, allow_defender_scan: p.allow_defender_scan, [key]: value });
      setAsking(null);
      onChange();
    } catch (e) {
      setErr(describeError(e).message);
    } finally {
      setBusy(false);
    }
  };
  return (
    <section className={`${card} p-5`} aria-label="Response policy">
      <h3 className="text-base font-semibold sora text-[var(--tx)]">Response policy</h3>
      <p className="mt-0.5 text-sm text-[var(--mu)]">{p.defaults}</p>
      <ul className="mt-3 divide-y divide-[var(--ln)]">
        {POLICY_ROWS.map((r) => (
          <li key={r.key} className="py-3 flex flex-wrap items-start gap-3">
            <div className="flex-1 min-w-[240px]"><div className="text-sm font-medium text-[var(--tx)]">{r.title}</div><p className="text-sm text-[var(--mu)] leading-snug">{r.text}</p></div>
            <div className="flex-none flex items-center gap-2">
              <span className="text-xs font-semibold uppercase tracking-wide" style={{ color: p[r.key] ? 'var(--sig)' : 'var(--mu)' }}>{p[r.key] ? 'On' : 'Off'}</span>
              {p[r.key] ? <button type="button" disabled={busy} onClick={() => void save(r.key, false)} className="btn-pill">Turn off</button>
                : asking === r.key ? <span className="inline-flex gap-2"><button type="button" disabled={busy} onClick={() => void save(r.key, true)} className="btn-pill btn-main">Yes, turn on</button><button type="button" onClick={() => setAsking(null)} className="btn-pill">Cancel</button></span>
                : <button type="button" disabled={busy} onClick={() => (r.sensitive ? setAsking(r.key) : void save(r.key, true))} className="btn-pill">Turn on</button>}
            </div>
          </li>
        ))}
      </ul>
      {err && <p role="alert" className="mt-2 text-sm" style={{ color: 'var(--rest)' }}>{err}</p>}
      <p className="mt-3 text-xs text-[var(--mu)] flex items-center gap-1.5"><Lock className="w-3.5 h-3.5" aria-hidden="true" /> There is no way to run a command, a script or a file from here. Only the actions above exist.</p>
    </section>
  );
};

const Evidence: React.FC<{ apiKey: string; device: string; id: number }> = ({ apiKey, device, id }) => {
  const [d, setD] = useState<EvidenceDetail | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const open = async () => {
    setErr(null);
    try { setD(await telemetryApi.getEvidence(apiKey, device, id)); } catch (e) { setErr(describeError(e).message); }
  };
  return (
    <div>
      {!d && <button type="button" onClick={() => void open()} className="btn-pill">Open and verify</button>}
      {err && <p role="alert" className="text-sm" style={{ color: 'var(--rest)' }}>{err}</p>}
      {d && (
        <div className="space-y-2">
          <Note tone={d.intact ? 'info' : 'bad'} role={d.intact ? 'status' : 'alert'} icon={d.intact ? <ShieldCheck className="w-4 h-4" /> : <TriangleAlert className="w-4 h-4" />}>
            {d.intact ? <><strong>Seal verified.</strong> The stored copy matches its checksum.</> : <><strong>The seal does not match.</strong> This copy was changed after it was saved and should not be trusted.</>}
            <div className="mt-1 text-xs text-[var(--mu)] break-all">SHA-256 <Mono>{d.sha256}</Mono></div>
          </Note>
          <pre className="max-h-80 overflow-auto text-xs font-mono text-[var(--tx)] bg-[color-mix(in_srgb,var(--tx)_6%,transparent)] rounded-lg p-3">{JSON.stringify(d.payload, null, 2)}</pre>
        </div>
      )}
    </div>
  );
};

export const ResponseSection: React.FC<{ apiKey: string; device: string; refreshKey: number }> = ({ apiKey, device, refreshKey }) => {
  const [rev, setRev] = useState(0);
  const { load, reload } = useSecurityData<ResponsesView>((s) => telemetryApi.getSecurityView<ResponsesView>(apiKey, 'responses', device, s), [apiKey, device, refreshKey, rev], 15000);
  const changed = () => { setRev((n) => n + 1); reload(); };
  return (
    <Frame load={load} reload={reload} label="response history">
      {(d) => (
        <>
          <H2 hint="Everything the dashboard asked the laptop to do, who approved it and what happened, plus the evidence saved for serious incidents.">Response history</H2>
          <Policy apiKey={apiKey} device={device} p={d.policy} onChange={changed} />
          <section className={`${card} p-5 space-y-3`} aria-label="Propose an action">
            <h3 className="text-base font-semibold sora text-[var(--tx)]">Propose an action</h3>
            <ProposeForm apiKey={apiKey} device={device} incidentId={null} data={d} onDone={changed} />
          </section>
          <section aria-label="Actions" className="space-y-3">
            <h3 className="text-base font-semibold sora text-[var(--tx)]">Actions</h3>
            {d.responses.length === 0 ? <Empty title="Nothing has been proposed">Actions appear here with their approval and result.</Empty> : d.responses.map((r) => <ResponseCard key={r.id} r={r} apiKey={apiKey} device={device} onChange={changed} />)}
          </section>
          <section className={`${card} p-5`} aria-label="Preserved evidence">
            <h3 className="text-base font-semibold sora text-[var(--tx)]">Preserved evidence</h3>
            {d.evidence.length === 0 ? <div className="mt-3"><Empty title="No evidence saved">{d.policy.auto_preserve_evidence ? 'A sealed copy is saved when an incident is rated high or critical.' : 'Automatic preservation is switched off in the policy above.'}</Empty></div> : (
              <ul className="mt-2 divide-y divide-[var(--ln)]">{d.evidence.map((e) => (
                <li key={e.id} className="py-3 space-y-2"><div className="flex flex-wrap items-center gap-2"><SeverityPill severity={e.severity} /><span className="text-sm text-[var(--tx)]">Incident #{e.incident_id ?? '—'}</span><Chip label="Size" value={`${(e.bytes / 1024).toFixed(1)} KB`} /><span className="ml-auto text-xs text-[var(--mu)]"><Time iso={e.created} prefix="Saved " /></span></div><Evidence apiKey={apiKey} device={device} id={e.id} /></li>
              ))}</ul>
            )}
          </section>
        </>
      )}
    </Frame>
  );
};
