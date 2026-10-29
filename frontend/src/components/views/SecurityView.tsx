import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { ChevronDown, Lock, Network, Power, Radar, Radio, Rocket, ShieldAlert, ShieldCheck, ShieldOff, Terminal, Trash2, TriangleAlert } from 'lucide-react';
import { useTelemetry } from '../../hooks/useTelemetry';
import { useAuth } from '../../hooks/useAuth';
import { parseUtcTimestamp, telemetryApi } from '../../services/api';
import { LoadingState } from '../common/LoadingState';
import { List, NoticeBody, card } from './ActivityView';
import { CheckRow, FindingCard, ScoreRing, SeverityPill } from '../security/parts';
import { ThreatCoverage } from '../security/ThreatCoverage';
import { SectionBody, SectionNav } from '../security/SecuritySections';
import type { SectionId } from '../security/sectionList';
import { OverviewSummary } from '../security/sections/OverviewSummary';
import { AUDIT_TEXT, LEVEL_TEXT, SECURITY_EXAMPLE } from '../../utils/security';
import { agoText } from '../../utils/status';
import type { SecurityAction, SecurityAuditEntry, SecurityFinding, SecurityNotice, SecurityRecent } from '../../types/api';

type Tab = 'review' | 'reviewed' | 'resolved';

const LOOKS_FOR = [
  { Icon: ShieldAlert, title: 'Malware Defender caught', text: 'Windows Defender detections, and whether it dealt with them.' },
  { Icon: ShieldOff, title: 'Protection switched off', text: 'Defender, the firewall or Remote Desktop changed to a weaker setting.' },
  { Icon: Rocket, title: 'New startup programs', text: 'Something added itself to run at sign-in, especially from Temp or Downloads.' },
  { Icon: Network, title: 'Open doors', text: 'A program that started accepting connections from other computers.' },
  { Icon: Terminal, title: 'Documents running commands', text: 'Word, a PDF reader or a browser starting a command shell.' },
  { Icon: Radar, title: 'Calling home on a timer', text: 'An unsigned program contacting the same outside server at fixed intervals.' },
] as const;

const sampleCommand = (device: string) => `python -m telemetry.security_sampler --device-id ${device} --key-file device_key.txt`;

export const SecurityView: React.FC = () => {
  const { apiKey } = useAuth();
  const { devices, selectedDevice, security, lastRefreshed, refresh } = useTelemetry();
  const device = (devices.find((d) => d.device_id === selectedDevice) || devices[0])?.device_id;

  const [notice, setNotice] = useState<SecurityNotice | null>(null);
  const [noticeFailed, setNoticeFailed] = useState(false);
  const [read, setRead] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>('review');
  const [history, setHistory] = useState<SecurityFinding[] | null>(null);
  const [bump, setBump] = useState(0);
  const [recent, setRecent] = useState<SecurityRecent | null>(null);
  const [showStored, setShowStored] = useState(false);
  const [audit, setAudit] = useState<SecurityAuditEntry[] | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleted, setDeleted] = useState<number | null>(null);
  const [section, setSection] = useState<SectionId>('overview');
  const [incidentId, setIncidentId] = useState<number | null>(null);

  const go = useCallback((s: SectionId, incident?: number) => {
    setSection(s);
    setIncidentId(incident ?? null);
  }, []);
  const select = useCallback((s: SectionId) => {
    setSection(s);
    setIncidentId(null);
  }, []);

  const consent = security?.consent ?? null;
  const on = !!consent?.accepted;

  useEffect(() => {
    if (!apiKey) return;
    telemetryApi.getSecurityPrivacy(apiKey).then(setNotice).catch(() => setNoticeFailed(true));
  }, [apiKey]);

  // Stored records can outlive consent (30 days), so the person must be able to see and erase them even when it is off.
  useEffect(() => {
    if (!apiKey || !device) return;
    const ctl = new AbortController();
    telemetryApi.getSecurityRecent(apiKey, device, ctl.signal).then(setRecent).catch(() => setRecent(null));
    telemetryApi.getSecurityAudit(apiKey, device, ctl.signal).then((r) => setAudit(r.entries)).catch(() => setAudit(null));
    return () => ctl.abort();
  }, [apiKey, device, lastRefreshed, bump]);

  // Reviewed / resolved lists come from the server so they include what has aged out of the live view.
  useEffect(() => {
    if (!apiKey || !device || tab === 'review') return;
    const ctl = new AbortController();
    telemetryApi
      .getSecurityFindings(apiKey, device, 'all', ctl.signal)
      .then((r) => setHistory(r.findings))
      .catch(() => setHistory(null));
    return () => ctl.abort();
  }, [apiKey, device, tab, lastRefreshed, bump]);

  const decide = useCallback(
    async (accepted: boolean) => {
      if (!apiKey || !device || !notice) return;
      setBusy(true);
      setError(null);
      try {
        await telemetryApi.setSecurityConsent(apiKey, device, accepted, notice.version);
        setRead(false);
        await refresh();
        setBump((b) => b + 1);
      } catch (e) {
        setError(e instanceof Error ? e.message : 'The change could not be saved.');
      } finally {
        setBusy(false);
      }
    },
    [apiKey, device, notice, refresh],
  );

  const act = useCallback(
    async (id: number, action: SecurityAction) => {
      if (!apiKey || !device) return;
      setBusy(true);
      setError(null);
      try {
        await telemetryApi.actOnSecurityFinding(apiKey, device, id, action);
        await refresh();
        setBump((b) => b + 1);
      } catch (e) {
        setError(e instanceof Error ? e.message : 'That change could not be saved.');
      } finally {
        setBusy(false);
      }
    },
    [apiKey, device, refresh],
  );

  const erase = useCallback(async () => {
    if (!apiKey || !device) return;
    setBusy(true);
    setError(null);
    try {
      const r = await telemetryApi.deleteSecurityData(apiKey, device);
      setDeleted((r.deleted.findings ?? 0) + (r.deleted.snapshots ?? 0));
      setConfirmDelete(false);
      setRecent(null);
      await refresh();
      setBump((b) => b + 1);
    } catch (e) {
      setError(e instanceof Error ? e.message : 'The data could not be deleted.');
    } finally {
      setBusy(false);
    }
  }, [apiKey, device, refresh]);

  const open = useMemo(() => (security?.findings ?? []).filter((f) => f.status === 'open'), [security]);
  const listed = useMemo(() => {
    if (tab === 'review') return open;
    const want = tab === 'reviewed' ? ['acknowledged', 'safe'] : ['resolved'];
    return (history ?? []).filter((f) => want.includes(f.status));
  }, [tab, open, history]);

  if (!device) {
    return (
      <div className="mx-auto w-full max-w-[1000px] px-[clamp(16px,3vw,40px)] pb-20 space-y-6">
        <ThreatCoverage />
        <LoadingState message="Waiting for a device…" rows={2} />
      </div>
    );
  }
  if (lastRefreshed === null) return <LoadingState message="Loading…" rows={3} />;

  const unavailable = security === null;
  const hasStored = !!recent && (recent.snapshot !== null || recent.findings.length > 0 || recent.baseline_entries > 0);
  const lvl = security ? LEVEL_TEXT[security.level] : null;
  const counts = security?.counts;

  const dataPanel = (on || hasStored) && (
    <section className={`${card} p-5 sm:p-6`} aria-label="Your data">
      <h2 className="text-lg font-semibold sora text-[var(--tx)]">Your data</h2>
      <p className="mt-1 text-sm text-[var(--mu)] max-w-[64ch]">
        {recent
          ? `${on ? '' : 'Monitoring is off, but '}${recent.findings.length} ${recent.findings.length === 1 ? 'finding' : 'findings'}, the latest check and ${recent.baseline_entries} “normal” ${recent.baseline_entries === 1 ? 'entry' : 'entries'} ${on ? 'are stored for this laptop' : 'are still stored'}. Findings are deleted ${recent.retention_days} days after they clear; only the latest check is kept.`
          : 'Loading…'}{' '}
        They stay in the database file on the machine running your dashboard server.
      </p>
      {deleted !== null && <p className="mt-2 text-sm" style={{ color: 'var(--sig)' }}>Deleted. {on ? 'The next 10 minutes learn what is normal again.' : ''}</p>}
      <div className="mt-4 flex flex-wrap gap-3">
        <button type="button" onClick={() => setShowStored(!showStored)} aria-expanded={showStored} className="btn-pill">
          Show what is stored <ChevronDown className={`w-4 h-4 transition-transform ${showStored ? 'rotate-180' : ''}`} />
        </button>
        {!confirmDelete ? (
          <button type="button" disabled={busy || !hasStored} onClick={() => setConfirmDelete(true)} className="btn-pill disabled:opacity-40">
            <Trash2 className="w-4 h-4" /> Delete my security data
          </button>
        ) : (
          <span className="inline-flex flex-wrap items-center gap-2 text-sm text-[var(--tx)]">
            Permanently delete everything stored for {device}?
            <button type="button" disabled={busy} onClick={() => void erase()} className="btn-pill btn-main">Yes, delete</button>
            <button type="button" onClick={() => setConfirmDelete(false)} className="btn-pill">Keep</button>
          </span>
        )}
      </div>
      {showStored && recent && (
        <div className="mt-4 space-y-3">
          <p className="text-xs text-[var(--mu)]">Exactly as saved. Compare it with the privacy notice.</p>
          <pre className="max-h-96 overflow-auto text-xs font-mono text-[var(--tx)] bg-[color-mix(in_srgb,var(--tx)_6%,transparent)] rounded-lg p-3">{JSON.stringify({ latest_check: recent.snapshot, findings: recent.findings }, null, 2)}</pre>
        </div>
      )}
      {audit && audit.length > 0 && (
        <details className="mt-4">
          <summary className="cursor-pointer text-sm font-semibold text-[var(--tx)]">Activity log</summary>
          <ul className="mt-2 divide-y divide-[var(--ln)] text-sm">
            {audit.map((a, i) => (
              <li key={`${a.ts}-${i}`} className="py-2 flex flex-wrap gap-x-3">
                <span className="tabular-nums text-[var(--mu)]">{new Date(parseUtcTimestamp(a.ts)).toLocaleString()}</span>
                <span className="text-[var(--tx)]">{AUDIT_TEXT[a.action] ?? a.action}</span>
                {a.rule && <span className="text-[var(--mu)] break-all">{a.rule}{a.key && a.key !== '-' ? ` · ${a.key}` : ''}</span>}
              </li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );

  return (
    <div className="mx-auto w-full max-w-[1000px] px-[clamp(16px,3vw,40px)] pb-20 space-y-6">
      <header>
        <h1 className="text-[clamp(26px,3.4vw,36px)] font-semibold sora text-[var(--tx)]">Security</h1>
        <p className="mt-1 text-[15px] text-[var(--mu)] max-w-[64ch]">
          Resource alerts catch problems that make the laptop slow. This page looks for the ones that don’t: malware, a weakened defence, something new that starts with Windows, or a program quietly talking to the outside. It works even when nothing is spiking.
        </p>
      </header>

      {error && (
        <div role="alert" className="rounded-[16px] border border-[var(--rest)]/40 bg-[var(--gl)] p-4 text-sm text-[var(--tx)] flex gap-3">
          <TriangleAlert className="w-5 h-5 flex-none" style={{ color: 'var(--rest)' }} />
          <span>{error}</span>
        </div>
      )}

      {unavailable && (
        <div role="alert" className={`${card} p-6 text-sm text-[var(--tx)] leading-relaxed`}>
          <strong>Security monitoring is not available on this server.</strong> Restart the server so it loads the security service, then refresh this page.
        </div>
      )}

      {!unavailable && <SectionNav section={section} onSelect={select} />}

      {!unavailable && section !== 'overview' && <SectionBody section={section} apiKey={apiKey} device={device} refreshKey={lastRefreshed?.getTime() ?? 0} incidentId={incidentId} setIncidentId={setIncidentId} />}

      {section === 'overview' && !on && <ThreatCoverage />}

      {/* ---------------------------------------------------------------- OFF: ask */}
      {section === 'overview' && !unavailable && !on && (
        <>
          <section className={`${card} p-6 sm:p-8`} aria-label="Turn on security monitoring">
            <div className="flex flex-wrap items-start gap-5">
              <div className="flex-none w-14 h-14 rounded-2xl flex items-center justify-center" style={{ background: 'color-mix(in srgb, var(--rest) 14%, transparent)', color: 'var(--rest)' }}>
                <ShieldCheck className="w-7 h-7" />
              </div>
              <div className="flex-1 min-w-[260px]">
                <h2 className="text-xl font-semibold sora text-[var(--tx)]">Watch for signs of an intruder</h2>
                <p className="mt-2 text-[15px] text-[var(--mu)] leading-relaxed max-w-[62ch]">
                  {notice?.purpose ?? 'Looks for signs that something harmful is on this laptop, even when nothing is slow.'}
                </p>
                {consent?.needs_update && (
                  <p className="mt-4 text-sm" style={{ color: 'var(--amb)' }}>
                    This notice changed since you agreed to it, so monitoring is paused until you read it and allow it again.
                  </p>
                )}
              </div>
            </div>
            <ul className="mt-6 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {LOOKS_FOR.map(({ Icon, title, text }) => (
                <li key={title} className="rounded-2xl border border-[var(--ln)] p-4">
                  <Icon className="w-5 h-5 text-[var(--mu)]" aria-hidden="true" />
                  <div className="mt-2 text-sm font-semibold text-[var(--tx)]">{title}</div>
                  <div className="mt-0.5 text-sm text-[var(--mu)] leading-snug">{text}</div>
                </li>
              ))}
            </ul>
          </section>

          {noticeFailed && <p className="text-sm text-[var(--amb)]">The privacy notice could not be loaded, so security monitoring cannot be turned on right now.</p>}
          {notice && <NoticeBody notice={notice} />}
          {notice && notice.limits.length > 0 && (
            <section className={`${card} p-5`} aria-label="What it cannot do">
              <h3 className="text-base font-semibold sora text-[var(--tx)] mb-3">What it cannot do</h3>
              <List items={notice.limits} mode="plain" />
            </section>
          )}

          <section className={`${card} p-5`} aria-label="Example of one stored record">
            <h3 className="text-base font-semibold sora text-[var(--tx)]">Exactly what one check looks like</h3>
            <p className="mt-1 text-sm text-[var(--mu)]">Made-up values, real shape. There are no file paths, command lines, window titles, web addresses or file names anywhere in it.</p>
            <pre className="mt-3 overflow-x-auto rounded-xl p-4 text-xs leading-relaxed font-mono text-[var(--tx)] bg-[color-mix(in_srgb,var(--tx)_6%,transparent)]">{SECURITY_EXAMPLE}</pre>
          </section>

          {dataPanel}

          <section className={`${card} p-5 sm:p-6`} aria-label="Decision">
            <label className="flex items-start gap-3 text-sm text-[var(--tx)] cursor-pointer">
              <input type="checkbox" checked={read} onChange={(e) => setRead(e.target.checked)} className="mt-1 w-4 h-4 accent-[var(--sig)]" />
              <span>
                I have read what security monitoring looks at and never looks at, and I want it on for <strong>{device}</strong>.
              </span>
            </label>
            <div className="mt-4 flex flex-wrap items-center gap-3">
              <button type="button" disabled={!read || busy || !notice} onClick={() => void decide(true)} className="btn-pill btn-main disabled:opacity-40 disabled:cursor-not-allowed">
                <ShieldCheck className="w-4 h-4" /> {busy ? 'Saving…' : 'Allow security monitoring'}
              </button>
              <span className="text-sm text-[var(--mu)]">Not now is fine: spike alerts keep working, and nothing here is collected.</span>
            </div>
            {notice && <p className="mt-3 text-xs text-[var(--mu)]">Privacy notice version {notice.version}. You can turn this off at any time from this page.</p>}
          </section>
        </>
      )}

      {/* ---------------------------------------------------------------- ON: show */}
      {section === 'overview' && !unavailable && on && security && lvl && counts && (
        <>
          <section className={`${card} p-4 sm:p-5 flex flex-wrap items-center gap-3`} aria-label="Status">
            <Radio className="w-5 h-5" style={{ color: security.last_seen && !security.stale ? 'var(--sig)' : 'var(--amb)' }} />
            <div className="flex-1 min-w-[220px] text-sm">
              <div className="font-medium text-[var(--tx)]">Security monitoring is on for {device}</div>
              <div className="text-[var(--mu)]">
                Allowed {agoText(consent?.since)}.{' '}
                {security.last_seen ? `Last check ${agoText(security.last_seen)}.` : 'Waiting for the first check from the laptop.'}
              </div>
            </div>
            <button type="button" disabled={busy} onClick={() => void decide(false)} className="btn-pill disabled:opacity-50">
              <Power className="w-4 h-4" /> Turn off
            </button>
          </section>

          {(!security.last_seen || security.stale) && (
            <section className={`${card} p-5 text-sm text-[var(--tx)] leading-relaxed`} role="status">
              <strong>{security.last_seen ? `The security sampler stopped ${agoText(security.last_seen)}, so what is below may be out of date.` : 'Nothing has arrived yet.'}</strong>{' '}
              The sampler is a small program on the laptop that only starts reading after you press Allow. If it is not running, start it from the project folder:
              <pre className="mt-3 overflow-x-auto rounded-xl p-3 text-xs font-mono bg-[color-mix(in_srgb,var(--tx)_6%,transparent)]">{sampleCommand(device)}</pre>
            </section>
          )}

          {security.learning.active && (
            <section className={`${card} p-4 sm:p-5 text-sm text-[var(--tx)] leading-relaxed`} role="status" aria-label="Learning">
              <strong>Learning what is normal for this laptop</strong>
              {security.learning.ends_at ? ` until ${new Date(parseUtcTimestamp(security.learning.ends_at)).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}` : ''}.{' '}
              Startup programs and open ports that are already here are treated as normal, so you are not flooded with old software. Anything clearly dangerous, such as a startup program running from Temp or Downloads, is still flagged straight away.
            </section>
          )}

          {security.last_seen && (
            <section className={`${card} p-6`} aria-label="Security summary" aria-live="polite">
              <div className="flex flex-wrap items-center gap-6">
                <ScoreRing score={security.score} color={lvl.color} />
                <div className="flex-1 min-w-[240px]">
                  <div className="text-xs font-semibold uppercase tracking-wider text-[var(--mu)]">Right now</div>
                  <h2 className="mt-1 text-2xl font-semibold sora text-[var(--tx)]">{lvl.headline}</h2>
                  <p className="mt-1 text-sm text-[var(--mu)] max-w-[56ch]">{lvl.detail}</p>
                  {counts.open > 0 && (
                    <ul className="mt-3 flex flex-wrap gap-2" aria-label="Open findings by severity">
                      {(['critical', 'high', 'medium', 'low'] as const).filter((s) => counts.by_severity[s] > 0).map((s) => (
                        <li key={s} className="inline-flex items-center gap-1.5">
                          <SeverityPill severity={s} />
                          <span className="text-sm tabular-nums text-[var(--tx)]">{counts.by_severity[s]}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>
              {security.watching && (
                <p className="mt-5 text-xs text-[var(--mu)] tabular-nums">
                  Last check covered {security.watching.startup_entries} startup {security.watching.startup_entries === 1 ? 'entry' : 'entries'}, {security.watching.listeners} {security.watching.listeners === 1 ? 'listening port' : 'listening ports'} and {security.watching.defender_events} recent Defender {security.watching.defender_events === 1 ? 'event' : 'events'}.
                </p>
              )}
            </section>
          )}

          <OverviewSummary apiKey={apiKey} device={device} refreshKey={lastRefreshed?.getTime() ?? 0} go={go} />

          {security.checks.length > 0 && (
            <section aria-label="Protection checklist">
              <h2 className="text-lg font-semibold sora text-[var(--tx)] mb-3">Protection</h2>
              <ul className="grid gap-3 md:grid-cols-2">
                {security.checks.map((c) => (
                  <CheckRow key={c.id} c={c} />
                ))}
              </ul>
            </section>
          )}

          <section aria-label="Findings" className="space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-lg font-semibold sora text-[var(--tx)]">Findings</h2>
              <div role="tablist" aria-label="Finding groups" className="inline-flex gap-1 p-1 rounded-full border border-[var(--ln)] bg-[var(--gl)]">
                {([
                  { id: 'review', label: 'To review', n: counts.open },
                  { id: 'reviewed', label: 'Reviewed', n: counts.reviewed },
                  { id: 'resolved', label: 'Resolved', n: counts.resolved },
                ] as const).map((t) => (
                  <button
                    key={t.id}
                    role="tab"
                    aria-selected={tab === t.id}
                    onClick={() => setTab(t.id)}
                    className={`px-3.5 py-1.5 rounded-full text-sm font-medium border-none cursor-pointer ${tab === t.id ? 'bg-[var(--tx)] text-[var(--bg)]' : 'bg-transparent text-[var(--mu)] hover:text-[var(--tx)]'}`}
                  >
                    {t.label}
                    {t.n > 0 && <span className="ml-1.5 tabular-nums">{t.n}</span>}
                  </button>
                ))}
              </div>
            </div>

            {tab !== 'review' && history === null ? (
              <p className="text-sm text-[var(--mu)]">Loading…</p>
            ) : listed.length === 0 ? (
              <div className={`${card} p-8 text-center`}>
                <ShieldCheck className="w-8 h-8 mx-auto" style={{ color: 'var(--sig)' }} />
                <h3 className="mt-3 text-lg font-semibold sora text-[var(--tx)]">
                  {tab === 'review' ? 'Nothing needs review' : tab === 'reviewed' ? 'Nothing reviewed yet' : 'Nothing resolved yet'}
                </h3>
                <p className="mt-1 text-sm text-[var(--mu)] max-w-[52ch] mx-auto">
                  {tab === 'review'
                    ? security.last_seen
                      ? 'The last check found nothing that needs you. New findings appear here and a notification pops up for serious ones.'
                      : 'Findings appear here once the first check arrives.'
                    : tab === 'reviewed'
                      ? 'Findings you acknowledge or mark as safe move here, and you can reopen them.'
                      : 'Findings that clear themselves, or that you reviewed long enough ago, are kept here for 30 days.'}
                </p>
              </div>
            ) : (
              listed.map((f, i) => <FindingCard key={f.id} f={f} busy={busy} expanded={i < 2} onAct={(id, a) => void act(id, a)} />)
            )}
          </section>

          {dataPanel}

          {notice && (
            <details className={`${card} p-5`}>
              <summary className="cursor-pointer text-sm font-semibold text-[var(--tx)]">Read the privacy notice again</summary>
              <div className="mt-4 space-y-4">
                <NoticeBody notice={notice} />
                {notice.limits.length > 0 && (
                  <section className={`${card} p-5`} aria-label="What it cannot do">
                    <h3 className="text-base font-semibold sora text-[var(--tx)] mb-3">What it cannot do</h3>
                    <List items={notice.limits} mode="plain" />
                  </section>
                )}
              </div>
            </details>
          )}
          <p className="flex items-center gap-2 text-xs text-[var(--mu)]"><Lock className="w-3.5 h-3.5" aria-hidden="true" /> Everything on this page stays on the machine running your dashboard server.</p>
        </>
      )}
    </div>
  );
};
