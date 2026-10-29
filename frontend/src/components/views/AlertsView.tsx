import React, { useEffect, useState } from 'react';
import { CheckCircle2, ChevronDown, CircleSlash, EyeOff, HelpCircle, ShieldAlert, type LucideIcon } from 'lucide-react';
import { useTelemetry } from '../../hooks/useTelemetry';
import { useAuth } from '../../hooks/useAuth';
import { telemetryApi } from '../../services/api';
import { AdvisoryCard, CausePill, LevelPill } from '../alerts/parts';
import { agoText, recentThreats, VERDICT_TEXT } from '../../utils/status';
import type { Advisory, AlertExplainStep, ThreatAlert } from '../../types/api';

type Tab = 'active' | 'security' | 'history';

const OUTCOME: Record<string, { label: string; color: string; Icon: LucideIcon }> = {
  ruled_out: { label: 'Ruled out', color: 'var(--sig)', Icon: CheckCircle2 },
  not_ruled_out: { label: 'Could explain it', color: 'var(--amb)', Icon: CircleSlash },
  could_not_check: { label: 'Could not check', color: 'var(--mu)', Icon: HelpCircle },
};

const ThreatRow: React.FC<{ t: ThreatAlert }> = ({ t }) => {
  const { apiKey } = useAuth();
  const [open, setOpen] = useState(false);
  const [steps, setSteps] = useState<AlertExplainStep[] | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    if (!open || steps || !apiKey) return;
    telemetryApi
      .getThreatAlertDetail(apiKey, t.id)
      .then((d) => setSteps(d.explain_steps ?? []))
      .catch(() => setFailed(true));
  }, [open, steps, apiKey, t.id]);

  return (
    <article className="rounded-[20px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-xl p-5 pl-6" style={{ boxShadow: 'inset 4px 0 0 var(--rest)' }}>
      <header className="flex flex-wrap items-center gap-2">
        <span className="rounded-full px-2.5 py-1 text-xs font-semibold uppercase tracking-wide" style={{ color: 'var(--rest)', background: 'color-mix(in srgb, var(--rest) 14%, transparent)' }}>
          {t.severity}
        </span>
        <span className="text-xs text-[var(--mu)]">{t.device_id}</span>
        <span className="ml-auto text-xs text-[var(--mu)] tabular-nums">last seen {agoText(t.last_seen)}</span>
      </header>
      <h3 className="mt-2 text-[17px] font-semibold sora text-[var(--tx)]">{VERDICT_TEXT[t.verdict] ?? 'Unexplained activity'}</h3>
      <p className="mt-1 text-sm text-[var(--mu)]">
        First seen {agoText(t.first_seen)}; flagged {t.count} {t.count === 1 ? 'time' : 'times'}.
      </p>
      <button
        type="button"
        onClick={() => setOpen(!open)}
        aria-expanded={open}
        className="mt-3 inline-flex items-center gap-1.5 text-sm text-[var(--tx)] cursor-pointer bg-transparent border-none p-0"
      >
        Why was this flagged?
        <ChevronDown className={`w-4 h-4 transition-transform ${open ? 'rotate-180' : ''}`} />
      </button>
      {open && (
        <ol className="mt-3 space-y-2">
          {failed && <li className="text-sm text-[var(--mu)]">The explanation could not be loaded.</li>}
          {!failed && !steps && <li className="text-sm text-[var(--mu)]">Loading…</li>}
          {steps?.map((s) => {
            const base = OUTCOME[s.outcome] ?? OUTCOME.could_not_check;
            // The last step is the conclusion, not another check, so "could explain it" would mislead there.
            const o = s.step === 'verdict'
              ? { ...base, label: { ruled_out: 'Benign', not_ruled_out: 'Needs attention', could_not_check: 'Inconclusive' }[s.outcome] ?? base.label }
              : base;
            return (
              <li key={s.step} className="flex gap-3 text-sm">
                <o.Icon className="w-4 h-4 mt-0.5 flex-none" style={{ color: o.color }} />
                <span className="text-[var(--tx)]">
                  <span className="font-medium capitalize">{s.step}</span> — <span style={{ color: o.color }}>{o.label}.</span>{' '}
                  <span className="text-[var(--mu)]">{s.reason}</span>
                </span>
              </li>
            );
          })}
        </ol>
      )}
    </article>
  );
};

export const AlertsView: React.FC = () => {
  const { apiKey } = useAuth();
  const { advisories, threats, monitorStatus, lastRefreshed } = useTelemetry();
  const [tab, setTab] = useState<Tab>('active');
  const [history, setHistory] = useState<Advisory[] | null>(null);
  const liveThreats = recentThreats(threats);
  const olderThreats = threats.filter((t) => !liveThreats.includes(t));
  const threatAdvisories = advisories.filter((a) => a.cause === 'threat');

  useEffect(() => {
    if (tab !== 'history' || !apiKey) return;
    telemetryApi.getAdvisories(apiKey, 'resolved').then(setHistory).catch(() => setHistory([]));
  }, [tab, apiKey, lastRefreshed]);

  const tabs: { id: Tab; label: string; count?: number }[] = [
    { id: 'active', label: 'Active', count: advisories.length },
    { id: 'security', label: 'Security', count: liveThreats.length + threatAdvisories.length },
    { id: 'history', label: 'History' },
  ];

  return (
    <div className="mx-auto w-full max-w-[920px] px-[clamp(16px,3vw,40px)] pb-20 space-y-6">
      <header>
        <h1 className="text-[clamp(26px,3.4vw,36px)] font-semibold sora text-[var(--tx)]">Alerts</h1>
        <p className="mt-1 text-[15px] text-[var(--mu)] max-w-[62ch]">
          What the monitor found on this laptop, why it happened, and what to do. Spikes caused by your own work are labelled as such; spikes nothing explains are treated as security warnings.
        </p>
      </header>

      {monitorStatus === null && (
        <div role="alert" className="rounded-[20px] border border-[var(--amb)]/40 bg-[var(--gl)] p-5 flex gap-3">
          <EyeOff className="w-5 h-5 flex-none mt-0.5" style={{ color: 'var(--amb)' }} />
          <div className="text-sm text-[var(--tx)] leading-relaxed">
            <strong>The alerts service is not available.</strong> The server did not answer the alerts API. Restart the server so it loads the live monitor, then refresh.
          </div>
        </div>
      )}
      {monitorStatus && !monitorStatus.running && (
        <div role="alert" className="rounded-[20px] border border-[var(--amb)]/40 bg-[var(--gl)] p-5 flex gap-3">
          <EyeOff className="w-5 h-5 flex-none mt-0.5" style={{ color: 'var(--amb)' }} />
          <div className="text-sm text-[var(--tx)] leading-relaxed">
            <strong>The monitor is not running, so no new alerts will be raised.</strong>{' '}
            {monitorStatus.last_tick ? `It last ran ${agoText(monitorStatus.last_tick)}. ` : 'It has never run. '}
            Start it from the project folder with <code className="px-1.5 py-0.5 rounded bg-[var(--ln)]">python -m telemetry.monitor</code>.
          </div>
        </div>
      )}

      <div role="tablist" aria-label="Alert views" className="inline-flex gap-1 p-1 rounded-full border border-[var(--ln)] bg-[var(--gl)]">
        {tabs.map((t) => (
          <button
            key={t.id}
            role="tab"
            aria-selected={tab === t.id}
            onClick={() => setTab(t.id)}
            className={`px-4 py-1.5 rounded-full text-sm font-medium border-none cursor-pointer transition-colors ${
              tab === t.id ? 'bg-[var(--tx)] text-[var(--bg)]' : 'bg-transparent text-[var(--mu)] hover:text-[var(--tx)]'
            }`}
          >
            {t.label}
            {t.count ? <span className="ml-1.5 tabular-nums">{t.count}</span> : null}
          </button>
        ))}
      </div>

      {tab === 'active' && (
        <section className="space-y-4" aria-label="Active alerts">
          {advisories.length === 0 ? (
            <div className="rounded-[20px] border border-[var(--ln)] bg-[var(--gl)] p-8 text-center">
              <CheckCircle2 className="w-8 h-8 mx-auto" style={{ color: 'var(--sig)' }} />
              <h2 className="mt-3 text-lg font-semibold sora text-[var(--tx)]">No active alerts</h2>
              <p className="mt-1 text-sm text-[var(--mu)]">Everything the monitor checks is within its limits.</p>
            </div>
          ) : (
            advisories.map((a) => <AdvisoryCard key={a.id} a={a} />)
          )}
        </section>
      )}

      {tab === 'security' && (
        <section className="space-y-4" aria-label="Security alerts">
          {threatAdvisories.map((a) => (
            <AdvisoryCard key={`adv-${a.id}`} a={a} />
          ))}
          {liveThreats.length === 0 && threatAdvisories.length === 0 && (
            <div className="rounded-[20px] border border-[var(--ln)] bg-[var(--gl)] p-8 text-center">
              <ShieldAlert className="w-8 h-8 mx-auto text-[var(--mu)]" />
              <h2 className="mt-3 text-lg font-semibold sora text-[var(--tx)]">No security alerts in the last 24 hours</h2>
              <p className="mt-1 text-sm text-[var(--mu)] max-w-[52ch] mx-auto">
                A spike becomes a security alert only when your activity, your apps and Windows do not explain it. Telling those apart needs to see which programs are running, so turn on Activity awareness (the Activity page); without it, spikes show as “cause unknown” instead. Findings about malware, ransomware signs and system changes are on the Security page, under Incidents.
              </p>
            </div>
          )}
          {liveThreats.map((t) => (
            <ThreatRow key={t.id} t={t} />
          ))}
          {olderThreats.length > 0 && (
            <>
              <h2 className="pt-2 text-sm font-semibold uppercase tracking-wider text-[var(--mu)]">Older</h2>
              {olderThreats.map((t) => (
                <ThreatRow key={t.id} t={t} />
              ))}
            </>
          )}
        </section>
      )}

      {tab === 'history' && (
        <section aria-label="Resolved alerts" className="rounded-[20px] border border-[var(--ln)] bg-[var(--gl)] overflow-hidden">
          {history === null ? (
            <p className="p-6 text-sm text-[var(--mu)]">Loading…</p>
          ) : history.length === 0 ? (
            <p className="p-6 text-sm text-[var(--mu)]">No resolved alerts yet.</p>
          ) : (
            <ul className="divide-y divide-[var(--ln)]">
              {history.map((a) => (
                <li key={a.id} className="p-4 flex flex-wrap items-center gap-3">
                  <LevelPill level={a.level} />
                  <span className="text-sm font-medium text-[var(--tx)]">{a.label ?? a.metric}</span>
                  <CausePill cause={a.cause} />
                  <span className="ml-auto text-xs text-[var(--mu)] tabular-nums">
                    {new Date(a.first_seen).toLocaleString()} → {new Date(a.last_seen).toLocaleTimeString()}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      {monitorStatus && monitorStatus.rules.length > 0 && (
        <details className="rounded-[20px] border border-[var(--ln)] bg-[var(--gl)] p-5">
          <summary className="cursor-pointer text-sm font-semibold text-[var(--tx)]">What triggers an alert</summary>
          <table className="mt-4 w-full text-sm">
            <thead>
              <tr className="text-left text-[var(--mu)]">
                <th className="py-1.5 font-medium">Measure</th>
                <th className="py-1.5 font-medium">Warning</th>
                <th className="py-1.5 font-medium">Critical</th>
                <th className="py-1.5 font-medium">Must last</th>
              </tr>
            </thead>
            <tbody className="tabular-nums">
              {monitorStatus.rules.map((r) => (
                <tr key={r.key} className="border-t border-[var(--ln)]">
                  <td className="py-2 text-[var(--tx)]">{r.label}</td>
                  <td className="py-2">{r.below ? '≤' : '≥'} {r.warn}{r.unit}</td>
                  <td className="py-2">{r.below ? '≤' : '≥'} {r.crit}{r.unit}</td>
                  <td className="py-2">{r.sustain <= 1 ? 'any reading' : `≈${Math.round((r.sustain * 15) / 60)} min`}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="mt-3 text-xs text-[var(--mu)]">A reading must stay past the limit for this long before an alert is raised, so brief spikes do not nag you.</p>
        </details>
      )}
    </div>
  );
};
