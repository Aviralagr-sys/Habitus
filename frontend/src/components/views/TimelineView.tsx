import React, { useEffect, useMemo, useState } from 'react';
import { AlertTriangle, CalendarClock, CircleDot, Gauge, PlugZap, ShieldAlert } from 'lucide-react';
import { useTelemetry } from '../../hooks/useTelemetry';
import { useAuth } from '../../hooks/useAuth';
import { parseUtcTimestamp, telemetryApi } from '../../services/api';
import { CausePill } from '../alerts/parts';
import { LoadingState } from '../common/LoadingState';
import { durText, VERDICT_TEXT } from '../../utils/status';
import { formatHumanDuration } from '../../utils/formatters';
import { activityColor, activityTotals } from '../../utils/activity';
import type { Advisory, ActivityRun, IncidentList, IncidentRow, TelemetryGap } from '../../types/api';

const WINDOWS = [
  { id: '6h', label: '6 hours', ms: 6 * 3600e3 },
  { id: '24h', label: '24 hours', ms: 24 * 3600e3 },
  { id: '7d', label: '7 days', ms: 7 * 24 * 3600e3 },
] as const;

interface Entry {
  key: string;
  t: number;
  Icon: React.FC<{ className?: string }>;
  color: string;
  title: string;
  detail?: string;
  cause?: Advisory['cause'];
}

const fmt = (ms: number) => new Date(ms).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });

export const TimelineView: React.FC = () => {
  const { apiKey } = useAuth();
  const { devices, selectedDevice, threats, events, activity, security, lastRefreshed, latestTelemetry } = useTelemetry();
  const activeDevice = devices.find((d) => d.device_id === selectedDevice) || devices[0];
  const [win, setWin] = useState<(typeof WINDOWS)[number]>(WINDOWS[1]);
  const [gaps, setGaps] = useState<TelemetryGap[] | null>(null);
  const [advisories, setAdvisories] = useState<Advisory[]>([]);
  const [runs, setRuns] = useState<ActivityRun[] | null>(null);
  const [incidents, setIncidents] = useState<IncidentRow[]>([]);
  const activityOn = !!activity?.consent.accepted;
  const securityOn = !!security?.consent.accepted;

  const deviceId = activeDevice?.device_id;
  useEffect(() => {
    if (!apiKey || !deviceId) return;
    const ctl = new AbortController();
    telemetryApi
      .getTelemetrySeries(apiKey, { device: deviceId, metrics: ['mem.percent'], range: win.id, downsample: '5m', signal: ctl.signal })
      .then((r) => setGaps(r.gaps ?? []))
      .catch(() => setGaps(null));
    telemetryApi.getAdvisories(apiKey, 'all', ctl.signal).then(setAdvisories).catch(() => setAdvisories([]));
    if (securityOn) {
      telemetryApi
        .getSecurityView<IncidentList>(apiKey, 'incidents', deviceId, ctl.signal)
        .then((r) => setIncidents(r.incidents ?? []))
        .catch(() => setIncidents([]));
    } else {
      setIncidents([]);
    }
    if (activityOn) {
      telemetryApi
        .getActivityTimeline(apiKey, deviceId, Math.round(win.ms / 3600e3), ctl.signal)
        .then((t) => setRuns(t.runs))
        .catch(() => setRuns(null));
    } else {
      setRuns(null);
    }
    return () => ctl.abort();
  }, [apiKey, deviceId, win, lastRefreshed, activityOn, securityOn]);

  const now = Date.now();
  const start = now - win.ms;
  const firstMs = activeDevice?.first_sample ? parseUtcTimestamp(activeDevice.first_sample) : NaN;

  const entries = useMemo<Entry[]>(() => {
    const out: Entry[] = [];
    const inWin = (t: number) => t >= start && t <= now + 60e3;
    for (const a of advisories) {
      const t = parseUtcTimestamp(a.first_seen);
      if (!inWin(t)) continue;
      const lasted = parseUtcTimestamp(a.last_seen) - t;
      out.push({
        key: `adv-${a.id}`,
        t,
        Icon: Gauge,
        color: a.level === 'crit' ? 'var(--rest)' : 'var(--amb)',
        title: a.title ?? `${a.label ?? a.metric} ${a.level}`,
        detail: a.state === 'open' ? 'Still open.' : `Resolved after ${formatHumanDuration(Math.max(0, lasted))}.`,
        cause: a.cause,
      });
    }
    for (const inc of incidents) {
      const t = parseUtcTimestamp(inc.first_seen);
      if (!inWin(t)) continue;
      out.push({ key: `inc-${inc.id}`, t, Icon: ShieldAlert, color: inc.severity === 'high' || inc.severity === 'critical' ? 'var(--rest)' : 'var(--amb)', title: `Security incident: ${inc.title}`, detail: `${inc.severity} severity, ${inc.confidence} confidence · ${inc.status.replace(/_/g, ' ')}` });
    }
    for (const th of threats) {
      const t = parseUtcTimestamp(th.first_seen);
      if (!inWin(t)) continue;
      out.push({ key: `thr-${th.id}`, t, Icon: ShieldAlert, color: 'var(--rest)', title: VERDICT_TEXT[th.verdict] ?? 'Unexplained activity', detail: `Security alert (${th.severity}), flagged ${th.count} time${th.count === 1 ? '' : 's'}.` });
    }
    for (const g of gaps ?? []) {
      const t = parseUtcTimestamp(g.gap_start);
      if (!inWin(t)) continue;
      out.push({ key: `gap-${g.gap_start}`, t, Icon: PlugZap, color: 'var(--mu)', title: `No data for ${formatHumanDuration(g.duration_seconds * 1000)}`, detail: 'The laptop was asleep or off, or the agent was not running. Nothing could be checked in this period.' });
    }
    for (const ev of events) {
      const t = parseUtcTimestamp(ev.start_ts);
      if (!inWin(t)) continue;
      out.push({ key: `ev-${ev.id}`, t, Icon: CalendarClock, color: 'var(--vio)', title: `${ev.label === 'attack' ? 'Attack test' : 'Normal activity'} window: ${ev.name}`, detail: ev.notes ?? undefined });
    }
    if (!Number.isNaN(firstMs) && inWin(firstMs)) {
      out.push({ key: 'start', t: firstMs, Icon: CircleDot, color: 'var(--sig)', title: 'Collection started', detail: `${activeDevice?.device_id ?? 'This laptop'} began reporting.` });
    }
    // The monitor can raise the same spike several times within minutes (restart or replay); show one row with a count.
    const merged: Entry[] = [];
    for (const e of out.sort((x, y) => y.t - x.t)) {
      const prev = merged[merged.length - 1];
      if (prev && e.key.startsWith('adv-') && prev.key.startsWith('adv-') && prev.title.replace(/ \(×\d+\)$/, '') === e.title && prev.detail === e.detail && prev.t - e.t < 10 * 60e3) {
        const n = Number(/\(×(\d+)\)$/.exec(prev.title)?.[1] ?? 1) + 1;
        prev.title = `${e.title} (×${n})`;
        continue;
      }
      merged.push({ ...e });
    }
    return merged.slice(0, 200);
  }, [advisories, incidents, threats, gaps, events, start, now, firstMs, activeDevice?.device_id]);

  if (!activeDevice) return <LoadingState message="Waiting for a device…" rows={2} />;

  const pct = (ms: number) => Math.min(100, Math.max(0, ((ms - start) / win.ms) * 100));
  const preCollection = !Number.isNaN(firstMs) && firstMs > start ? pct(firstMs) : 0;
  const lastMs = parseUtcTimestamp(activeDevice.last_sample);
  const tail = !Number.isNaN(lastMs) && now - lastMs > 150e3 ? pct(lastMs) : 100;

  return (
    <div className="mx-auto w-full max-w-[920px] px-[clamp(16px,3vw,40px)] pb-20 space-y-6">
      <header className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-[clamp(26px,3.4vw,36px)] font-semibold sora text-[var(--tx)]">Timeline</h1>
          <p className="mt-1 text-[15px] text-[var(--mu)] max-w-[60ch]">Alerts, spikes, security incidents, labelled windows, and the times the laptop was not reporting, in order.</p>
        </div>
        <div role="group" aria-label="Time window" className="inline-flex gap-1 p-1 rounded-full border border-[var(--ln)] bg-[var(--gl)]">
          {WINDOWS.map((w) => (
            <button
              key={w.id}
              onClick={() => setWin(w)}
              aria-pressed={win.id === w.id}
              className={`px-3.5 py-1.5 rounded-full text-sm font-medium border-none cursor-pointer ${win.id === w.id ? 'bg-[var(--tx)] text-[var(--bg)]' : 'bg-transparent text-[var(--mu)] hover:text-[var(--tx)]'}`}
            >
              {w.label}
            </button>
          ))}
        </div>
      </header>

      <section aria-label="Data coverage" className="rounded-[20px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-xl p-5">
        <div className="flex items-baseline justify-between text-sm">
          <span className="font-medium text-[var(--tx)]">Was the laptop reporting?</span>
          <span className="text-[var(--mu)] tabular-nums">last sample {Number.isNaN(lastMs) ? 'never' : `${durText(activeDevice.last_sample)} ago`}</span>
        </div>
        <div className="relative mt-3 h-4 rounded-full overflow-hidden" style={{ background: 'color-mix(in srgb, var(--sig) 55%, transparent)' }} role="img" aria-label="Coverage: green is data, dark is a gap">
          {preCollection > 0 && <div className="absolute inset-y-0 left-0" style={{ width: `${preCollection}%`, background: 'var(--ln)' }} />}
          {(gaps ?? []).map((g) => {
            const a = pct(parseUtcTimestamp(g.gap_start));
            const b = pct(parseUtcTimestamp(g.gap_end));
            return b > a ? <div key={g.gap_start} className="absolute inset-y-0" style={{ left: `${a}%`, width: `${b - a}%`, background: 'var(--rest)' }} title={`No data ${fmt(parseUtcTimestamp(g.gap_start))} – ${fmt(parseUtcTimestamp(g.gap_end))}`} /> : null;
          })}
          {tail < 100 && <div className="absolute inset-y-0 right-0" style={{ left: `${tail}%`, background: 'var(--rest)' }} />}
        </div>
        <div className="mt-1.5 flex justify-between text-xs text-[var(--mu)] tabular-nums">
          <span>{fmt(start)}</span>
          <span>now</span>
        </div>
        <p className="mt-2 text-xs text-[var(--mu)]">
          <span className="inline-block w-2.5 h-2.5 rounded-sm align-middle mr-1" style={{ background: 'var(--sig)' }} />reporting
          <span className="inline-block w-2.5 h-2.5 rounded-sm align-middle ml-3 mr-1" style={{ background: 'var(--rest)' }} />no data
          {preCollection > 0 && (<><span className="inline-block w-2.5 h-2.5 rounded-sm align-middle ml-3 mr-1" style={{ background: 'var(--ln)' }} />before collection began</>)}
        </p>
        {gaps === null && <p className="mt-2 text-xs text-[var(--amb)]">Gap information could not be loaded.</p>}
      </section>

      {activity && (
        <section aria-label="What you were doing" className="rounded-[20px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-xl p-5">
          <div className="flex items-baseline justify-between text-sm">
            <span className="font-medium text-[var(--tx)]">What were you doing?</span>
            {!activityOn && <a href="#/activity" className="text-[var(--mu)] hover:text-[var(--tx)] no-underline">Turn on activity awareness →</a>}
          </div>
          {!activityOn ? (
            <p className="mt-2 text-sm text-[var(--mu)]">With your permission, this strip shows whether you were gaming, browsing, coding, in a call and so on, so a spike can be matched to what caused it.</p>
          ) : !runs || runs.length === 0 ? (
            <p className="mt-2 text-sm text-[var(--mu)]">No activity readings in this window yet.</p>
          ) : (
            <>
              <div className="relative mt-3 h-4 rounded-full overflow-hidden bg-[color-mix(in_srgb,var(--tx)_8%,transparent)]" role="img" aria-label="Activity over time">
                {runs.map((r) => {
                  const a = pct(parseUtcTimestamp(r.start));
                  const b = pct(parseUtcTimestamp(r.end) + 15e3);
                  return b > a ? <div key={r.start} className="absolute inset-y-0" style={{ left: `${a}%`, width: `${Math.max(0.3, b - a)}%`, background: activityColor(r.activity) }} title={`${r.label}: ${fmt(parseUtcTimestamp(r.start))}`} /> : null;
                })}
              </div>
              <p className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-[var(--mu)]">
                {activityTotals(runs, Math.round(latestTelemetry?.interval_s || 15) * 1000).slice(0, 6).map((t) => (
                  <span key={t.activity}>
                    <span className="inline-block w-2.5 h-2.5 rounded-sm align-middle mr-1" style={{ background: activityColor(t.activity) }} />
                    {t.label} {formatHumanDuration(t.ms)}
                  </span>
                ))}
              </p>
            </>
          )}
        </section>
      )}

      <section aria-label="Events">
        {entries.length === 0 ? (
          <div className="rounded-[20px] border border-[var(--ln)] bg-[var(--gl)] p-8 text-center text-sm text-[var(--mu)]">
            <AlertTriangle className="w-6 h-6 mx-auto mb-2 text-[var(--mu)]" />
            Nothing happened in this window: no alerts and no gaps in the data.
          </div>
        ) : (
          <ol className="relative space-y-3 before:absolute before:left-[15px] before:top-2 before:bottom-2 before:w-px before:bg-[var(--ln)]">
            {entries.map((e) => (
              <li key={e.key} className="relative flex gap-4">
                <span className="relative z-10 flex-none w-8 h-8 rounded-full flex items-center justify-center bg-[var(--bg)] border border-[var(--ln)]" style={{ color: e.color }}>
                  <e.Icon className="w-4 h-4" />
                </span>
                <div className="flex-1 rounded-2xl border border-[var(--ln)] bg-[var(--gl)] p-4">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold text-[var(--tx)]">{e.title}</span>
                    {e.cause && <CausePill cause={e.cause} />}
                    <span className="ml-auto text-xs text-[var(--mu)] tabular-nums">{fmt(e.t)}</span>
                  </div>
                  {e.detail && <p className="mt-1 text-sm text-[var(--mu)] leading-relaxed">{e.detail}</p>}
                </div>
              </li>
            ))}
          </ol>
        )}
      </section>
    </div>
  );
};
