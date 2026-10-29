import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Check, X, Lock, ShieldCheck, Trash2, Power, Eye, ChevronDown, Radio, TriangleAlert } from 'lucide-react';
import { useTelemetry } from '../../hooks/useTelemetry';
import { useAuth } from '../../hooks/useAuth';
import { parseUtcTimestamp, telemetryApi } from '../../services/api';
import { LoadingState } from '../common/LoadingState';
import { ActivityMark, AppBars } from '../activity/parts';
import { activityColor, activityTotals, KIND_LABEL } from '../../utils/activity';
import { agoText } from '../../utils/status';
import { formatHumanDuration } from '../../utils/formatters';
import type { ActivityNotice, ActivityRecentResponse, ActivityRun } from '../../types/api';

export const card = 'rounded-[20px] border border-[var(--ln)] bg-[color-mix(in_srgb,var(--bg)_72%,transparent)] backdrop-blur-xl';

const HOURS = [
  { h: 6, label: '6 hours' },
  { h: 24, label: '24 hours' },
] as const;

// Made-up values, shown so the person can see the *shape* of what is stored before agreeing.
const EXAMPLE = `{
  "time": "2026-10-24T14:02:15Z",
  "foreground_program": "Code",
  "seconds_since_last_input": 4,
  "programs": [
    { "name": "Chrome",  "processes": 34, "memory": "5.1 GB", "cpu": "12%" },
    { "name": "VS Code", "processes": 9,  "memory": "1.4 GB", "cpu": "6%"  },
    { "name": "Spotify", "processes": 6,  "memory": "0.4 GB", "cpu": "1%"  }
  ]
}`;

export const List: React.FC<{ items: string[]; mode: 'yes' | 'no' | 'plain' }> = ({ items, mode }) => (
  <ul className="space-y-2.5">
    {items.map((t) => (
      <li key={t} className="flex gap-2.5 text-sm text-[var(--tx)] leading-relaxed">
        {mode === 'yes' && <Check className="w-4 h-4 mt-0.5 flex-none" style={{ color: 'var(--sig)' }} aria-label="collected" />}
        {mode === 'no' && <X className="w-4 h-4 mt-0.5 flex-none" style={{ color: 'var(--rest)' }} aria-label="never collected" />}
        {mode === 'plain' && <Lock className="w-4 h-4 mt-0.5 flex-none text-[var(--mu)]" aria-hidden="true" />}
        <span>{t}</span>
      </li>
    ))}
  </ul>
);

export const NoticeBody: React.FC<{ notice: ActivityNotice }> = ({ notice }) => (
  <div className="space-y-4">
    <div className="grid gap-4 md:grid-cols-2">
      <section className={`${card} p-5`} aria-label="What it collects">
        <h3 className="text-base font-semibold sora text-[var(--tx)] mb-3">What it looks at</h3>
        <List items={notice.collects} mode="yes" />
      </section>
      <section className={`${card} p-5`} aria-label="What it never collects">
        <h3 className="text-base font-semibold sora text-[var(--tx)] mb-3">What it never looks at</h3>
        <List items={notice.never} mode="no" />
      </section>
    </div>
    <div className="grid gap-4 md:grid-cols-2">
      <section className={`${card} p-5`} aria-label="Where the data stays">
        <h3 className="text-base font-semibold sora text-[var(--tx)] mb-3">Where it stays</h3>
        <List items={notice.stays} mode="plain" />
      </section>
      <section className={`${card} p-5`} aria-label="Your controls">
        <h3 className="text-base font-semibold sora text-[var(--tx)] mb-3">You stay in control</h3>
        <List items={notice.controls} mode="plain" />
      </section>
    </div>
  </div>
);

const TimelineBand: React.FC<{ runs: ActivityRun[]; startMs: number; endMs: number; stepMs: number }> = ({ runs, startMs, endMs, stepMs }) => {
  const span = Math.max(1, endMs - startMs);
  return (
    <div className="relative h-7 rounded-lg overflow-hidden bg-[color-mix(in_srgb,var(--tx)_8%,transparent)]" role="img" aria-label="What you were doing over time">
      {runs.map((r) => {
        const a = Math.max(startMs, parseUtcTimestamp(r.start));
        const b = Math.min(endMs, parseUtcTimestamp(r.end) + stepMs);
        if (!(b > a)) return null;
        return (
          <div
            key={r.start}
            className="absolute inset-y-0"
            style={{ left: `${((a - startMs) / span) * 100}%`, width: `${Math.max(0.25, ((b - a) / span) * 100)}%`, background: activityColor(r.activity) }}
            title={`${r.label}: ${new Date(a).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })} – ${new Date(b).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}`}
          />
        );
      })}
    </div>
  );
};

export const ActivityView: React.FC = () => {
  const { apiKey } = useAuth();
  const { devices, selectedDevice, activity, lastRefreshed, refresh, latestTelemetry } = useTelemetry();
  const stepS = Math.round(latestTelemetry?.interval_s || 15); // the sampler follows the agent's interval
  const device = (devices.find((d) => d.device_id === selectedDevice) || devices[0])?.device_id;

  const [notice, setNotice] = useState<ActivityNotice | null>(null);
  const [noticeFailed, setNoticeFailed] = useState(false);
  const [read, setRead] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [hours, setHours] = useState<(typeof HOURS)[number]>(HOURS[1]);
  const [runs, setRuns] = useState<ActivityRun[] | null>(null);
  const [window_, setWindow] = useState<{ start: number; end: number } | null>(null);
  const [recent, setRecent] = useState<ActivityRecentResponse | null>(null);
  const [showStored, setShowStored] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleted, setDeleted] = useState<number | null>(null);

  const consent = activity?.consent ?? null;
  const on = !!consent?.accepted;

  useEffect(() => {
    if (!apiKey) return;
    telemetryApi.getActivityPrivacy(apiKey).then(setNotice).catch(() => setNoticeFailed(true));
  }, [apiKey]);

  // Stored records can outlive consent (they expire after a week), so the person must be able to see and
  // erase them even when it is off. The timeline only matters while it is on.
  useEffect(() => {
    if (!apiKey || !device) return;
    const ctl = new AbortController();
    telemetryApi.getActivityRecent(apiKey, device, 10, ctl.signal).then(setRecent).catch(() => setRecent(null));
    if (on) {
      telemetryApi
        .getActivityTimeline(apiKey, device, hours.h, ctl.signal)
        .then((t) => {
          setRuns(t.runs);
          setWindow({ start: parseUtcTimestamp(t.start), end: parseUtcTimestamp(t.end) });
        })
        .catch(() => setRuns(null));
    }
    return () => ctl.abort();
  }, [apiKey, device, on, hours, lastRefreshed]);

  const decide = useCallback(
    async (accepted: boolean) => {
      if (!apiKey || !device || !notice) return;
      setBusy(true);
      setError(null);
      try {
        await telemetryApi.setActivityConsent(apiKey, device, accepted, notice.version);
        setRead(false);
        await refresh();
      } catch (e) {
        setError(e instanceof Error ? e.message : 'The change could not be saved.');
      } finally {
        setBusy(false);
      }
    },
    [apiKey, device, notice, refresh],
  );

  const erase = useCallback(async () => {
    if (!apiKey || !device) return;
    setBusy(true);
    setError(null);
    try {
      const r = await telemetryApi.deleteActivityData(apiKey, device);
      setDeleted(r.deleted.samples);
      setConfirmDelete(false);
      setRuns(null);
      setRecent(null);
      await refresh();
    } catch (e) {
      setError(e instanceof Error ? e.message : 'The data could not be deleted.');
    } finally {
      setBusy(false);
    }
  }, [apiKey, device, refresh]);

  const totals = useMemo(() => activityTotals(runs ?? [], stepS * 1000), [runs, stepS]);
  const totalMs = totals.reduce((s, t) => s + t.ms, 0);

  if (!device) return <LoadingState message="Waiting for a device…" rows={2} />;
  if (lastRefreshed === null) return <LoadingState message="Loading…" rows={3} />;

  const stored = recent?.stored_samples ?? 0;
  const unavailable = activity === null;
  const live = activity?.activity ?? null;

  // Stored records outlive consent for up to a week, so this panel shows whenever any exist.
  const dataPanel = (on || stored > 0) && (
        <section className={`${card} p-5 sm:p-6`} aria-label="Your data">
          <h2 className="text-lg font-semibold sora text-[var(--tx)]">Your data</h2>
          <p className="mt-1 text-sm text-[var(--mu)] max-w-[62ch]">
            {recent
              ? `${on ? '' : 'Collection is off, but '}${stored.toLocaleString()} ${on ? 'readings are stored for this laptop' : 'earlier readings are still stored'} and ${on ? 'deleted' : 'will be deleted'} automatically after ${recent.retention_days} days.`
              : 'Loading…'}{' '}
            They stay in the database file on the machine running your dashboard server.
          </p>
          {deleted !== null && <p className="mt-2 text-sm" style={{ color: 'var(--sig)' }}>Deleted {deleted.toLocaleString()} readings.</p>}
          <div className="mt-4 flex flex-wrap gap-3">
            <button type="button" onClick={() => setShowStored(!showStored)} aria-expanded={showStored} className="btn-pill">
              Show what is stored <ChevronDown className={`w-4 h-4 transition-transform ${showStored ? 'rotate-180' : ''}`} />
            </button>
            {!confirmDelete ? (
              <button type="button" disabled={busy || !recent?.stored_samples} onClick={() => setConfirmDelete(true)} className="btn-pill disabled:opacity-40">
                <Trash2 className="w-4 h-4" /> Delete my activity data
              </button>
            ) : (
              <span className="inline-flex flex-wrap items-center gap-2 text-sm text-[var(--tx)]">
                Permanently delete {recent?.stored_samples.toLocaleString()} readings?
                <button type="button" disabled={busy} onClick={() => void erase()} className="btn-pill btn-main">Yes, delete</button>
                <button type="button" onClick={() => setConfirmDelete(false)} className="btn-pill">Keep</button>
              </span>
            )}
          </div>
          {showStored && recent && (
            <div className="mt-4 space-y-3">
              <p className="text-xs text-[var(--mu)]">These are the newest {recent.samples.length} records exactly as saved. Compare them with the privacy notice.</p>
              {recent.samples.length === 0 && <p className="text-sm text-[var(--mu)]">Nothing stored.</p>}
              {recent.samples.map((s) => (
                <details key={s.ts} className="rounded-xl border border-[var(--ln)] p-3 text-sm">
                  <summary className="cursor-pointer text-[var(--tx)]">
                    <span className="tabular-nums">{new Date(parseUtcTimestamp(s.ts)).toLocaleTimeString()}</span> · {KIND_LABEL[s.activity] ?? s.activity} · {s.apps.length} programs
                  </summary>
                  <pre className="mt-2 overflow-x-auto text-xs font-mono text-[var(--tx)] bg-[color-mix(in_srgb,var(--tx)_6%,transparent)] rounded-lg p-3">{JSON.stringify(s, null, 2)}</pre>
                </details>
              ))}
            </div>
          )}
        </section>
  );

  return (
    <div className="mx-auto w-full max-w-[1000px] px-[clamp(16px,3vw,40px)] pb-20 space-y-6">
      <header>
        <h1 className="text-[clamp(26px,3.4vw,36px)] font-semibold sora text-[var(--tx)]">Activity</h1>
        <p className="mt-1 text-[15px] text-[var(--mu)] max-w-[64ch]">
          Memory and CPU spikes usually have an ordinary cause: a game, a browser with many tabs, a video call, a build. With your permission, this page works out which one, so alerts can tell you what to close instead of just “usage is high”.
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
          <strong>Activity awareness is not available on this server.</strong> Restart the server so it loads the activity service, then refresh this page.
        </div>
      )}

      {/* ---------------------------------------------------------------- OFF: ask */}
      {!unavailable && !on && (
        <>
          <section className={`${card} p-6 sm:p-8`} aria-label="Turn on activity awareness">
            <div className="flex flex-wrap items-start gap-5">
              <div className="flex-none w-14 h-14 rounded-2xl flex items-center justify-center" style={{ background: 'color-mix(in srgb, var(--vio) 16%, transparent)', color: 'var(--vio)' }}>
                <Eye className="w-7 h-7" />
              </div>
              <div className="flex-1 min-w-[260px]">
                <h2 className="text-xl font-semibold sora text-[var(--tx)]">Find out what is behind your spikes</h2>
                <p className="mt-2 text-[15px] text-[var(--mu)] leading-relaxed max-w-[62ch]">
                  {notice?.purpose ?? 'Tells you which app or activity is behind a spike in memory or CPU.'}
                </p>
                <blockquote className="mt-4 rounded-xl border border-[var(--ln)] p-4 text-sm text-[var(--tx)] leading-relaxed bg-[color-mix(in_srgb,var(--tx)_4%,transparent)]">
                  <span className="block text-xs font-semibold uppercase tracking-wider text-[var(--mu)] mb-1">An alert, before and after</span>
                  <span className="block text-[var(--mu)]">Without it: “High Memory: 93%. Cause unknown.”</span>
                  <span className="block mt-1">With it: “High Memory: 93%. You were browsing the web. Biggest users: Chrome (34 processes) 5.1 GB, VS Code 1.4 GB. Close tabs you aren’t using.”</span>
                </blockquote>
                {consent?.needs_update && (
                  <p className="mt-4 text-sm" style={{ color: 'var(--amb)' }}>
                    This notice changed since you agreed to it, so collection is paused until you read it and allow it again.
                  </p>
                )}
              </div>
            </div>
          </section>

          {noticeFailed && <p className="text-sm text-[var(--amb)]">The privacy notice could not be loaded, so activity awareness cannot be turned on right now.</p>}
          {notice && <NoticeBody notice={notice} />}

          <section className={`${card} p-5`} aria-label="Example of one stored record">
            <h3 className="text-base font-semibold sora text-[var(--tx)]">Exactly what one stored record looks like</h3>
            <p className="mt-1 text-sm text-[var(--mu)]">Made-up values, real shape. There are no window titles, tab titles, addresses, file names or keystrokes anywhere in it.</p>
            <pre className="mt-3 overflow-x-auto rounded-xl p-4 text-xs leading-relaxed font-mono text-[var(--tx)] bg-[color-mix(in_srgb,var(--tx)_6%,transparent)]">{EXAMPLE}</pre>
          </section>

          {dataPanel}

          <section className={`${card} p-5 sm:p-6`} aria-label="Decision">
            <label className="flex items-start gap-3 text-sm text-[var(--tx)] cursor-pointer">
              <input type="checkbox" checked={read} onChange={(e) => setRead(e.target.checked)} className="mt-1 w-4 h-4 accent-[var(--sig)]" />
              <span>
                I have read what activity awareness looks at and never looks at, and I want it on for <strong>{device}</strong>.
              </span>
            </label>
            <div className="mt-4 flex flex-wrap items-center gap-3">
              <button type="button" disabled={!read || busy || !notice} onClick={() => void decide(true)} className="btn-pill btn-main disabled:opacity-40 disabled:cursor-not-allowed">
                <ShieldCheck className="w-4 h-4" /> {busy ? 'Saving…' : 'Allow activity awareness'}
              </button>
              <span className="text-sm text-[var(--mu)]">Not now is fine: everything else keeps working, and alerts just say “cause unknown”.</span>
            </div>
            {notice && <p className="mt-3 text-xs text-[var(--mu)]">Privacy notice version {notice.version}. You can turn this off at any time from this page.</p>}
          </section>
        </>
      )}

      {/* ---------------------------------------------------------------- ON: show */}
      {!unavailable && on && (
        <>
          <section className={`${card} p-4 sm:p-5 flex flex-wrap items-center gap-3`} aria-label="Status">
            <Radio className="w-5 h-5" style={{ color: live ? 'var(--sig)' : 'var(--amb)' }} />
            <div className="flex-1 min-w-[220px] text-sm">
              <div className="font-medium text-[var(--tx)]">Activity awareness is on for {device}</div>
              <div className="text-[var(--mu)]">
                Allowed {agoText(consent?.since)}.{' '}
                {live ? `Last reading ${agoText(activity?.ts)}.` : 'No recent reading from the laptop.'}
              </div>
            </div>
            <button type="button" disabled={busy} onClick={() => void decide(false)} className="btn-pill disabled:opacity-50">
              <Power className="w-4 h-4" /> Turn off
            </button>
          </section>

          {!live && (
            <section className={`${card} p-5 text-sm text-[var(--tx)] leading-relaxed`} role="status">
              <strong>No recent reading.</strong> The activity sampler is a small program on the laptop that only starts reading after you press Allow. It may not have started yet, or it may have stopped. If it is not running, start it from the project folder:
              <pre className="mt-3 overflow-x-auto rounded-xl p-3 text-xs font-mono bg-[color-mix(in_srgb,var(--tx)_6%,transparent)]">{`python -m telemetry.activity_sampler --device-id ${device} --key-file device_key.txt`}</pre>
            </section>
          )}

          {live && (
            <section className={`${card} p-6`} aria-label="Right now" aria-live="polite">
              <div className="flex flex-wrap items-start gap-5">
                <ActivityMark kind={live.activity} />
                <div className="flex-1 min-w-[240px]">
                  <div className="text-xs font-semibold uppercase tracking-wider text-[var(--mu)]">Right now</div>
                  <h2 className="mt-1 text-2xl font-semibold sora text-[var(--tx)]">{live.label}</h2>
                  <p className="mt-1 text-sm text-[var(--mu)]">
                    {live.confidence === 'high' ? 'Confident' : live.confidence === 'medium' ? 'Fairly sure' : 'Best guess'}
                    {activity?.foreground ? ` · using ${activity.foreground}` : ''}
                    {typeof activity?.idle_s === 'number' ? ` · last input ${activity.idle_s < 60 ? `${Math.round(activity.idle_s)} s` : formatHumanDuration(activity.idle_s * 1000)} ago` : ''}
                  </p>
                  {live.reasons.length > 0 && <p className="mt-2 text-sm text-[var(--tx)]">{live.reasons.join('. ')}.</p>}
                  {live.secondary.length > 0 && (
                    <p className="mt-2 text-sm text-[var(--mu)]">Also running: {live.secondary.map((s) => s.label.toLowerCase()).join(', ')}.</p>
                  )}
                </div>
                <div className="flex gap-6 text-sm tabular-nums">
                  <div><div className="text-[var(--mu)]">Memory</div><div className="text-xl font-semibold sora text-[var(--tx)]">{Math.round(activity?.mem_used_pct ?? 0)}%</div></div>
                  <div><div className="text-[var(--mu)]">CPU</div><div className="text-xl font-semibold sora text-[var(--tx)]">{Math.round(activity?.cpu_pct ?? 0)}%</div></div>
                </div>
              </div>
              <div className="mt-6 grid gap-6 grid-cols-1 md:grid-cols-2">
                <div>
                  <h3 className="text-sm font-semibold uppercase tracking-wider text-[var(--mu)] mb-3">Using the most memory</h3>
                  <AppBars rows={[...(activity?.apps ?? [])].sort((a, b) => b.mem_mb - a.mem_mb)} metric="mem" totalMb={activity?.mem_total_mb} />
                </div>
                <div>
                  <h3 className="text-sm font-semibold uppercase tracking-wider text-[var(--mu)] mb-3">Using the most CPU</h3>
                  <AppBars rows={[...(activity?.apps ?? [])].sort((a, b) => b.cpu_pct - a.cpu_pct)} metric="cpu" />
                </div>
              </div>
            </section>
          )}

          <section className={`${card} p-5 sm:p-6`} aria-label="What you were doing">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-lg font-semibold sora text-[var(--tx)]">What you were doing</h2>
              <div role="group" aria-label="Time window" className="inline-flex gap-1 p-1 rounded-full border border-[var(--ln)] bg-[var(--gl)]">
                {HOURS.map((o) => (
                  <button
                    key={o.h}
                    type="button"
                    aria-pressed={hours.h === o.h}
                    onClick={() => setHours(o)}
                    className={`px-3.5 py-1.5 rounded-full text-sm font-medium border-none cursor-pointer ${hours.h === o.h ? 'bg-[var(--tx)] text-[var(--bg)]' : 'bg-transparent text-[var(--mu)] hover:text-[var(--tx)]'}`}
                  >
                    {o.label}
                  </button>
                ))}
              </div>
            </div>
            {runs === null || !window_ ? (
              <p className="mt-4 text-sm text-[var(--mu)]">Loading…</p>
            ) : runs.length === 0 ? (
              <p className="mt-4 text-sm text-[var(--mu)]">No readings yet in this window. They appear here every {stepS} seconds once the sampler is running.</p>
            ) : (
              <>
                <div className="mt-4"><TimelineBand runs={runs} startMs={window_.start} endMs={window_.end} stepMs={stepS * 1000} /></div>
                <div className="mt-1.5 flex justify-between text-xs text-[var(--mu)] tabular-nums">
                  <span>{new Date(window_.start).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })}</span>
                  <span>now</span>
                </div>
                <ul className="mt-4 grid gap-2 sm:grid-cols-2">
                  {totals.map((t) => (
                    <li key={t.activity} className="flex items-center gap-3 text-sm">
                      <span className="w-3 h-3 rounded-sm flex-none" style={{ background: activityColor(t.activity) }} aria-hidden="true" />
                      <span className="text-[var(--tx)]">{t.label}</span>
                      <span className="ml-auto tabular-nums text-[var(--mu)]">
                        {formatHumanDuration(t.ms)} · {Math.round((t.ms / Math.max(1, totalMs)) * 100)}%
                      </span>
                    </li>
                  ))}
                </ul>
              </>
            )}
          </section>

          {dataPanel}

          <details className={`${card} p-5`}>
            <summary className="cursor-pointer text-sm font-semibold text-[var(--tx)]">Read the privacy notice again</summary>
            <div className="mt-4">{notice ? <NoticeBody notice={notice} /> : <p className="text-sm text-[var(--mu)]">Loading…</p>}</div>
          </details>
        </>
      )}
    </div>
  );
};
