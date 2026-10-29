import React, { useEffect, useMemo, useState } from 'react';
import { ArrowRight, ShieldAlert, AlertTriangle, CheckCircle2, WifiOff, EyeOff, Eye, ShieldCheck } from 'lucide-react';
import { useTelemetry } from '../../hooks/useTelemetry';
import { useAuth } from '../../hooks/useAuth';
import { parseUtcTimestamp, telemetryApi } from '../../services/api';
import { LoadingState } from '../common/LoadingState';
import { ErrorState } from '../common/ErrorState';
import { AdvisoryCard } from '../alerts/parts';
import { Sparkline } from '../alerts/Sparkline';
import { ActivityMark, AppBars } from '../activity/parts';
import { agoText, durText, overallStatus, recentThreats, seriousFindings, vitalState, type OverallLevel, type VitalState } from '../../utils/status';
import { formatByteRate } from '../../utils/formatters';
import { LEVEL_TEXT } from '../../utils/security';
import type { DashboardView } from '../../types/telemetry';
import type { MonitorRule } from '../../types/api';

interface OverviewProps {
  onNavigate: (view: DashboardView) => void;
}

const HERO: Record<OverallLevel, { color: string; Icon: React.FC<{ className?: string }> }> = {
  threat: { color: 'var(--rest)', Icon: ShieldAlert },
  critical: { color: 'var(--rest)', Icon: AlertTriangle },
  warning: { color: 'var(--amb)', Icon: AlertTriangle },
  offline: { color: 'var(--mu)', Icon: WifiOff },
  blind: { color: 'var(--amb)', Icon: EyeOff },
  ok: { color: 'var(--sig)', Icon: CheckCircle2 },
};

const STATE_COLOR: Record<VitalState, string> = {
  ok: 'var(--sig)',
  warn: 'var(--amb)',
  crit: 'var(--rest)',
  na: 'var(--mu)',
};

const VITALS: { key: string; label: string; unit: string }[] = [
  { key: 'cpu.percent_total', label: 'CPU', unit: '%' },
  { key: 'mem.percent', label: 'Memory', unit: '%' },
  { key: 'swap.percent', label: 'Swap', unit: '%' },
  { key: 'disk.usage_percent_max', label: 'Disk space', unit: '%' },
  { key: 'sys.battery_percent', label: 'Battery', unit: '%' },
  { key: 'sys.temp_max_c', label: 'Temperature', unit: '°C' },
];

const VitalTile: React.FC<{ label: string; unit: string; value: number | null; rule?: MonitorRule; note?: string; reading: 'ok' | 'loading' | 'missing' }> = ({
  label,
  unit,
  value,
  rule,
  note,
  reading,
}) => {
  const state = rule ? vitalState(value, rule.warn, rule.crit, rule.below) : value === null ? 'na' : 'ok';
  const color = STATE_COLOR[state];
  const fill = value === null ? 0 : Math.min(100, Math.max(0, unit === '%' ? value : (value / 110) * 100));
  const pos = (v: number) => `${unit === '%' ? v : (v / 110) * 100}%`;
  return (
    <div className="rounded-[20px] border border-[var(--ln)] bg-[color-mix(in_srgb,var(--bg)_72%,transparent)] backdrop-blur-xl p-4">
      <div className="flex items-center justify-between text-sm text-[var(--mu)]">
        <span>{label}</span>
        {state !== 'ok' && state !== 'na' && (
          <span className="text-[11px] font-semibold uppercase tracking-wide" style={{ color }}>
            {state === 'crit' ? 'Critical' : 'Warning'}
          </span>
        )}
      </div>
      <div className="mt-1 text-[28px] leading-none font-semibold tabular-nums sora" style={{ color: state === 'na' ? 'var(--mu)' : 'var(--tx)' }}>
        {value === null ? '—' : Math.round(value)}
        {value !== null && <span className="text-base font-normal text-[var(--mu)] ml-0.5">{unit}</span>}
      </div>
      <div className="relative mt-3 h-1.5 rounded-full bg-[color-mix(in_srgb,var(--tx)_10%,transparent)]">
        <div className="absolute inset-y-0 left-0 rounded-full transition-[width] duration-500" style={{ width: `${fill}%`, background: color }} />
        {rule && !rule.below && (
          <>
            <span className="absolute -top-0.5 h-2.5 w-px bg-[var(--amb)]" style={{ left: pos(rule.warn) }} aria-hidden="true" />
            <span className="absolute -top-0.5 h-2.5 w-px bg-[var(--rest)]" style={{ left: pos(rule.crit) }} aria-hidden="true" />
          </>
        )}
      </div>
      <div className="mt-2 text-xs text-[var(--mu)] min-h-4">
        {value === null ? (reading === 'ok' ? 'Not reported by this laptop' : reading === 'loading' ? 'Loading…' : 'Latest reading unavailable') : note ?? (rule ? `Alerts at ${rule.below ? '≤' : '≥'}${rule.warn}${rule.unit}` : '')}
      </div>
    </div>
  );
};

export const Overview: React.FC<OverviewProps> = ({ onNavigate }) => {
  const { apiKey } = useAuth();
  const { devices, selectedDevice, latestTelemetry, advisories, threats, monitorStatus, analyticsStatus, activity, security, loading, error, refresh, lastRefreshed } =
    useTelemetry();

  const activeDevice = devices.find((d) => d.device_id === selectedDevice) || devices[0];
  const rules = useMemo(() => new Map((monitorStatus?.rules ?? []).map((r) => [r.key, r])), [monitorStatus]);
  // Alerts are fleet-wide; this page answers "is THIS laptop ok?", so it only counts this laptop's own.
  const selectedId = activeDevice?.device_id;
  const myAdvisories = useMemo(() => advisories.filter((a) => a.device_id === selectedId), [advisories, selectedId]);
  const myThreats = useMemo(() => threats.filter((t) => t.device_id === selectedId), [threats, selectedId]);
  const elsewhere = advisories.length - myAdvisories.length + recentThreats(threats).length - recentThreats(myThreats).length;
  const status = overallStatus({ advisories: myAdvisories, threats: myThreats, monitor: monitorStatus, latest: latestTelemetry, hasDevice: !!activeDevice, security });
  const hero = HERO[status.level];
  const liveThreats = recentThreats(myThreats);
  const serious = seriousFindings(security);
  const spikeOpen = myAdvisories.filter((a) => a.spike).length;
  const securityOpen = liveThreats.length + myAdvisories.filter((a) => a.cause === 'threat').length + serious.length;

  // Last-hour trend for the two metrics that spike. Re-fetched whenever the context refreshes.
  const [trend, setTrend] = useState<{ mem: (number | null)[]; cpu: (number | null)[] } | null>(null);
  const deviceId = activeDevice?.device_id;
  useEffect(() => {
    if (!apiKey || !deviceId) return;
    const ctl = new AbortController();
    telemetryApi
      .getTelemetrySeries(apiKey, { device: deviceId, metrics: ['mem.percent', 'cpu.percent_total'], range: '1h', downsample: '1m', signal: ctl.signal })
      .then((r) => setTrend({ mem: r.series['mem.percent'] ?? [], cpu: r.series['cpu.percent_total'] ?? [] }))
      .catch(() => setTrend(null));
    return () => ctl.abort();
  }, [apiKey, deviceId, lastRefreshed]);

  if (loading && !latestTelemetry && devices.length === 0) {
    return <LoadingState message="Connecting to the telemetry server…" rows={4} />;
  }
  if (error && devices.length === 0) {
    return <ErrorState message={error} onRetry={() => void refresh()} />;
  }

  const m = latestTelemetry?.metrics ?? {};
  const plugged = m['sys.battery_plugged'];
  const rx = latestTelemetry?.rates['net.bytes_recv_rate'];
  const tx = latestTelemetry?.rates['net.bytes_sent_rate'];
  const pipe = analyticsStatus;

  return (
    <div className="mx-auto w-full max-w-[1200px] px-[clamp(16px,3vw,40px)] pb-20 space-y-6">
      {/* Status hero: the answer to "is my laptop OK right now?" */}
      <section
        aria-live="polite"
        className="relative rounded-[24px] border border-[var(--ln)] bg-[color-mix(in_srgb,var(--bg)_72%,transparent)] backdrop-blur-xl p-6 sm:p-8 overflow-hidden"
        style={{ boxShadow: `inset 0 0 0 1px color-mix(in srgb, ${hero.color} 25%, transparent)` }}
      >
        <div
          className="pointer-events-none absolute -top-24 -right-24 w-72 h-72 rounded-full opacity-20 blur-3xl"
          style={{ background: hero.color }}
          aria-hidden="true"
        />
        <div className="relative flex flex-wrap items-start gap-5">
          <div
            className="flex-none w-14 h-14 rounded-2xl flex items-center justify-center"
            style={{ background: `color-mix(in srgb, ${hero.color} 16%, transparent)`, color: hero.color }}
          >
            <hero.Icon className="w-7 h-7" />
          </div>
          <div className="flex-1 min-w-[260px]">
            <div className="text-xs font-semibold uppercase tracking-wider text-[var(--mu)]">
              {activeDevice?.device_id ?? 'No device'}
              {latestTelemetry && ` · last sample ${agoText(latestTelemetry.ts)}`}
            </div>
            <h1 className="mt-1 text-[clamp(24px,3.4vw,36px)] leading-tight font-semibold sora text-[var(--tx)]">{status.headline}</h1>
            {status.detail && <p className="mt-2 max-w-[62ch] text-[15px] text-[var(--mu)] leading-relaxed">{status.detail}</p>}
            {status.level === 'threat' && (
              <p className="mt-1 text-sm text-[var(--mu)]">
                {securityOpen} security {securityOpen === 1 ? 'alert' : 'alerts'} open.
              </p>
            )}
          </div>
          {(myAdvisories.length > 0 || liveThreats.length > 0 || serious.length > 0) && (
            <button type="button" onClick={() => onNavigate(myAdvisories.length > 0 || liveThreats.length > 0 ? 'alerts' : 'security')} className="btn-pill btn-main self-center">
              See what to do <ArrowRight className="w-4 h-4" />
            </button>
          )}
        </div>
      </section>

      {/* Live vitals, coloured against the same thresholds the monitor alerts on. */}
      <section aria-label="Live vitals">
        <div className="grid grid-cols-2 md:grid-cols-3 xl:grid-cols-6 gap-3">
          {VITALS.map((v) => {
            // Windows exposes no CPU temperature without admin rights; the NVIDIA GPU sensor is the reading we do get.
            const gpuTemp = v.key === 'sys.temp_max_c' && typeof m[v.key] !== 'number' && typeof m['gpu.temp_c'] === 'number';
            const key = gpuTemp ? 'gpu.temp_c' : v.key;
            const raw = m[key];
            const value = typeof raw === 'number' ? raw : null;
            const gpuNote = [typeof m['gpu.util_pct'] === 'number' ? `load ${Math.round(m['gpu.util_pct'] as number)}%` : '', typeof m['gpu.power_w'] === 'number' ? `${Math.round(m['gpu.power_w'] as number)} W` : '', typeof m['gpu.fan_pct'] === 'number' ? `fan ${Math.round(m['gpu.fan_pct'] as number)}%` : ''].filter(Boolean).join(' · ');
            const note = gpuTemp ? `Graphics card${gpuNote ? ` · ${gpuNote}` : ''}` : v.key === 'sys.battery_percent' && value !== null ? (plugged === 1 ? 'Charging / plugged in' : plugged === 0 ? 'On battery' : undefined) : undefined;
            return <VitalTile key={v.key} label={gpuTemp ? 'GPU temperature' : v.label} unit={v.unit} value={value} rule={rules.get(key)} note={note} reading={latestTelemetry ? 'ok' : loading ? 'loading' : 'missing'} />;
          })}
        </div>
        {(rx !== undefined || tx !== undefined) && (
          <p className="mt-3 text-sm text-[var(--mu)] tabular-nums">
            Network: ↓ {formatByteRate(rx)} · ↑ {formatByteRate(tx)}
          </p>
        )}
      </section>

      {/* What the person is doing right now: the usual explanation for a spike. Needs their consent. */}
      {activity && (
        <section aria-label="What you are doing" aria-live="polite" className="rounded-[20px] border border-[var(--ln)] bg-[color-mix(in_srgb,var(--bg)_72%,transparent)] backdrop-blur-xl p-5">
          {!activity.consent.accepted ? (
            <div className="flex flex-wrap items-center gap-4">
              <div className="flex-none w-11 h-11 rounded-2xl flex items-center justify-center" style={{ background: 'color-mix(in srgb, var(--vio) 16%, transparent)', color: 'var(--vio)' }}>
                <Eye className="w-5 h-5" />
              </div>
              <div className="flex-1 min-w-[240px]">
                <h2 className="text-base font-semibold sora text-[var(--tx)]">Not looking at what is running</h2>
                <p className="mt-0.5 text-sm text-[var(--mu)] leading-relaxed max-w-[62ch]">
                  {activity.consent.needs_update
                    ? 'The privacy notice changed, so activity awareness is paused until you review it.'
                    : 'Turn on activity awareness to see whether a spike came from gaming, many browser tabs, video, coding and so on. It stays off until you allow it.'}
                </p>
              </div>
              <button type="button" onClick={() => onNavigate('activity')} className="btn-pill btn-main">
                Review and decide <ArrowRight className="w-4 h-4" />
              </button>
            </div>
          ) : !activity.activity ? (
            <div className="flex flex-wrap items-center gap-4 text-sm text-[var(--mu)]">
              <Eye className="w-5 h-5 flex-none" />
              <span className="flex-1 min-w-[240px]">Activity awareness is on, but there is no recent reading from the laptop.</span>
              <button type="button" onClick={() => onNavigate('activity')} className="text-[var(--tx)] cursor-pointer bg-transparent border-none p-0 text-sm">Set up →</button>
            </div>
          ) : (
            <div className="flex flex-wrap items-start gap-4">
              <ActivityMark kind={activity.activity.activity} size={48} />
              <div className="flex-1 min-w-[220px]">
                <div className="text-xs font-semibold uppercase tracking-wider text-[var(--mu)]">What you are doing</div>
                <h2 className="mt-0.5 text-xl font-semibold sora text-[var(--tx)]">{activity.activity.label}</h2>
                <p className="mt-0.5 text-sm text-[var(--mu)]">
                  {activity.foreground ? `Using ${activity.foreground} · ` : ''}reading {agoText(activity.ts)}
                </p>
              </div>
              <div className="flex-1 min-w-[260px]">
                <AppBars rows={[...(activity.apps ?? [])].sort((a, b) => b.mem_mb - a.mem_mb)} metric="mem" limit={3} totalMb={activity.mem_total_mb} />
              </div>
              <button type="button" onClick={() => onNavigate('activity')} className="text-sm text-[var(--mu)] hover:text-[var(--tx)] cursor-pointer bg-transparent border-none p-0">
                Details →
              </button>
            </div>
          )}
        </section>
      )}

      {/* Security monitoring: looks for harm that does not make the laptop slow. Needs its own consent. */}
      {security && (
        <section aria-label="Security" aria-live="polite" className="rounded-[20px] border border-[var(--ln)] bg-[color-mix(in_srgb,var(--bg)_72%,transparent)] backdrop-blur-xl p-5">
          {!security.consent.accepted ? (
            <div className="flex flex-wrap items-center gap-4">
              <div className="flex-none w-11 h-11 rounded-2xl flex items-center justify-center" style={{ background: 'color-mix(in srgb, var(--rest) 14%, transparent)', color: 'var(--rest)' }}>
                <ShieldCheck className="w-5 h-5" />
              </div>
              <div className="flex-1 min-w-[240px]">
                <h2 className="text-base font-semibold sora text-[var(--tx)]">Security monitoring is off</h2>
                <p className="mt-0.5 text-sm text-[var(--mu)] leading-relaxed max-w-[62ch]">
                  {security.consent.needs_update
                    ? 'The privacy notice changed, so security monitoring is paused until you review it.'
                    : 'Malware, a switched-off firewall or something new starting with Windows would not show up as a spike. Turn this on to watch for them. It stays off until you allow it.'}
                </p>
              </div>
              <button type="button" onClick={() => onNavigate('security')} className="btn-pill btn-main">
                Review and decide <ArrowRight className="w-4 h-4" />
              </button>
            </div>
          ) : !security.last_seen || security.stale ? (
            <div className="flex flex-wrap items-center gap-4 text-sm text-[var(--mu)]">
              <ShieldCheck className="w-5 h-5 flex-none" style={{ color: 'var(--amb)' }} />
              <span className="flex-1 min-w-[240px]">
                {security.last_seen ? `Security monitoring is on, but the laptop has not reported for ${durText(security.last_seen)}.` : 'Security monitoring is on, waiting for the first check from the laptop.'}
              </span>
              <button type="button" onClick={() => onNavigate('security')} className="text-[var(--tx)] cursor-pointer bg-transparent border-none p-0 text-sm">Set up →</button>
            </div>
          ) : (
            <div className="flex flex-wrap items-center gap-4">
              <div className="flex-none w-11 h-11 rounded-2xl flex items-center justify-center" style={{ background: `color-mix(in srgb, ${LEVEL_TEXT[security.level].color} 16%, transparent)`, color: LEVEL_TEXT[security.level].color }}>
                <ShieldCheck className="w-5 h-5" />
              </div>
              <div className="flex-1 min-w-[220px]">
                <div className="text-xs font-semibold uppercase tracking-wider text-[var(--mu)]">Security</div>
                <h2 className="mt-0.5 text-xl font-semibold sora text-[var(--tx)]">{LEVEL_TEXT[security.level].headline}</h2>
                <p className="mt-0.5 text-sm text-[var(--mu)] tabular-nums">
                  {security.counts.open === 0 ? 'Nothing open' : `${security.counts.open} open ${security.counts.open === 1 ? 'finding' : 'findings'}`} · score {security.score} · checked {agoText(security.last_seen)}
                </p>
              </div>
              <button type="button" onClick={() => onNavigate('security')} className="text-sm text-[var(--mu)] hover:text-[var(--tx)] cursor-pointer bg-transparent border-none p-0">
                Details →
              </button>
            </div>
          )}
        </section>
      )}

      <div className="grid gap-6 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        <section aria-label="Needs attention" className="space-y-4">
          <div className="flex items-baseline justify-between">
            <h2 className="text-lg font-semibold sora text-[var(--tx)]">Needs attention</h2>
            <button type="button" onClick={() => onNavigate('alerts')} className="text-sm text-[var(--mu)] hover:text-[var(--tx)] cursor-pointer bg-transparent border-none">
              All alerts →
            </button>
          </div>
          {myAdvisories.length === 0 ? (
            <div className="rounded-[20px] border border-[var(--ln)] bg-[color-mix(in_srgb,var(--bg)_72%,transparent)] p-6 text-[15px] text-[var(--mu)] leading-relaxed">
              {status.level === 'blind'
                ? 'Nothing can be reported while the monitor is off.'
                : 'Nothing right now. If a reading stays past its limit, or jumps far above what is normal for this laptop, it will show up here with steps to fix it.'}
            </div>
          ) : (
            myAdvisories.slice(0, 3).map((a) => <AdvisoryCard key={a.id} a={a} compact />)
          )}
          {elsewhere > 0 && (
            <button type="button" onClick={() => onNavigate('alerts')} className="text-sm text-[var(--amb)] cursor-pointer bg-transparent border-none p-0 text-left">
              {elsewhere} more {elsewhere === 1 ? 'alert' : 'alerts'} on your other devices →
            </button>
          )}
        </section>

        <aside className="space-y-6">
          <section aria-label="Last hour" className="rounded-[20px] border border-[var(--ln)] bg-[color-mix(in_srgb,var(--bg)_72%,transparent)] backdrop-blur-xl p-5 space-y-5">
            <h2 className="text-lg font-semibold sora text-[var(--tx)]">Last hour</h2>
            <Sparkline label="Memory" values={trend?.mem ?? []} warn={rules.get('mem.percent')?.warn} crit={rules.get('mem.percent')?.crit} />
            <Sparkline label="CPU" values={trend?.cpu ?? []} warn={rules.get('cpu.percent_total')?.warn} crit={rules.get('cpu.percent_total')?.crit} />
          </section>

          <section aria-label="What is being watched" className="rounded-[20px] border border-[var(--ln)] bg-[color-mix(in_srgb,var(--bg)_72%,transparent)] backdrop-blur-xl p-5">
            <h2 className="text-lg font-semibold sora text-[var(--tx)] mb-3">What is being watched</h2>
            <dl className="space-y-3 text-sm">
              <div className="flex justify-between gap-4">
                <dt className="text-[var(--mu)]">Monitor</dt>
                <dd className="text-right text-[var(--tx)]">
                  {!monitorStatus ? 'Unavailable' : monitorStatus.running ? `Running · checked ${agoText(monitorStatus.last_tick)}` : monitorStatus.last_tick ? `Stopped · last ran ${agoText(monitorStatus.last_tick)}` : 'Never started'}
                </dd>
              </div>
              <div className="flex justify-between gap-4">
                <dt className="text-[var(--mu)]">Samples stored</dt>
                <dd className="text-right text-[var(--tx)] tabular-nums">
                  {activeDevice ? `${activeDevice.samples.toLocaleString()}${activeDevice.first_sample ? ` since ${new Date(parseUtcTimestamp(activeDevice.first_sample)).toLocaleDateString()}` : ''}` : '—'}
                </dd>
              </div>
              <div className="flex justify-between gap-4">
                <dt className="text-[var(--mu)]">Spike detector</dt>
                <dd className="text-right text-[var(--tx)]">
                  {!monitorStatus ? '—' : monitorStatus.running ? `Watching${spikeOpen ? ` · ${spikeOpen} open` : ''}` : 'Stopped with the monitor'}
                </dd>
              </div>
              <div className="flex justify-between gap-4">
                <dt className="text-[var(--mu)]">Daily-pattern model</dt>
                <dd className="text-right text-[var(--tx)]">
                  {pipe ? (pipe.has_usable_scores ? `Ready${pipe.generated_at ? ` · scored ${agoText(pipe.generated_at)}` : ''}` : 'Still learning') : '—'}
                </dd>
              </div>
            </dl>
            <button type="button" onClick={() => onNavigate('analytics')} className="mt-3 text-sm text-[var(--mu)] hover:text-[var(--tx)] cursor-pointer bg-transparent border-none p-0">
              Anomaly analytics →
            </button>
          </section>
        </aside>
      </div>
    </div>
  );
};
