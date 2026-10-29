import React from 'react';
import { ArrowRight, Box, Eye, Gauge, ShieldCheck, Siren } from 'lucide-react';
import { useTelemetry } from '../../hooks/useTelemetry';
import { parseUtcTimestamp } from '../../services/api';
import { LoadingState } from '../common/LoadingState';
import { agoText, durText, overallStatus, recentThreats, seriousFindings, vitalState, type VitalState } from '../../utils/status';
import { formatByteRate } from '../../utils/formatters';
import { LEVEL_TEXT } from '../../utils/security';
import type { DashboardView } from '../../types/telemetry';
import type { MonitorRule } from '../../types/api';

const card = 'rounded-[20px] border border-[var(--ln)] bg-[color-mix(in_srgb,var(--bg)_72%,transparent)] backdrop-blur-xl';
const COLOR: Record<VitalState, string> = { ok: 'var(--sig)', warn: 'var(--amb)', crit: 'var(--rest)', na: 'var(--mu)' };

interface Props {
  onNavigate: (view: DashboardView) => void;
}

const Vital: React.FC<{ label: string; value: number | null; unit: string; rule?: MonitorRule; note?: string; max?: number }> = ({ label, value, unit, rule, note, max = 100 }) => {
  const state: VitalState = value === null ? 'na' : rule ? vitalState(value, rule.warn, rule.crit, rule.below) : 'ok';
  return (
    <div className="min-w-0 py-4 sm:px-5 border-t sm:border-t-0 sm:border-l border-[var(--ln)] first:border-t-0 sm:first:border-l-0 sm:first:pl-0">
      <div className="text-sm text-[var(--mu)]">{label}</div>
      <div className="mt-1 flex flex-wrap items-baseline gap-x-1.5">
        <span className="text-[clamp(30px,2.9vw,42px)] font-light sora tabular-nums leading-none text-[var(--tx)]">{value === null ? '—' : Math.round(value).toLocaleString()}</span>
        {value !== null && <span className="text-base text-[var(--mu)]">{unit}</span>}
      </div>
      <div className="mt-3 h-1 rounded-full bg-[var(--ln)] overflow-hidden" aria-hidden="true">
        <div className="h-full rounded-full" style={{ width: `${value === null ? 0 : Math.min(100, (value / max) * 100)}%`, background: COLOR[state] }} />
      </div>
      <div className="mt-2 text-xs text-[var(--mu)] min-h-4">{note ?? (value === null ? 'Not reported' : rule ? `Alerts at ${rule.below ? '≤' : '≥'}${rule.warn}${rule.unit}` : '')}</div>
    </div>
  );
};

export const CommandCenter: React.FC<Props> = ({ onNavigate }) => {
  const { devices, selectedDevice, latestTelemetry, advisories, threats, monitorStatus, activity, security, loading, lastRefreshed } = useTelemetry();
  const device = devices.find((d) => d.device_id === selectedDevice) || devices[0];

  if (!device && (loading || lastRefreshed === null)) return <LoadingState message="Connecting to the telemetry server…" rows={4} />;

  const id = device?.device_id;
  const mine = advisories.filter((a) => a.device_id === id);
  const myThreats = threats.filter((t) => t.device_id === id);
  const status = overallStatus({ advisories: mine, threats: myThreats, monitor: monitorStatus, latest: latestTelemetry, hasDevice: !!device, security });
  const m = latestTelemetry?.metrics ?? {};
  const num = (k: string) => (typeof m[k] === 'number' ? (m[k] as number) : null);
  const rules = new Map((monitorStatus?.rules ?? []).map((r) => [r.key, r]));
  const age = latestTelemetry?.age_seconds ?? null;
  const sampleS = Math.round(latestTelemetry?.interval_s || 15);
  const freshS = Math.max(120, sampleS * 8); // the agent uploads every 4 samples; allow twice that before calling it late
  const checking = !!device && !latestTelemetry && (loading || lastRefreshed === null);
  const online = latestTelemetry?.status === 'online';
  const serious = seriousFindings(security).length;
  const openAlerts = mine.length + recentThreats(myThreats).length + serious;

  const cpuTemp = num('sys.temp_max_c');
  const gpuTemp = num('gpu.temp_c');
  const rx = latestTelemetry?.rates['net.bytes_recv_rate'];
  const tx = latestTelemetry?.rates['net.bytes_sent_rate'];
  const net = rx === undefined && tx === undefined ? null : ((rx ?? 0) + (tx ?? 0)) / 1024;
  const cores = num('cpu.count_logical') ?? (typeof device?.info?.cpu_count === 'number' ? device.info.cpu_count : null);

  // The path a reading takes, so a break is visible where it happens.
  const steps = [
    { label: 'Agent on laptop', ok: !!latestTelemetry && age !== null && age < freshS, detail: latestTelemetry ? `Sampling every ${sampleS} s` : checking ? 'Checking…' : 'No sample yet' },
    { label: 'Received by server', ok: !!device?.last_seen && Date.now() - parseUtcTimestamp(device.last_seen) < freshS * 1000, detail: device?.last_seen ? `Last upload ${agoText(device.last_seen)}` : 'Nothing received' },
    { label: 'Checked by monitor', ok: !!monitorStatus?.running, detail: !monitorStatus ? 'Unavailable' : monitorStatus.running ? `Checked ${agoText(monitorStatus.last_tick)}` : 'Not running' },
    { label: 'Saved to history', ok: (device?.samples ?? 0) > 0, detail: device ? `${device.samples.toLocaleString()} samples` : '—' },
  ];
  const broken = checking ? -1 : steps.findIndex((s) => !s.ok);
  const flowTitle = checking ? 'Checking the data path…' : broken === -1 ? 'Everything is flowing' : broken === 0 || broken === 1 ? 'Data stopped at the laptop' : broken === 2 ? 'Readings arrive, but nobody is checking them' : 'Nothing saved yet';

  const guards = [
    { id: 'alerts' as const, Icon: Siren, title: 'Resource alerts', on: !!monitorStatus?.running, state: !monitorStatus ? 'Unavailable' : !monitorStatus.running ? 'Monitor stopped' : openAlerts ? `${openAlerts} open` : 'Nothing open' },
    { id: 'activity' as const, Icon: Eye, title: 'Activity', on: !!activity?.consent.accepted, state: !activity ? 'Unavailable' : !activity.consent.accepted ? 'Off · needs your OK' : activity.activity ? activity.activity.label : 'On · waiting for a reading' },
    { id: 'security' as const, Icon: ShieldCheck, title: 'Security', on: !!security?.consent.accepted, state: !security ? 'Unavailable' : !security.consent.accepted ? 'Off · needs your OK' : !security.last_seen ? 'On · waiting for the first check' : `${LEVEL_TEXT[security.level].headline} · score ${security.score}` },
    { id: 'analytics' as const, Icon: Gauge, title: 'Spike detector', on: !!monitorStatus?.running, state: !monitorStatus ? 'Unavailable' : !monitorStatus.running ? 'Monitor stopped' : mine.some((a) => a.spike) ? `${mine.filter((a) => a.spike).length} spike alert${mine.filter((a) => a.spike).length === 1 ? '' : 's'} open` : 'Watching · nothing unusual' },
  ];

  const links: { id: DashboardView; title: string; text: string }[] = [
    { id: 'overview', title: 'Overview', text: 'Is the laptop OK, and what to do if not.' },
    { id: 'alerts', title: 'Alerts', text: 'Every warning with its cause and the steps to fix it.' },
    { id: 'device_explorer', title: 'Device explorer', text: 'Turn the 3D model and inspect each part.' },
    { id: 'metrics', title: 'Metrics explorer', text: 'Chart any reading over time.' },
    { id: 'timeline', title: 'Timeline', text: 'What happened, in order.' },
    { id: 'analytics', title: 'Anomaly analytics', text: 'How spikes are judged, and the daily-pattern model.' },
  ];

  return (
    <div className="mx-auto w-full max-w-[1200px] px-[clamp(16px,3vw,40px)] pb-20 space-y-14">
      {/* Hero */}
      <section aria-live="polite" className="pt-6 sm:pt-14 max-sm:mt-4 max-sm:p-4 max-sm:rounded-3xl max-sm:bg-[color-mix(in_srgb,var(--bg)_70%,transparent)] max-sm:backdrop-blur-sm">
        <div className="inline-flex items-center gap-2 text-sm text-[var(--tx)]">
          <span className="w-2.5 h-2.5 rounded-full" style={{ background: online ? 'var(--sig)' : 'var(--rest)', boxShadow: `0 0 10px ${online ? 'var(--sig)' : 'var(--rest)'}` }} aria-hidden="true" />
          {!device ? 'No device yet' : online ? `Online · last sample ${agoText(latestTelemetry?.ts)}` : `Offline for ${durText(device.last_seen ?? latestTelemetry?.ts)}`}
        </div>
        <h1 className="mt-4 text-[clamp(44px,8vw,96px)] leading-[0.95] font-light tracking-[-0.03em] sora text-[var(--tx)] break-words">{id ?? 'Habitus'}</h1>
        <p className="mt-5 text-[clamp(17px,1.6vw,21px)] text-[var(--tx)] max-w-[40ch]">{status.headline}</p>
        {status.detail && <p className="mt-1 text-[15px] text-[var(--mu)] max-w-[60ch] leading-relaxed">{status.detail}</p>}
        <div className="mt-7 flex flex-wrap gap-3">
          {openAlerts > 0 ? (
            <button type="button" onClick={() => onNavigate(mine.length || recentThreats(myThreats).length ? 'alerts' : 'security')} className="btn-pill btn-main">
              See what to do <ArrowRight className="w-4 h-4" />
            </button>
          ) : (
            <button type="button" onClick={() => onNavigate('overview')} className="btn-pill btn-main">
              Open overview <ArrowRight className="w-4 h-4" />
            </button>
          )}
          <button type="button" onClick={() => onNavigate('device_explorer')} className="btn-pill">
            <Box className="w-4 h-4" /> 3D explorer
          </button>
        </div>
      </section>

      {/* Host vitals */}
      <section aria-label="Host vitals">
        <h2 className="text-[clamp(28px,3.4vw,40px)] font-light sora text-[var(--tx)]">Host vitals</h2>
        <p className="mt-1 text-sm text-[var(--mu)]">
          {latestTelemetry ? `Last recorded at ${new Date(parseUtcTimestamp(latestTelemetry.ts)).toLocaleTimeString()}.` : 'Waiting for the first reading.'}
          {device?.info?.os ? ` A ${String(device.info.os)} laptop${cores ? ` with ${cores} logical cores` : ''}.` : ''}
        </p>
        <div className={`${card} mt-5 px-5 grid grid-cols-1 sm:grid-cols-3 lg:grid-cols-5`}>
          <Vital label="Processor" value={num('cpu.percent_total')} unit="%" rule={rules.get('cpu.percent_total')} />
          <Vital label="Memory" value={num('mem.percent')} unit="%" rule={rules.get('mem.percent')} />
          <Vital
            label={cpuTemp !== null ? 'CPU temperature' : 'GPU temperature'}
            value={cpuTemp ?? gpuTemp}
            unit="°C"
            max={105}
            rule={rules.get(cpuTemp !== null ? 'sys.temp_max_c' : 'gpu.temp_c')}
            note={cpuTemp === null && gpuTemp === null ? 'Needs the sensor helper' : cpuTemp !== null && gpuTemp !== null ? `GPU ${Math.round(gpuTemp)}°C` : undefined}
          />
          <Vital label="Network" value={net} unit="KB/s" max={2048} note={net === null ? undefined : `↓ ${formatByteRate(rx)} · ↑ ${formatByteRate(tx)}`} />
          <Vital label="Main disk" value={num('disk.usage_percent_max')} unit="%" rule={rules.get('disk.usage_percent_max')} />
        </div>
      </section>

      {/* What is watching */}
      <section aria-label="Protection">
        <h2 className="text-[clamp(28px,3.4vw,40px)] font-light sora text-[var(--tx)]">On watch</h2>
        <ul className="mt-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {guards.map(({ id: gid, Icon, title, on, state }) => (
            <li key={gid}>
              <button type="button" onClick={() => onNavigate(gid)} className={`${card} w-full h-full p-5 text-left cursor-pointer hover:-translate-y-0.5 transition-transform`}>
                <div className="flex items-center justify-between">
                  <Icon className="w-5 h-5" style={{ color: on ? 'var(--sig)' : 'var(--mu)' }} />
                  <span className="text-xs font-semibold uppercase tracking-wider" style={{ color: on ? 'var(--sig)' : 'var(--mu)' }}>{on ? 'On' : 'Off'}</span>
                </div>
                <div className="mt-4 text-base font-semibold sora text-[var(--tx)]">{title}</div>
                <div className="mt-1 text-sm text-[var(--mu)]">{state.charAt(0).toUpperCase() + state.slice(1)}</div>
              </button>
            </li>
          ))}
        </ul>
      </section>

      {/* Data path */}
      <section aria-label="Data path">
        <h2 className="text-[clamp(28px,3.4vw,40px)] font-light sora text-[var(--tx)]">{flowTitle}</h2>
        <p className="mt-1 text-sm text-[var(--mu)]">{`Readings are taken every ${sampleS} s and uploaded in small batches, about every ${sampleS * 4} s. This shows where they get to.`}</p>
        <ol className="mt-6 grid gap-6 sm:grid-cols-4">
          {steps.map((s, i) => {
            const bad = broken !== -1 && i >= broken;
            const color = checking ? 'var(--mu)' : bad ? (i === broken ? 'var(--rest)' : 'var(--mu)') : 'var(--sig)';
            return (
              <li key={s.label} className="relative">
                <div className="flex items-center gap-2" aria-hidden="true">
                  <span className="w-3.5 h-3.5 rounded-full border-2 flex-none" style={{ borderColor: color, background: i === broken ? 'color-mix(in srgb, var(--rest) 25%, transparent)' : 'transparent' }} />
                  {i < steps.length - 1 && <span className="hidden sm:block flex-1 border-t border-dashed border-[var(--ln)]" />}
                </div>
                <div className="mt-3 text-base text-[var(--tx)]">{s.label}</div>
                <div className="text-sm" style={{ color: i === broken ? 'var(--rest)' : 'var(--mu)' }}>{s.detail}</div>
              </li>
            );
          })}
        </ol>
      </section>

      {/* Keep digging */}
      <section aria-label="Keep digging">
        <h2 className="text-[clamp(28px,3.4vw,40px)] font-light sora text-[var(--tx)]">Keep digging</h2>
        <ul className="mt-5 grid sm:grid-cols-2 gap-x-10">
          {links.map((l) => (
            <li key={l.id} className="border-t border-[var(--ln)]">
              <button type="button" onClick={() => onNavigate(l.id)} className="w-full py-4 text-left bg-transparent border-none cursor-pointer group">
                <span className="block text-lg text-[var(--tx)] group-hover:underline underline-offset-4">{l.title}</span>
                <span className="block text-sm text-[var(--mu)]">{l.text}</span>
              </button>
            </li>
          ))}
        </ul>
      </section>
    </div>
  );
};
