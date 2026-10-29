import type { Advisory, MonitorStatus, ThreatAlert, LatestTelemetryResponse, SecurityOverview, SecurityFinding } from '../types/api';
import { parseUtcTimestamp } from '../services/api';
import { formatHumanDuration } from './formatters';

export function agoText(iso: string | null | undefined, nowMs = Date.now()): string {
  const t = parseUtcTimestamp(iso);
  if (Number.isNaN(t)) return 'unknown';
  const d = nowMs - t;
  return d < 5000 ? 'just now' : `${formatHumanDuration(d)} ago`;
}

export function durText(iso: string | null | undefined, nowMs = Date.now()): string {
  const t = parseUtcTimestamp(iso);
  return Number.isNaN(t) ? 'unknown' : formatHumanDuration(Math.max(0, nowMs - t));
}

export const VERDICT_TEXT: Record<string, string> = {
  unexplained_threat: 'Unexplained high usage with outside network activity',
  unexplained_no_network: 'Unexplained high usage (no network link found)',
  network_suspicious: 'Suspicious network connection',
};

export type OverallLevel = 'threat' | 'critical' | 'warning' | 'offline' | 'blind' | 'ok';

export interface OverallStatus {
  level: OverallLevel;
  headline: string;
  detail: string;
}

/** Security alerts older than this are history, not "now". */
export const THREAT_WINDOW_MS = 24 * 3600 * 1000;

export function recentThreats(threats: ThreatAlert[], nowMs = Date.now()): ThreatAlert[] {
  return threats.filter((t) => {
    const seen = parseUtcTimestamp(t.last_seen);
    return (t.severity === 'high' || t.severity === 'medium') && nowMs - seen < THREAT_WINDOW_MS;
  });
}

/** Open high/critical security findings, counted only while the person has security monitoring on. */
export function seriousFindings(security: SecurityOverview | null | undefined): SecurityFinding[] {
  if (!security?.monitoring) return [];
  return security.findings.filter((f) => f.status === 'open' && (f.severity === 'high' || f.severity === 'critical'));
}

/** One sentence that answers "is my laptop OK right now?" — worst thing first. */
export function overallStatus(input: {
  advisories: Advisory[];
  threats: ThreatAlert[];
  monitor: MonitorStatus | null;
  latest: LatestTelemetryResponse | null;
  hasDevice: boolean;
  security?: SecurityOverview | null;
}): OverallStatus {
  const { advisories, threats, monitor, latest, hasDevice, security } = input;
  const live = recentThreats(threats);
  const threatAdvisory = advisories.find((a) => a.cause === 'threat');
  if (live.length > 0 || threatAdvisory) {
    return {
      level: 'threat',
      headline: 'Possible security threat',
      detail: threatAdvisory?.summary || 'Activity on this laptop is not explained by you, your apps or Windows. Open Alerts for what to do.',
    };
  }
  const serious = seriousFindings(security);
  if (serious.length > 0) {
    return {
      level: 'threat',
      headline: serious.length === 1 ? serious[0].title : `${serious.length} security findings need attention`,
      detail: serious.length === 1 ? serious[0].summary : 'Open Security for what each one is and what to do about it.',
    };
  }
  const crit = advisories.find((a) => a.level === 'crit');
  if (crit) return { level: 'critical', headline: crit.title ?? 'Critical resource alert', detail: crit.summary ?? '' };
  const warn = advisories[0];
  if (warn) return { level: 'warning', headline: warn.title ?? 'Resource warning', detail: warn.summary ?? '' };
  if (!hasDevice) {
    return { level: 'offline', headline: 'No device reporting', detail: 'Open Account, create a device key, then start the agent on your laptop with that key.' };
  }
  if (!latest || latest.status === 'offline' || latest.status === 'unknown') {
    return {
      level: 'offline',
      headline: 'No recent data from this laptop',
      detail: 'The agent has stopped sending samples, so nothing can be checked right now.',
    };
  }
  if (!monitor) {
    return {
      level: 'blind',
      headline: 'Alerts are unavailable',
      detail: 'The server does not expose the alerts API yet. Restart the server so it loads the live monitor.',
    };
  }
  if (!monitor.running) {
    return {
      level: 'blind',
      headline: 'Monitor is not running — no alerts will fire',
      detail: 'Start it with: python -m telemetry.monitor',
    };
  }
  return { level: 'ok', headline: 'All clear', detail: 'Memory, CPU, disk and battery are within safe limits.' };
}

export type VitalState = 'ok' | 'warn' | 'crit' | 'na';

export function vitalState(value: number | null | undefined, warn: number, crit: number, below: boolean): VitalState {
  if (value === null || value === undefined || Number.isNaN(value)) return 'na';
  if (below) return value <= crit ? 'crit' : value <= warn ? 'warn' : 'ok';
  return value >= crit ? 'crit' : value >= warn ? 'warn' : 'ok';
}
