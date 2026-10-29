import type { ActivityRun } from '../types/api';
import { parseUtcTimestamp } from '../services/api';

/** Colour per activity on the timeline band. Fixed hues so the same activity always looks the same. */
export const ACTIVITY_COLOR: Record<string, string> = {
  gaming: '#8b7cff',
  launcher: '#a78bfa',
  video_call: '#fb923c',
  media: '#f472b6',
  browser: '#38bdf8',
  coding: '#34d399',
  creative: '#e879f9',
  office: '#facc15',
  chat: '#94a3b8',
  vm: '#2dd4bf',
  away: '#475569',
  light: '#64748b',
};

export const activityColor = (kind: string): string => ACTIVITY_COLOR[kind] ?? '#64748b';

/** "You were ..." — matches the wording of the alert text the server composes. */
export const ACTIVITY_DOING: Record<string, string> = {
  gaming: 'gaming',
  launcher: 'running a game launcher',
  video_call: 'on a video call',
  media: 'watching or listening to something',
  browser: 'browsing the web',
  coding: 'coding',
  creative: 'doing creative work',
  office: 'working in Office apps',
  chat: 'chatting',
  vm: 'running virtual machines or Docker',
  away: 'away from the keyboard',
  light: 'doing light work',
};

export const KIND_LABEL: Record<string, string> = {
  gaming: 'Gaming',
  launcher: 'Game launcher',
  video_call: 'Video call',
  media: 'Video or music',
  browser: 'Web browsing',
  coding: 'Coding',
  creative: 'Creative work',
  office: 'Office work',
  chat: 'Chat',
  vm: 'Virtual machines / Docker',
  system: 'Windows',
  security: 'Security scan',
  sync: 'Cloud sync',
  interpreter: 'Scripts and shells',
  unknown: 'Unrecognised',
  other: 'Everything else',
  away: 'Away',
  light: 'Light use',
};

export function formatMb(mb: number): string {
  return mb >= 1024 ? `${(mb / 1024).toFixed(1)} GB` : `${Math.round(mb)} MB`;
}

/** Total time per activity across a set of runs (each sample stands for one sampling step, 15 s unless told otherwise, so a one-sample run isn't zero). */
export function activityTotals(runs: ActivityRun[], stepMs = 15_000): { activity: string; label: string; ms: number }[] {
  const totals = new Map<string, { label: string; ms: number }>();
  for (const r of runs) {
    const ms = Math.max(stepMs, parseUtcTimestamp(r.end) - parseUtcTimestamp(r.start) + stepMs);
    const cur = totals.get(r.activity) ?? { label: r.label, ms: 0 };
    cur.ms += ms;
    totals.set(r.activity, cur);
  }
  return [...totals.entries()].map(([activity, v]) => ({ activity, ...v })).sort((a, b) => b.ms - a.ms);
}
