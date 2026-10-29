import React, { useCallback, useEffect, useRef, useState } from 'react';
import { useTelemetry } from '../../hooks/useTelemetry';
import { recentThreats } from '../../utils/status';

const PREF = 'chronos_alert_sound';

function savedOn(): boolean {
  try { return localStorage.getItem(PREF) === '1'; } catch { return false; }
}

function beep(ctx: AudioContext, urgent: boolean): void {
  const t0 = ctx.currentTime;
  (urgent ? [880, 660, 880] : [660]).forEach((freq, i) => {
    const o = ctx.createOscillator();
    const g = ctx.createGain();
    const t = t0 + i * 0.3;
    o.frequency.value = freq;
    o.connect(g);
    g.connect(ctx.destination);
    g.gain.setValueAtTime(0.0001, t);
    g.gain.exponentialRampToValueAtTime(0.25, t + 0.02);
    g.gain.exponentialRampToValueAtTime(0.0001, t + 0.25);
    o.start(t);
    o.stop(t + 0.28);
  });
}

/** Sound + desktop popup for each NEW alert, so nobody has to keep the dashboard in view. Opt-in (browsers need a click). */
export const AlertNotifier: React.FC = () => {
  const { advisories, threats, lastRefreshed } = useTelemetry();
  const [on, setOn] = useState(savedOn);
  const ctx = useRef<AudioContext | null>(null);
  const seen = useRef<Set<string> | null>(null);

  const audio = useCallback(() => {
    ctx.current ??= new AudioContext();
    void ctx.current.resume();
    return ctx.current;
  }, []);

  // After a reload the browser keeps audio locked until the first click anywhere on the page.
  useEffect(() => {
    if (!on) return;
    const unlock = () => { try { audio(); } catch { /* no audio support */ } };
    window.addEventListener('pointerdown', unlock, { once: true });
    return () => window.removeEventListener('pointerdown', unlock);
  }, [on, audio]);

  useEffect(() => {
    if (!lastRefreshed) return; // wait for the first load so existing alerts don't all ring at once
    const now = new Map<string, { title: string; body: string; urgent: boolean }>();
    for (const a of advisories) {
      now.set(`a${a.id}:${a.level}`, {
        title: `${a.level === 'crit' ? 'Critical' : 'Warning'}: ${a.title ?? a.metric}`,
        body: `${a.device_id}${a.summary ? ` — ${a.summary}` : ''}`,
        urgent: a.level === 'crit',
      });
    }
    for (const t of recentThreats(threats)) {
      now.set(`t${t.id}`, { title: 'Security alert', body: `${t.device_id} — ${t.verdict}`, urgent: t.severity === 'high' });
    }
    const prev = seen.current;
    seen.current = new Set([...(prev ?? []), ...now.keys()]); // ids are never reused, and a failed poll looks like "no alerts" - don't re-announce after reconnect
    if (!prev || !on) return;
    const fresh = [...now].filter(([k]) => !prev.has(k)).map(([, v]) => v);
    if (!fresh.length) return;
    try { beep(audio(), fresh.some((f) => f.urgent)); } catch { /* audio blocked until a click */ }
    if (typeof Notification !== 'undefined' && Notification.permission === 'granted') {
      const f = fresh[0];
      const n = new Notification(fresh.length > 1 ? `${fresh.length} new alerts` : f.title, { body: fresh.length > 1 ? f.title : f.body, tag: 'chronos-alert' });
      n.onclick = () => { window.focus(); window.location.hash = '/alerts'; n.close(); };
    }
  }, [advisories, threats, lastRefreshed, on, audio]);

  const toggle = () => {
    const next = !on;
    setOn(next);
    try { localStorage.setItem(PREF, next ? '1' : '0'); } catch { /* private mode */ }
    if (!next) return;
    try { beep(audio(), false); } catch { /* no audio support */ }
    if (typeof Notification !== 'undefined' && Notification.permission === 'default') void Notification.requestPermission();
  };

  return (
    <button
      type="button"
      onClick={toggle}
      aria-pressed={on}
      title={on ? 'Alert sound and popups are on (click to turn off)' : 'Turn on alert sound and desktop popups'}
      className="fixed bottom-4 right-4 z-50 px-3 py-2 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-[var(--tx)] text-[13px] backdrop-blur-[14px] cursor-pointer"
    >
      {on ? '🔔 Alerts: sound on' : '🔕 Alerts: sound off'}
    </button>
  );
};
