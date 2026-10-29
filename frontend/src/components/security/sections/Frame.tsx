import React from 'react';
import { Clock, Lock, ShieldOff, TriangleAlert } from 'lucide-react';
import { LoadingState } from '../../common/LoadingState';
import { ErrorState } from '../../common/ErrorState';
import { card } from '../../views/ActivityView';
import type { ViewBase } from '../../../types/api';
import { agoText } from '../../../utils/status';
import type { Load } from '../useSecurityData';

export const H2: React.FC<{ children: React.ReactNode; hint?: string }> = ({ children, hint }) => (
  <div className="mb-3">
    <h2 className="text-lg font-semibold sora text-[var(--tx)]">{children}</h2>
    {hint && <p className="mt-0.5 text-sm text-[var(--mu)] max-w-[70ch]">{hint}</p>}
  </div>
);

export const Note: React.FC<{ tone?: 'info' | 'warn' | 'bad'; icon?: React.ReactNode; children: React.ReactNode; role?: 'status' | 'alert' }> = ({ tone = 'info', icon, children, role = 'status' }) => {
  const color = tone === 'bad' ? 'var(--rest)' : tone === 'warn' ? 'var(--amb)' : 'var(--mu)';
  return (
    <div role={role} className={`${card} p-4 text-sm text-[var(--tx)] leading-relaxed flex gap-3`} style={{ borderColor: `color-mix(in srgb, ${color} 40%, var(--ln))` }}>
      <span className="flex-none mt-0.5" style={{ color }} aria-hidden="true">{icon}</span>
      <div className="min-w-0">{children}</div>
    </div>
  );
};

/** Shown above every device view whose state is not "ok": so "nothing listed" can never be read as "nothing wrong". */
export const StateBanner: React.FC<{ v: ViewBase }> = ({ v }) => {
  if (v.state === 'ok') return null;
  if (v.state === 'stale') {
    return (
      <Note tone="warn" icon={<Clock className="w-4 h-4" />}>
        <strong>This is old data.</strong> {v.message}
      </Note>
    );
  }
  if (v.state === 'no_data') {
    return (
      <Note tone="warn" icon={<Clock className="w-4 h-4" />}>
        <strong>Nothing has been reported yet.</strong> {v.message} An empty section below means “not known”, not “all clear”.
      </Note>
    );
  }
  return (
    <Note tone="warn" icon={<ShieldOff className="w-4 h-4" />}>
      <strong>Monitoring is off for this device.</strong> {v.message} Nothing below is being checked. Turn it on from the Overview tab.
    </Note>
  );
};

interface FrameProps<T> {
  load: Load<T>;
  reload: () => void;
  label: string;
  /** Views that carry a `state` (device views) get the banner; config-like views do not. */
  children: (data: T) => React.ReactNode;
}

export function Frame<T>({ load, reload, label, children }: FrameProps<T>): React.ReactElement {
  if (load.status === 'loading') return <LoadingState message={`Loading ${label}…`} rows={3} />;
  if (load.status === 'forbidden') {
    return (
      <Note tone="bad" role="alert" icon={<Lock className="w-4 h-4" />}>
        <strong>Permission denied.</strong> {load.message}
      </Note>
    );
  }
  if (load.status === 'error') return <ErrorState title={`Could not load ${label}`} message={`${load.message} Nothing is being shown as healthy or as zero because the data did not arrive.`} onRetry={reload} />;
  const data = load.data;
  const base = (data && typeof data === 'object' && 'state' in (data as object) ? (data as unknown as ViewBase) : null);
  return (
    <div className="space-y-5">
      {load.refreshError && (
        <Note tone="warn" role="alert" icon={<TriangleAlert className="w-4 h-4" />}>
          <strong>Could not refresh.</strong> {load.refreshError} Showing what was loaded {agoText(new Date(load.fetchedAt).toISOString())}.
        </Note>
      )}
      {base && <StateBanner v={base} />}
      {children(data)}
    </div>
  );
}
