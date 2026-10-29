import React, { lazy, Suspense, useState } from 'react';
import { AppHeader } from './AppHeader';
import { ApiKeyModal } from '../common/ApiKeyModal';
import { isWebGLAvailable } from '../../utils/themeHelper';
import type { DashboardView } from '../../types/telemetry';

// Loaded on demand so three.js does not delay the first paint.
const GlobalDataTerrain = lazy(() =>
  import('../common/GlobalDataTerrain').then((m) => ({ default: m.GlobalDataTerrain })),
);

// Text- and chart-heavy pages dim the backdrop so numbers stay readable.
const DIMMED_VIEWS: DashboardView[] = ['metrics', 'analytics', 'alerts', 'activity', 'security', 'timeline', 'logs', 'settings', 'events', 'auth', 'about'];

interface DashboardShellProps {
  currentView: DashboardView;
  onSelectView: (view: DashboardView) => void;
  children: React.ReactNode;
}

export const DashboardShell: React.FC<DashboardShellProps> = ({ currentView, onSelectView, children }) => {
  const [webgl] = useState(isWebGLAvailable); // probing creates a canvas, so do it once
  return (
    <div className="relative min-h-screen w-full bg-[var(--bg)] text-[var(--tx)] selection:bg-[var(--vio)]/30 selection:text-[var(--tx)] transition-colors duration-400">
      {/* The animated data terrain and telemetry core. Its colour and motion follow whether the laptop is reporting. */}
      {currentView !== 'device_explorer' && webgl && (
        <Suspense fallback={null}>
          <GlobalDataTerrain dimmed={DIMMED_VIEWS.includes(currentView)} showCore />
        </Suspense>
      )}

      <AppHeader currentView={currentView} onSelectView={onSelectView} />

      <main className="relative z-10 w-full min-h-screen pt-[84px]">
        <div key={currentView} className="page-transition w-full">
          {children}
        </div>
      </main>

      <ApiKeyModal />
    </div>
  );
};
