import React, { useCallback, useEffect, useRef, useState, Suspense, lazy } from 'react';
import { AuthProvider } from './context/AuthContext';
import { ThemeProvider } from './context/ThemeContext';
import { TelemetryProvider } from './context/TelemetryContext';
import { DashboardShell } from './components/layout/DashboardShell';
import { Overview } from './components/views/Overview';
import { AlertsView } from './components/views/AlertsView';
import { ActivityView } from './components/views/ActivityView';
import { SecurityView } from './components/views/SecurityView';
import { CommandCenter } from './components/views/CommandCenter';
import { LoadingState } from './components/common/LoadingState';
import { AlertNotifier } from './components/common/AlertNotifier';
import { useTelemetry } from './hooks/useTelemetry';
import { useAuth } from './hooks/useAuth';
import { recentThreats, seriousFindings } from './utils/status';
import { VIEW_IDS, type DashboardView } from './types/telemetry';

// Heavy views (charts, WebGL) load on demand so the landing page stays small.
const DeviceExplorer = lazy(() => import('./components/device/DeviceExplorer').then((m) => ({ default: m.DeviceExplorer })));
const TimelineView = lazy(() => import('./components/views/TimelineView').then((m) => ({ default: m.TimelineView })));
const EventsView = lazy(() => import('./components/views/EventsView').then((m) => ({ default: m.EventsView })));
const TelemetryExplorer = lazy(() => import('./components/views/TelemetryExplorer').then((m) => ({ default: m.TelemetryExplorer })));
const AnomalyAnalytics = lazy(() => import('./components/views/AnomalyAnalytics').then((m) => ({ default: m.AnomalyAnalytics })));
const SettingsView = lazy(() => import('./components/views/SettingsView').then((m) => ({ default: m.SettingsView })));
const LogsView = lazy(() => import('./components/views/LogsView').then((m) => ({ default: m.LogsView })));
const AuthView = lazy(() => import('./components/views/AuthView').then((m) => ({ default: m.AuthView })));
const AboutView = lazy(() => import('./components/views/AboutView').then((m) => ({ default: m.AboutView })));

function viewFromHash(): DashboardView {
  const id = window.location.hash.replace(/^#\/?/, '') as DashboardView;
  return VIEW_IDS.includes(id) ? id : 'command'; // the Command centre is the landing page
}

export const AppContent: React.FC = () => {
  // The view lives in the URL hash so Back/Forward work and an alert can link straight to #/alerts.
  const [currentView, setView] = useState<DashboardView>(viewFromHash);
  const { advisories, threats, security } = useTelemetry();

  useEffect(() => {
    const onHash = () => setView(viewFromHash());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const navigate = useCallback((view: DashboardView) => {
    window.location.hash = `/${view}`;
    setView(view);
    window.scrollTo({ top: 0 });
  }, []);

  // Signing in lands on the Command centre; a page reloaded with a saved key keeps its own address.
  const { isAuthenticated } = useAuth();
  const wasAuthed = useRef(isAuthenticated);
  useEffect(() => {
    if (isAuthenticated && !wasAuthed.current) navigate('command');
    wasAuthed.current = isAuthenticated;
  }, [isAuthenticated, navigate]);

  // Tab title shows the open-alert count so a background tab still gets noticed.
  const open = advisories.length + recentThreats(threats).length + seriousFindings(security).length;
  useEffect(() => {
    document.title = open > 0 ? `(${open}) Needs attention — Habitus` : 'Habitus — Live Laptop Monitor';
  }, [open]);

  return (
    <DashboardShell currentView={currentView} onSelectView={navigate}>
      {isAuthenticated && <AlertNotifier />}
      <Suspense fallback={<LoadingState rows={3} message="Loading view…" />}>
        {currentView === 'command' && <CommandCenter onNavigate={navigate} />}
        {currentView === 'overview' && <Overview onNavigate={navigate} />}
        {currentView === 'alerts' && <AlertsView />}
        {currentView === 'activity' && <ActivityView />}
        {currentView === 'security' && <SecurityView />}
        {currentView === 'device_explorer' && <DeviceExplorer onNavigate={navigate} />}
        {currentView === 'timeline' && <TimelineView />}
        {currentView === 'events' && <EventsView />}
        {currentView === 'metrics' && <TelemetryExplorer />}
        {currentView === 'analytics' && <AnomalyAnalytics />}
        {currentView === 'logs' && <LogsView />}
        {currentView === 'settings' && <SettingsView />}
        {currentView === 'auth' && <AuthView />}
        {currentView === 'about' && <AboutView />}
      </Suspense>
    </DashboardShell>
  );
};

export default function App() {
  return (
    <AuthProvider>
      <ThemeProvider>
        <TelemetryProvider>
          <AppContent />
        </TelemetryProvider>
      </ThemeProvider>
    </AuthProvider>
  );
}
