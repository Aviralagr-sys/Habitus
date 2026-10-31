import React, {
  useState,
  useEffect,
  useCallback,
  useRef,
  type ReactNode,
} from 'react';
import { parseUtcTimestamp, telemetryApi, UnauthorizedError } from '../services/api';
import { useAuth } from '../hooks/useAuth';
import { TelemetryContext } from './telemetryContextDef';
import type {
  DeviceInfo,
  MetricMeta,
  LatestTelemetryResponse,
  AnalyticsStatusResponse,
  EventRecord,
  Advisory,
  MonitorStatus,
  ThreatAlert,
  ActivityNow,
  SecurityOverview,
} from '../types/api';

/** The API lists devices alphabetically; a stray one-sample device must not become the default view. */
function pickDefaultDevice(list: DeviceInfo[]): string {
  const ts = (d: DeviceInfo) => {
    const t = parseUtcTimestamp(d.last_sample);
    return Number.isNaN(t) ? 0 : t;
  };
  return [...list].sort((a, b) => ts(b) - ts(a) || b.samples - a.samples)[0]?.device_id ?? '';
}

// Bookkeeping rows the server writes into the events table (pipeline runs, agent restarts); same list as server.py's is_system.
const SYSTEM_EVENT_NAMES = new Set(['agent_start', 'agent_stop', 'sleep_resume_gap', 'flush_failure', 'spool_backlog', 'pipeline_run']);
const isSystemEvent = (e: EventRecord) =>
  SYSTEM_EVENT_NAMES.has(e.name) || e.name.startsWith('agent_') || e.source === 'system' || e.category === 'system';

export const TelemetryProvider: React.FC<{ children: ReactNode }> = ({ children }) => {
  const { apiKey, isAuthenticated, openAuthModal } = useAuth();

  const [devices, setDevices] = useState<DeviceInfo[]>([]);
  const [selectedDevice, setSelectedDevice] = useState<string>('');
  const [catalog, setCatalog] = useState<MetricMeta[]>([]);
  const [latestTelemetry, setLatestTelemetry] = useState<LatestTelemetryResponse | null>(null);
  const [analyticsStatus, setAnalyticsStatus] = useState<AnalyticsStatusResponse | null>(null);
  const [events, setEvents] = useState<EventRecord[]>([]);
  const [advisories, setAdvisories] = useState<Advisory[]>([]);
  const [threats, setThreats] = useState<ThreatAlert[]>([]);
  const [monitorStatus, setMonitorStatus] = useState<MonitorStatus | null>(null);
  const [activity, setActivity] = useState<ActivityNow | null>(null);
  const [security, setSecurity] = useState<SecurityOverview | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [lastRefreshed, setLastRefreshed] = useState<Date | null>(null);
  const [autoRefresh, setAutoRefresh] = useState<boolean>(true);
  const [refreshInterval, setRefreshInterval] = useState<number>(15);

  const isMounted = useRef<boolean>(true);
  useEffect(() => {
    isMounted.current = true;
    return () => {
      isMounted.current = false;
    };
  }, []);

  const registerEvent = useCallback(
    async (eventData: {
      device_id: string;
      name: string;
      label: string;
      start_ts: string;
      end_ts: string;
      notes?: string;
      source?: string;
      category?: string;
      allow_overlap?: boolean;
    }): Promise<boolean> => {
      if (!apiKey) return false;

      // 1. Submit to backend API endpoint
      const res = await telemetryApi.addEvent(apiKey, eventData);

      // 2. Immediately update local state without waiting or requiring full page reload
      setEvents((prev) => {
        const nextId = res.id || (prev.length > 0 ? Math.max(...prev.map((e) => e.id)) + 1 : 1);
        const newRecord: EventRecord = {
          id: nextId,
          device_id: eventData.device_id,
          name: eventData.name,
          label: eventData.label,
          start_ts: eventData.start_ts,
          end_ts: eventData.end_ts,
          notes: eventData.notes || null,
          source: eventData.source || 'simulated',
          category: eventData.category || null,
        };
        return [newRecord, ...prev];
      });

      return true;
    },
    [apiKey]
  );

  const deleteEvent = useCallback(
    async (eventId: number): Promise<boolean> => {
      if (!apiKey) return false;
      try {
        await telemetryApi.deleteEvent(apiKey, eventId);
        setEvents((prev) => prev.filter((e) => e.id !== eventId));
        return true;
      } catch (err) {
        console.error('Failed to delete event:', err);
        return false;
      }
    },
    [apiKey]
  );

  const refresh = useCallback(async () => {
    if (!isAuthenticated || !apiKey) {
      return;
    }

    try {
      queueMicrotask(() => {
        if (isMounted.current) {
          setLoading(true);
          setError(null);
        }
      });

      // 1. Fetch devices list
      const devList = await telemetryApi.getDevices(apiKey);
      if (!isMounted.current) return;
      setDevices(devList);

      // A device picked under another account (or since removed) is not in this list: fall back to the default.
      const known = devList.some((d) => d.device_id === selectedDevice);
      const targetDev = known ? selectedDevice : pickDefaultDevice(devList);
      if (targetDev !== selectedDevice) {
        setSelectedDevice(targetDev);
        return;   // the change of selectedDevice triggers a fresh refresh for the right device
      }

      // Live monitor state is fleet-wide and independent of the selected device.
      const [advRes, monRes, thrRes] = await Promise.allSettled([
        telemetryApi.getAdvisories(apiKey, 'open'),
        telemetryApi.getMonitorStatus(apiKey),
        telemetryApi.getThreatAlerts(apiKey),
      ]);
      if (!isMounted.current) return;
      setAdvisories(advRes.status === 'fulfilled' ? advRes.value : []);
      setMonitorStatus(monRes.status === 'fulfilled' ? monRes.value : null);
      setThreats(thrRes.status === 'fulfilled' ? thrRes.value : []);

      if (targetDev) {
        // Fetch parallel details for current device
        const [catRes, latestRes, analyticsRes, actRes, secRes] = await Promise.allSettled([
          telemetryApi.getMetricsCatalog(apiKey, targetDev),
          telemetryApi.getLatestTelemetry(apiKey, targetDev),
          telemetryApi.getAnalyticsStatus(apiKey, targetDev),
          telemetryApi.getActivityNow(apiKey, targetDev),
          telemetryApi.getSecurityOverview(apiKey, targetDev),
        ]);

        if (!isMounted.current) return;
        setActivity(actRes.status === 'fulfilled' ? actRes.value : null);
        setSecurity(secRes.status === 'fulfilled' ? secRes.value : null);

        if (catRes.status === 'fulfilled') {
          setCatalog(catRes.value.catalog);
        }
        if (latestRes.status === 'fulfilled') {
          setLatestTelemetry(latestRes.value);
        } else {
          setLatestTelemetry(null);
        }
        if (analyticsRes.status === 'fulfilled') {
          setAnalyticsStatus(analyticsRes.value);
          if (analyticsRes.value.events) {
            setEvents(
              analyticsRes.value.events.filter((e) => !isSystemEvent(e)).sort(
                (a, b) => new Date(b.start_ts).getTime() - new Date(a.start_ts).getTime()
              )
            );
          } else {
            setEvents([]);
          }
        } else {
          setAnalyticsStatus(null);
        }
      }

      setLastRefreshed(new Date());
    } catch (err) {
      if (!isMounted.current) return;
      if (err instanceof UnauthorizedError) {
        setError('Authentication required: please provide your X-API-Key.');
        openAuthModal();
      } else if (err instanceof Error) {
        setError(err.message);
      } else {
        setError('An unexpected telemetry fetch error occurred.');
      }
    } finally {
      if (isMounted.current) {
        setLoading(false);
      }
    }
  }, [apiKey, isAuthenticated, selectedDevice, openAuthModal]);

  // Initial load when authenticated or device changes
  useEffect(() => {
    if (!isAuthenticated) return;
    const timer = setTimeout(() => {
      void refresh();
    }, 0);
    return () => clearTimeout(timer);
  }, [isAuthenticated, selectedDevice, refresh]);

  // Periodic auto-refresh timer. A tab in the background polls every 60 s instead: alerts still arrive and the title still shows them,
  // and a hosted dashboard stays inside a free plan's request quota (one refresh is about 9 API requests).
  useEffect(() => {
    if (!autoRefresh || !isAuthenticated) return;
    let timer = 0;
    const tick = () => {
      void refresh();
      timer = window.setTimeout(tick, (document.hidden ? Math.max(refreshInterval, 60) : refreshInterval) * 1000);
    };
    timer = window.setTimeout(tick, refreshInterval * 1000);
    const onVisible = () => { if (!document.hidden) void refresh(); };
    document.addEventListener('visibilitychange', onVisible);
    return () => { window.clearTimeout(timer); document.removeEventListener('visibilitychange', onVisible); };
  }, [autoRefresh, isAuthenticated, refreshInterval, refresh]);

  return (
    <TelemetryContext.Provider
      value={{
        devices,
        selectedDevice,
        setSelectedDevice,
        catalog,
        latestTelemetry,
        analyticsStatus,
        events,
        advisories,
        threats,
        monitorStatus,
        activity,
        security,
        registerEvent,
        deleteEvent,
        loading,
        error,
        lastRefreshed,
        autoRefresh,
        setAutoRefresh,
        refreshInterval,
        setRefreshInterval,
        refresh,
      }}
    >
      {children}
    </TelemetryContext.Provider>
  );
};
