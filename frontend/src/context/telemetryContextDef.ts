import { createContext } from 'react';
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

export interface TelemetryContextType {
  devices: DeviceInfo[];
  selectedDevice: string;
  setSelectedDevice: (deviceId: string) => void;
  catalog: MetricMeta[];
  latestTelemetry: LatestTelemetryResponse | null;
  analyticsStatus: AnalyticsStatusResponse | null;
  events: EventRecord[];
  /** Open threshold advisories from the live monitor (empty when none or the API is unavailable). */
  advisories: Advisory[];
  /** Open and recent security alerts from the triage engine. */
  threats: ThreatAlert[];
  /** null = the alerts API did not answer (older server, or not yet loaded). */
  monitorStatus: MonitorStatus | null;
  /** Activity awareness for the selected device. null = the activity API did not answer (older server, or not yet loaded). */
  activity: ActivityNow | null;
  /** Security monitoring for the selected device. null = the security API did not answer (older server, or not yet loaded). */
  security: SecurityOverview | null;
  registerEvent: (eventData: {
    device_id: string;
    name: string;
    label: string;
    start_ts: string;
    end_ts: string;
    notes?: string;
    source?: string;
    category?: string;
    allow_overlap?: boolean;
  }) => Promise<boolean>;
  deleteEvent: (eventId: number) => Promise<boolean>;
  loading: boolean;
  error: string | null;
  lastRefreshed: Date | null;
  autoRefresh: boolean;
  setAutoRefresh: (enabled: boolean) => void;
  refreshInterval: number;
  setRefreshInterval: (sec: number) => void;
  refresh: () => Promise<void>;
}

export const TelemetryContext = createContext<TelemetryContextType | undefined>(undefined);
