import type { FreshnessStatus, MetricMeta } from './api';

export type DashboardView =
  | 'command'
  | 'overview'
  | 'alerts'
  | 'activity'
  | 'security'
  | 'device_explorer'
  | 'timeline'
  | 'events'
  | 'metrics'
  | 'analytics'
  | 'logs'
  | 'settings'
  | 'auth'
  | 'about';

export const VIEW_IDS: readonly DashboardView[] = [
  'command',
  'overview',
  'alerts',
  'activity',
  'security',
  'device_explorer',
  'timeline',
  'events',
  'metrics',
  'analytics',
  'logs',
  'settings',
  'auth',
  'about',
];

export interface ViewDefinition {
  id: DashboardView;
  title: string;
  subtitle: string;
  badge?: string;
  category?: 'operations' | 'investigation' | 'observability';
}

export type MetricCategory = 'cpu' | 'mem' | 'swap' | 'disk' | 'diskio' | 'net' | 'conn' | 'proc' | 'sys';

export interface CategoryDefinition {
  id: MetricCategory;
  name: string;
  color: string;
  iconName: string;
}

export interface MetricGroupedCatalog {
  category: MetricCategory;
  categoryName: string;
  metrics: MetricMeta[];
}

export interface DeviceSummary {
  deviceId: string;
  status: FreshnessStatus;
  os: string;
  cpuCount: number;
  ramTotalBytes: number;
  sampleCount: number;
  lastSeen: string | null;
  ageSeconds: number | null;
  cpuUsagePercent: number | null;
  memUsagePercent: number | null;
  netRateBytesPerSec: number | null;
}

export type SubsystemId = 'cpu' | 'memory' | 'storage' | 'network';

export interface SubsystemInfo {
  id: SubsystemId;
  name: string;
  label: string;
  description: string;
  metrics: string[];
  color: string;
}
