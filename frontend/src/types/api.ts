export type FreshnessStatus = 'online' | 'stale' | 'offline' | 'unknown';

export type RangeOption = '15m' | '1h' | '6h' | '24h' | '7d' | 'all';
export type DownsampleOption = 'auto' | 'raw' | '1m' | '5m' | '15m' | '1h';

export interface DeviceInfo {
  device_id: string;
  samples: number;
  first_sample: string | null;
  last_sample: string | null;
  last_seen: string | null;
  info: {
    os?: string;
    hostname?: string;
    cpu_count?: number;
    ram_total?: number;
    platform?: string;
    [key: string]: unknown;
  };
}

export interface MetricMeta {
  key: string;
  label: string;
  category: string;
  unit: string;
  is_counter: boolean;
  rate_unit: string | null;
  description: string;
  is_supported_by_os: boolean | null;
}

export interface MetricsCatalogResponse {
  device_id: string | null;
  total_metrics: number;
  catalog: MetricMeta[];
}

export interface LatestTelemetryResponse {
  device_id: string;
  ts: string;
  interval_s: number;
  age_seconds: number;
  status: FreshnessStatus;
  metrics: Record<string, number | null>;
  rates: Record<string, number>;
}

export interface TelemetryGap {
  gap_start: string;
  gap_end: string;
  duration_seconds: number;
}

export interface TelemetrySeriesResponse {
  device_id: string;
  range: string;
  downsample: string;
  point_count: number;
  timestamps: string[];
  series: Record<string, (number | null)[]>;
  units: Record<string, string>;
  gaps: TelemetryGap[];
}

export interface AnalyticsTimelineEntry {
  ts: string;
  metric: string;
  z_score: number | null;
  fft_peak_strength: number | null;
  anomaly_score: number | null;
  score_status: string;
  is_interpolated: boolean;
}

export interface EvaluationSummary {
  total_events: number;
  detected_events: number;
  missed_events: number;
  overall_detection_rate: number | null;
  metrics_evaluated: string[];
  events_by_label: Record<string, number>;
  [key: string]: unknown;
}

export interface EventRecord {
  id: number;
  device_id: string;
  name: string;
  label: string;
  start_ts: string;
  end_ts: string;
  notes: string | null;
  source?: 'simulated' | 'manual_activity' | 'real_incident' | string;
  category?: string | null;
}

export interface AnalyticsStatusResponse {
  device_id: string;
  status: 'available' | 'stale' | 'insufficient_history' | 'fallback_only' | 'seasonal_daily' | 'seasonal_weekly' | 'unavailable' | 'malformed_output';
  reason: string;
  generated_at?: string | null;
  age_seconds?: number | null;
  pipeline?: {
    valid_bins: number;
    total_required_bins: number;
    progress_ratio: number;
    hours_remaining: number;
    model_order: string;
    state: string;
  };
  has_usable_scores: boolean;
  score_status_distribution: Record<string, number>;
  corroboration_status: string;
  peer_usable_count: number;
  latest_score: number | null;
  timeline: AnalyticsTimelineEntry[];
  evaluation_summary: EvaluationSummary | null;
  events: EventRecord[];
  disclaimers: string[];
}

export interface ApiError {
  message: string;
  status?: number;
  detail?: string;
}

export interface SystemSettingsResponse {
  database: {
    path: string;
    samples_count: number;
    devices_count: number;
    min_ts: string | null;
    max_ts: string | null;
    size_bytes: number;
    size_mb: number;
  };
  ingestion: {
    default_interval_s: number;
    default_flush_every: number;
    spool_limit_samples: number;
    drift_threshold_s: number;
    keep_awake_supported: boolean;
  };
  pipeline: {
    state: string;
    valid_bins: number;
    hours_until_seasonal_daily: number;
    min_obs_daily: number;
    daily_period_bins: number;
    weekly_period_bins: number;
    max_tolerated_gap_minutes: number;
    robust_sigma_mad_factor: number;
    max_daily_alerts: number;
  };
  security: {
    auth_mode: string;
    key_preview: string;
  };
}

export interface BackupResponse {
  ok: boolean;
  backup_file: string;
  size_bytes: number;
  size_mb: number;
  timestamp: string;
}


// ---- Live monitor (threshold advisories + security alerts) ----

export type AdvisoryLevel = 'warn' | 'crit';
export type AdvisoryCause = 'user' | 'app' | 'os' | 'threat' | 'unknown' | 'static';

export interface Advisory {
  id: number;
  device_id: string;
  metric: string;
  level: AdvisoryLevel;
  state: 'open' | 'resolved';
  first_seen: string;
  last_seen: string;
  value: number | null;
  cause: AdvisoryCause;
  verdict: string | null;
  count: number;
  label?: string;
  unit?: string;
  title?: string;
  summary?: string;
  steps?: string[];
  top_processes?: string[];
  /** Present when Activity awareness is on: what the person was doing and which programs used the resource. */
  activity?: ActivityVerdict | null;
  consumers?: ActivityConsumer[];
  cause_reasons?: string[];
  /** Spike alerts: plain statements built from the numbers that explain why this fired. */
  why?: string[];
  spike?: { value: string; peak: string; normal: string | null; trigger: string };
}

export interface MonitorRule {
  key: string;
  label: string;
  warn: number;
  crit: number;
  unit: string;
  below: boolean;
  sustain: number;
}

export interface MonitorStatus {
  running: boolean;
  last_tick: string | null;
  age_s: number | null;
  interval_s: number | null;
  devices: number;
  open_advisories: number;
  rules: MonitorRule[];
}

export interface ThreatAlert {
  id: number;
  device_id: string;
  verdict: string;
  severity: 'high' | 'medium' | 'low' | string;
  first_seen: string;
  last_seen: string;
  count: number;
}

export interface AlertExplainStep {
  step: string;
  outcome: 'ruled_out' | 'not_ruled_out' | 'could_not_check' | string;
  reason: string;
}

export interface ThreatAlertDetail extends ThreatAlert {
  explain_steps: AlertExplainStep[];
}


// ---- Activity awareness (consent-gated: which programs are behind a spike) ----

export interface ActivityNotice {
  version: number;
  title: string;
  purpose: string;
  collects: string[];
  never: string[];
  stays: string[];
  controls: string[];
}

export interface ActivityConsent {
  device_id: string;
  accepted: boolean;
  since: string | null;
  version: number | null;
  current_version: number;
  /** The person agreed to an older notice, so they must be asked again. */
  needs_update: boolean;
}

export interface ActivityVerdict {
  activity: string;
  label: string;
  confidence: 'high' | 'medium' | 'low';
  reasons: string[];
  secondary: { kind: string; label: string }[];
  user_present: boolean;
  fg_kind: string | null;
}

export interface ActivityApp {
  app: string;
  label: string;
  kind: string;
  procs: number;
  mem_mb: number;
  cpu_pct: number;
  risk: 'ok' | 'suspect';
}

export interface ActivityConsumer {
  app: string;
  label: string;
  kind: string;
  class: string;
  procs: number;
  mem_mb: number;
  cpu_pct: number;
  load_pct: number;
  risk: 'ok' | 'suspect';
}

/** `activity: null` means consent is off or no fresh sample has arrived. */
export interface ActivityNow {
  consent: ActivityConsent;
  activity: ActivityVerdict | null;
  ts?: string;
  foreground?: string | null;
  idle_s?: number | null;
  mem_total_mb?: number;
  mem_used_pct?: number;
  cpu_pct?: number;
  apps?: ActivityApp[];
}

export interface ActivityRun {
  start: string;
  end: string;
  activity: string;
  label: string;
}

export interface ActivityTimelineResponse {
  device_id: string;
  start: string;
  end: string;
  runs: ActivityRun[];
}

export interface ActivityStoredSample {
  device_id: string;
  ts: string;
  activity: string;
  confidence: string;
  fg_app: string | null;
  idle_s: number | null;
  mem_total_mb: number | null;
  mem_used_pct: number | null;
  cpu_pct: number | null;
  apps: { app: string; kind: string; procs: number; mem_mb: number; cpu_pct: number; risk: string }[];
}

export interface ActivityRecentResponse {
  device_id: string;
  stored_samples: number;
  retention_days: number;
  samples: ActivityStoredSample[];
}


// ---- Security monitoring (consent-gated, separate from Activity) ----

export type SecuritySeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';
export type SecurityStatus = 'open' | 'acknowledged' | 'safe' | 'resolved';

export interface SecurityNotice {
  version: number;
  title: string;
  purpose: string;
  collects: string[];
  never: string[];
  stays: string[];
  controls: string[];
  limits: string[];
}

export interface SecurityFinding {
  id: number;
  rule: string;
  key: string;
  severity: SecuritySeverity;
  confidence: 'high' | 'medium' | 'low';
  status: SecurityStatus;
  /** "state" findings clear themselves when the condition is gone; "event" findings stay until reviewed. */
  kind: 'state' | 'event';
  first_seen: string;
  last_seen: string;
  count: number;
  resolved_at: string | null;
  can_mark_safe: boolean;
  title: string;
  summary: string;
  steps: string[];
  evidence: { label: string; value: string }[];
  mitre: { id: string; name: string; url: string } | null;
}

export interface SecurityCheck {
  id: string;
  label: string;
  state: 'ok' | 'warn' | 'bad' | 'unknown';
  detail: string;
}

export interface SecurityOverview {
  consent: ActivityConsent;
  monitoring: boolean;
  last_seen: string | null;
  stale: boolean;
  learning: { active: boolean; ends_at: string | null };
  score: number;
  level: 'good' | 'attention' | 'at_risk';
  checks: SecurityCheck[];
  watching: { startup_entries: number; listeners: number; defender_events: number } | null;
  counts: { open: number; by_severity: Record<SecuritySeverity, number>; reviewed: number; resolved: number };
  findings: SecurityFinding[];
}

export interface SecurityRecent {
  device_id: string;
  retention_days: number;
  snapshot: { ts: string; learn_started: string | null; snapshot: Record<string, unknown> } | null;
  baseline_entries: number;
  findings: Record<string, unknown>[];
}

export interface SecurityAuditEntry {
  ts: string;
  action: string;
  rule: string | null;
  key: string | null;
}

export type SecurityAction = 'acknowledge' | 'safe' | 'reopen';

// ---- Threat coverage ("what protects me from what"), served from threat_coverage.yaml ----
export type CoverageStatus = 'detects' | 'partial' | 'none';
export interface CoverageItem { threat: string; status: CoverageStatus; rules: string[]; how: string; limits: string; action: string; }
export interface CoverageGroup { id: string; title: string; items: CoverageItem[]; }
export interface ThreatCoverage { groups: CoverageGroup[]; }

// ---- Security views (notice v2): every view says whether it is looking at nothing, old data or current data ----
export type ViewState = 'no_consent' | 'no_data' | 'stale' | 'ok';
export interface ViewBase {
  device_id: string;
  state: ViewState;
  message: string;
  last_seen: string | null;
  age_s: number | null;
  consent: { accepted: boolean; needs_update: boolean };
}
export type Confidence = 'high' | 'medium' | 'low';

export type PostureStatus = 'healthy' | 'warning' | 'failed' | 'unknown' | 'unsupported';
export interface PostureCheck {
  id: string;
  label: string;
  group: string;
  status: PostureStatus;
  evidence: string;
  why: string;
  remediation: string;
  needs: string | null;
  observed_at: string | null;
}
export interface FindingSignal { id: string; points: number; text: string }
export interface SecurityFindingV2 extends SecurityFinding { signals?: FindingSignal[]; benign?: string[] }

export interface AgentInfo {
  version: string | null;
  platform: string | null;
  is_admin: boolean | null;
  sampler_errors: number | null;
  files_mode: string | null;
  files_unsent: number | null;
  files_dropped: number | null;
  uptime_s: number | null;
  reporting: boolean;
  notice_version: number;
  current_notice_version: number;
}
export interface CoverageGap { id: string; label: string; why: string }

export type IncidentStatus = 'open' | 'investigating' | 'resolved' | 'false_positive' | 'accepted_risk';
export interface IncidentRow {
  id: number;
  device_id: string;
  kind: string;
  title: string;
  severity: SecuritySeverity;
  confidence: Confidence;
  status: IncidentStatus;
  first_seen: string;
  last_seen: string;
  opened_at: string;
  resolved_at: string | null;
  signals: number;
}
export interface TimelineEntry {
  ts: string;
  until: string;
  source: string;
  ref: number | null;
  rule: string;
  category: string;
  severity: SecuritySeverity;
  confidence: Confidence;
  role: 'lead' | 'support';
  label: string;
  processes?: string[];
  network?: Record<string, unknown>;
}
export interface IncidentHistory { ts: string; actor: string; event: string; [k: string]: unknown }
export interface ManualStep { index: number; text: string; done: boolean }

export type ResponseStatus = 'proposed' | 'approved' | 'dispatched' | 'completed' | 'failed' | 'rejected' | 'expired' | 'cancelled';
export interface ResponseRollback { reversible: boolean; why: string; instead: string[] }
export interface ResponseTarget { proc: string; loc: string; sig: string }
export interface ResponseRow {
  id: number;
  device_id: string;
  incident_id: number | null;
  action: string;
  label: string;
  does: string;
  never: string;
  target: ResponseTarget | null;
  status: ResponseStatus;
  created: string;
  expires: string;
  approved_at: string | null;
  approved_by: string | null;
  dispatched_at: string | null;
  completed_at: string | null;
  result: { ok: boolean; outcome: string; count: number } | null;
  rollback: ResponseRollback;
}
export interface IncidentDetail extends IncidentRow {
  why: { severity: string; confidence: string; categories: string[] };
  rules: string[];
  timeline: TimelineEntry[];
  processes: string[];
  process_note?: string;
  metrics: { label: string; changes?: number; renamed?: number; created?: number; dirs?: number }[];
  network: { label: string; port?: number }[];
  benign_explanations: string[];
  investigation_steps: string[];
  history: IncidentHistory[];
  allowed_statuses: IncidentStatus[];
  responses: ResponseRow[];
  manual_steps: ManualStep[];
}

export interface SecuritySummary extends ViewBase {
  score: number | null;
  level: SecurityOverview['level'] | null;
  findings: SecurityOverview['counts'];
  learning: { active: boolean; ends_at: string | null };
  incidents: { open: number; by_severity: Partial<Record<SecuritySeverity, number>>; newest: IncidentRow[] };
  posture: { counts: Partial<Record<PostureStatus, number>>; worst: PostureCheck[]; total: number };
  ransomware: { state: ViewState; watcher: RansomwareWatcher; current: RansomwareCurrent | null };
  agent: AgentInfo | null;
  coverage_gaps: CoverageGap[];
  top_findings: SecurityFindingV2[];
}
export interface CoverageLive extends ViewBase { rules: Record<string, { active: boolean; reason: string }> }
export interface PostureView extends ViewBase {
  checks: PostureCheck[];
  groups: { name: string; checks: PostureCheck[] }[];
  counts: Partial<Record<PostureStatus, number>>;
  statuses: PostureStatus[];
}
export interface RansomwareWatcher { status: 'watching' | 'stale' | 'watcher_off' | 'not_reporting' | 'not_watching'; mode: string | null; unsent: number | null; dropped: number | null; note: string }
export interface RansomwareCurrent {
  score: number;
  level: 'high' | 'medium' | 'low' | null;
  changes: number;
  renamed: number;
  created: number;
  deleted: number;
  dirs: number;
  signals: { id: string; points: number; n: number }[];
}
export interface RansomwareView extends ViewBase {
  watcher: RansomwareWatcher;
  series: { start: string; changes: number; renamed: number; created: number; modified: number; deleted: number; overflow: boolean }[];
  current: RansomwareCurrent | null;
  thresholds: { levels: Record<string, number>; window_s: number };
  findings: SecurityFindingV2[];
  protections: PostureCheck[];
  limits: string[];
}
export interface EventSource { id: string; label: string; status: 'available' | 'needs_admin' | 'disabled' | 'unavailable' | 'not_reported'; log: string; needs: string; detail: string }
export interface EventsView extends ViewBase {
  sources: EventSource[];
  sources_readable: number;
  sources_total: number;
  reading: 'all' | 'partial' | 'none' | 'unknown';
  events: { type: string; event_ts: number; n: number; time: string; title: string; severity: SecuritySeverity; confidence: Confidence; mitre: string | null }[];
  totals: Record<string, number>;
  findings: SecurityFindingV2[];
  admin: boolean | null;
  note: string;
}
export interface NetworkView extends ViewBase {
  settings: { gateway_ip?: string; dns?: string[]; proxy?: string; vpn?: boolean; wifi?: boolean } | null;
  settings_status: 'ok' | 'not_read';
  gateway_fingerprint: string | null;
  connections: { established: number; outbound_public: number; outbound_private: number; distinct_public_hosts: number; listening_exposed: number } | null;
  top: { proc: string; n: number; hosts: number }[];
  outbound: { proc: string; dest: string; port: number; n: number; loc: string; sig: string }[];
  listeners: { proc: string; port: number; exposed: boolean; loc: string; sig: string }[] | null;
  beacons: { proc: string; dest: string; port: number; n: number; interval_s: number; jitter: number; loc: string; sig: string }[] | null;
  findings: SecurityFindingV2[];
  limits: string[];
}
export interface ProcessRow {
  proc: string;
  seen_as: string[];
  loc: string | null;
  sig: string | null;
  ports: number[];
  connections: number;
  hosts: number;
  written_mb: number;
  flags: { finding_id: number; rule: string; severity: SecuritySeverity; title: string }[];
  risk: SecuritySeverity | null;
}
export interface ProcessesView extends ViewBase { processes: ProcessRow[]; note: string }
export interface CollectorRow { id: string; label: string; status: 'reading' | 'stale' | 'off' | 'needs_admin' | 'not_reported' | 'not_reading'; detail: string }
export interface AgentView extends ViewBase { agent: AgentInfo | null; collectors: CollectorRow[]; event_sources: EventSource[]; gaps: CoverageGap[] }
export interface SpikeEvent {
  id: number;
  metric: string;
  label: string;
  group: string;
  level: string;
  kind: string;
  state: 'open' | 'resolved';
  first_seen: string;
  last_seen: string;
  resolved_at: string | null;
  count: number;
  recurrences: number;
  cause: string | null;
  verdict: string | null;
  suppressed: number;
  cold: boolean;
  display: { value: string; peak: string; normal: string | null; trigger: string };
  title: string;
  summary: string;
  steps: string[];
  why: string | string[];
}
export interface BaselineRow { metric: string; label: string; group: string; unit: string; samples: number; learning: boolean; sustain_samples: number; single_sample_alert: boolean; normal?: string; trigger?: string }
export interface AnomaliesView { device_id: string; events: SpikeEvent[]; baselines: BaselineRow[] | null; note: string; how: string[] }
export interface ResponsePolicy {
  device_id: string;
  auto_preserve_evidence: boolean;
  allow_terminate_process: boolean;
  allow_defender_scan: boolean;
  updated: string | null;
  defaults: string;
}
export interface ResponseActionInfo { label: string; policy: string; needs_target: boolean; does: string; never: string; rollback: ResponseRollback }
export interface EvidenceRow { id: number; incident_id: number | null; created: string; severity: SecuritySeverity; sha256: string; bytes: number }
export interface EvidenceDetail { id: number; incident_id: number | null; created: string; sha256: string; intact: boolean; payload: Record<string, unknown> }
export interface ResponsesView { device_id: string; policy: ResponsePolicy; actions: Record<string, ResponseActionInfo>; responses: ResponseRow[]; evidence: EvidenceRow[] }
export interface SecurityConfig {
  retention: Record<string, number | string>;
  learning: { minutes: number; note: string };
  notifications: Record<string, string>;
  ransomware: Record<string, unknown>;
  spikes: { metric: string; label: string; min_absolute: number; min_rise: number; min_ratio: number; sustain_samples: number; critical_at: number | null; alert_alone_at: number | null; unit: string }[];
  events: { type: string; severity: SecuritySeverity; confidence: Confidence; title: string }[];
  event_sources: { id: string; log: string; needs: string }[];
  posture: Record<string, number>;
  incidents: Record<string, string | number>;
  network: { same_network_gap_s: number; known_resolvers: string[] };
  editable: boolean;
  note: string;
}
export interface IncidentList { device_id: string; state: ViewState; message: string; incidents: IncidentRow[] }
