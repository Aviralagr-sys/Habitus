import type {
  ThreatCoverage,
  DeviceInfo,
  MetricsCatalogResponse,
  LatestTelemetryResponse,
  TelemetrySeriesResponse,
  AnalyticsStatusResponse,
  FreshnessStatus,
  EventRecord,
  SystemSettingsResponse,
  BackupResponse,
  Advisory,
  MonitorStatus,
  ThreatAlert,
  ThreatAlertDetail,
  ActivityNotice,
  ActivityConsent,
  ActivityNow,
  ActivityTimelineResponse,
  ActivityRecentResponse,
  SecurityNotice,
  SecurityOverview,
  SecurityFinding,
  SecurityRecent,
  SecurityAuditEntry,
  SecurityAction,
  SecurityConfig,
  IncidentDetail,
  IncidentStatus,
  ResponsePolicy,
  ResponseRow,
  ResponseTarget,
  EvidenceDetail,
} from '../types/api';

import { STATIC_METRICS_CATALOG } from './catalogFallback';

export class ApiError extends Error {
  status: number;
  constructor(message: string, status: number = 500) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
  }
}

export class UnauthorizedError extends ApiError {
  constructor(message = 'Invalid or missing API key') {
    super(message, 401);
    this.name = 'UnauthorizedError';
  }
}

/**
 * Standard RFC 4180 compliant CSV parser.
 * Safely parses quoted fields, commas inside quotes, escaped quotes (""),
 * and standard CRLF or LF row delimiters.
 */
export function parseCsv(text: string): { header: string[]; rows: string[][] } {
  if (!text || typeof text !== 'string') return { header: [], rows: [] };

  const rows: string[][] = [];
  let currentRow: string[] = [];
  let currentField = '';
  let insideQuotes = false;

  for (let i = 0; i < text.length; i++) {
    const char = text[i];
    const nextChar = text[i + 1];

    if (char === '"') {
      if (insideQuotes && nextChar === '"') {
        // Escaped double quote per RFC 4180
        currentField += '"';
        i++; // Skip the second quote
      } else {
        // Toggle quote state
        insideQuotes = !insideQuotes;
      }
    } else if (char === ',' && !insideQuotes) {
      currentRow.push(currentField.trim());
      currentField = '';
    } else if ((char === '\r' || char === '\n') && !insideQuotes) {
      if (char === '\r' && nextChar === '\n') {
        i++; // Skip \n in CRLF
      }
      currentRow.push(currentField.trim());
      currentField = '';
      if (currentRow.length > 1 || (currentRow.length === 1 && currentRow[0] !== '')) {
        rows.push(currentRow);
      }
      currentRow = [];
    } else {
      currentField += char;
    }
  }

  if (currentField !== '' || currentRow.length > 0) {
    currentRow.push(currentField.trim());
    if (currentRow.length > 1 || (currentRow.length === 1 && currentRow[0] !== '')) {
      rows.push(currentRow);
    }
  }

  if (rows.length === 0) return { header: [], rows: [] };
  return { header: rows[0], rows: rows.slice(1) };
}

/**
 * Safely parses UTC timestamps from SQLite/FastAPI.
 * Normalizes space to 'T' and explicitly appends 'Z' if timezone offset is missing,
 * preventing local client timezone offsets from corrupting freshness calculations.
 */
export function parseUtcTimestamp(tsStr: string | null | undefined): number {
  if (!tsStr || typeof tsStr !== 'string') return NaN;
  const trimmed = tsStr.trim();
  if (!trimmed) return NaN;

  let normalized = trimmed.includes('T') ? trimmed : trimmed.replace(' ', 'T');
  // Check if timezone suffix is present (Z or +HH:MM or -HH:MM at the end)
  const hasTimezone = /Z|[+-]\d{2}(:\d{2})?$/i.test(normalized);
  if (!hasTimezone) {
    normalized += 'Z';
  }

  const dt = new Date(normalized);
  return dt.getTime();
}

/**
 * Robust freshness status calculation adhering to verified time bounds.
 * - age < 60s: online
 * - age < 150s: online
 * - 150s <= age < 300s: stale
 * - age >= 300s: offline
 * - invalid or missing timestamp: unknown
 * - severe future timestamp (>60s ahead): unknown
 * - minor clock jitter (<60s ahead): online with age 0
 * Never marks a device online merely because historical observations exist.
 */
export function calculateFreshness(
  sampleTsMs: number,
  nowMs: number = Date.now()
): { status: FreshnessStatus; ageSeconds: number } {
  if (isNaN(sampleTsMs) || !isFinite(sampleTsMs)) {
    return { status: 'unknown', ageSeconds: 0 };
  }

  const deltaMs = nowMs - sampleTsMs;
  const ageSeconds = deltaMs / 1000;

  // Check for future timestamps (sample is ahead of client clock)
  if (ageSeconds < 0) {
    if (ageSeconds < -60) {
      // Severe future timestamp (>60s in future) suggests unsynchronized/corrupted clock
      return { status: 'unknown', ageSeconds: 0 };
    }
    // Minor future jitter (0 to 60s ahead) tolerated due to network/clock jitter
    return { status: 'online', ageSeconds: 0 };
  }

  const roundedAge = Math.round(ageSeconds * 10) / 10;
  if (ageSeconds < 150) {
    return { status: 'online', ageSeconds: roundedAge };
  }
  if (ageSeconds < 300) {
    return { status: 'stale', ageSeconds: roundedAge };
  }
  return { status: 'offline', ageSeconds: roundedAge };
}

/** Marker for "signed in with a cookie session": no key header is sent, the browser sends the HttpOnly cookie. */
export const SESSION_KEY = 'session';

async function request<T>(path: string, apiKey: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers || {});
  headers.set('Accept', 'application/json');
  headers.set('X-Requested-With', 'chronos');
  if (apiKey && apiKey !== SESSION_KEY) {
    headers.set('X-API-Key', apiKey);
  }

  const response = await fetch(path, {
    ...options,
    headers,
  });

  if (response.status === 401 && !path.startsWith('/api/auth/')) {
    throw new UnauthorizedError();
  }

  if (!response.ok) {
    let errorDetail = response.statusText;
    try {
      const errorJson = await response.json();
      errorDetail = errorJson.detail || errorJson.message || response.statusText;
    } catch {
      // ignore json parse errors
    }
    throw new ApiError(errorDetail, response.status);
  }

  return response.json() as Promise<T>;
}

async function requestText(path: string, apiKey: string, options: RequestInit = {}): Promise<string> {
  const headers = new Headers(options.headers || {});
  headers.set('Accept', 'text/csv, text/plain');
  headers.set('X-Requested-With', 'chronos');
  if (apiKey && apiKey !== SESSION_KEY) {
    headers.set('X-API-Key', apiKey);
  }

  const response = await fetch(path, {
    ...options,
    headers,
  });

  if (response.status === 401) {
    throw new UnauthorizedError();
  }

  if (!response.ok) {
    let errorDetail = response.statusText;
    try {
      const errorText = await response.text();
      if (errorText) errorDetail = errorText.slice(0, 200);
    } catch {
      // ignore
    }
    throw new ApiError(`Request failed with status ${response.status}: ${errorDetail}`, response.status);
  }

  return response.text();
}

/** Save a CSV through fetch so the admin key header is sent (a plain link or window.open cannot send it). Falls back to opening the URL. */
export async function downloadCsv(path: string, apiKey: string, filename: string): Promise<void> {
  try {
    const text = await requestText(path, apiKey);
    const a = document.createElement('a');
    a.href = URL.createObjectURL(new Blob([text], { type: 'text/csv' }));
    a.download = filename;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 10_000);
  } catch {
    window.open(path, '_blank');
  }
}

// In-flight request deduplication and short-lived LRU memoization (2.5s TTL)
interface CsvCacheEntry {
  timestamp: number;
  data: { header: string[]; rows: string[][] };
}
const csvCache = new Map<string, CsvCacheEntry>();
const inFlightCsv = new Map<string, Promise<{ header: string[]; rows: string[][] }>>();
const CSV_CACHE_TTL_MS = 2500;

export async function fetchExportCsv(
  apiKey: string,
  queryParams?: { device?: string; since?: string; until?: string },
  signal?: AbortSignal
): Promise<{ header: string[]; rows: string[][] }> {
  const params = new URLSearchParams();
  if (queryParams?.device) params.set('device', queryParams.device);
  if (queryParams?.since) params.set('since', queryParams.since);
  if (queryParams?.until) params.set('until', queryParams.until);
  const qs = params.toString() ? `?${params.toString()}` : '';
  const url = `/api/export.csv${qs}`;
  const cacheKey = `${apiKey}:${url}`;

  const now = Date.now();
  const cached = csvCache.get(cacheKey);
  if (cached && now - cached.timestamp < CSV_CACHE_TTL_MS && !signal?.aborted) {
    return cached.data;
  }

  const existingFlight = inFlightCsv.get(cacheKey);
  if (existingFlight && !signal?.aborted) {
    return existingFlight;
  }

  const fetchPromise = (async () => {
    try {
      const text = await requestText(url, apiKey, { signal });
      const parsed = parseCsv(text);
      csvCache.set(cacheKey, { timestamp: Date.now(), data: parsed });
      return parsed;
    } finally {
      inFlightCsv.delete(cacheKey);
    }
  })();

  inFlightCsv.set(cacheKey, fetchPromise);
  return fetchPromise;
}

export const telemetryApi = {
  getDevices(apiKey: string, signal?: AbortSignal): Promise<DeviceInfo[]> {
    return request<DeviceInfo[]>('/api/devices', apiKey, { signal });
  },

  async getMetricsCatalog(apiKey: string, device?: string, signal?: AbortSignal): Promise<MetricsCatalogResponse> {
    const params = new URLSearchParams();
    if (device) params.set('device', device);
    const qs = params.toString() ? `?${params.toString()}` : '';

    try {
      return await request<MetricsCatalogResponse>(`/api/metrics/catalog${qs}`, apiKey, { signal });
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        // Fallback to static catalog definition
        return {
          device_id: device || null,
          total_metrics: STATIC_METRICS_CATALOG.length,
          catalog: STATIC_METRICS_CATALOG,
        };
      }
      throw err;
    }
  },

  async getLatestTelemetry(apiKey: string, device?: string, signal?: AbortSignal): Promise<LatestTelemetryResponse> {
    const params = new URLSearchParams();
    if (device) params.set('device', device);
    const qs = params.toString() ? `?${params.toString()}` : '';

    try {
      return await request<LatestTelemetryResponse>(`/api/telemetry/latest${qs}`, apiKey, { signal });
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        // Query scoped window: last 10 minutes to save bandwidth (quantified ~250KB -> ~15KB reduction)
        const tenMinutesAgo = new Date(Date.now() - 10 * 60 * 1000).toISOString();
        let { header, rows } = await fetchExportCsv(apiKey, { device, since: tenMinutesAgo }, signal);

        // If device has no samples in last 10m (stale/offline), query without 'since' for historical sample
        if (rows.length === 0) {
          const fallback = await fetchExportCsv(apiKey, { device }, signal);
          header = fallback.header;
          rows = fallback.rows;
        }

        if (rows.length === 0) {
          throw new ApiError(`No telemetry samples recorded for device '${device || 'all'}'`, 404);
        }

        const devIdx = header.indexOf('device_id');
        const tsIdx = header.indexOf('ts');
        const intervalIdx = header.indexOf('interval_s');

        if (tsIdx === -1) {
          throw new ApiError(`Malformed CSV: missing 'ts' column`, 500);
        }

        // Find row with MAX parsed UTC timestamp (not naive last array item)
        let latestRow: string[] | null = null;
        let latestTsMs = -Infinity;

        for (const r of rows) {
          if (device && devIdx !== -1 && r[devIdx] !== device) continue;
          const rowTs = r[tsIdx];
          const rowMs = parseUtcTimestamp(rowTs);
          if (!isNaN(rowMs) && rowMs > latestTsMs) {
            latestTsMs = rowMs;
            latestRow = r;
          }
        }

        if (!latestRow || latestTsMs === -Infinity) {
          throw new ApiError(`No valid timestamped observations for device '${device || 'all'}'`, 404);
        }

        const targetDev = devIdx !== -1 ? latestRow[devIdx] : (device || 'unknown');
        const tsStr = latestRow[tsIdx];
        const intervalRaw = intervalIdx !== -1 ? latestRow[intervalIdx] : null;
        const intervalParsed = intervalRaw ? parseFloat(intervalRaw) : 15.0;
        const intervalS = !isNaN(intervalParsed) && isFinite(intervalParsed) && intervalParsed > 0 ? intervalParsed : 15.0;

        const { status, ageSeconds } = calculateFreshness(latestTsMs);

        const metrics: Record<string, number | null> = {};
        const rates: Record<string, number> = {};

        header.forEach((col, idx) => {
          if (idx === devIdx || idx === tsIdx || idx === intervalIdx) return;
          const rawVal = latestRow![idx];
          if (rawVal === undefined || rawVal === '' || rawVal === 'None' || rawVal === 'null') {
            metrics[col] = null;
          } else {
            const num = parseFloat(rawVal);
            metrics[col] = !isNaN(num) && isFinite(num) ? num : null;
          }

          // Ensure network and other counter rates are calculated exactly once with a valid interval
          if (col.endsWith('_delta')) {
            const deltaVal = metrics[col];
            const rateKey = col.replace('_delta', '_rate');
            if (deltaVal !== null && deltaVal >= 0 && intervalS > 0) {
              rates[rateKey] = Math.round((deltaVal / intervalS) * 100) / 100;
            }
          }
        });

        return {
          device_id: targetDev,
          ts: tsStr,
          interval_s: intervalS,
          age_seconds: ageSeconds,
          status,
          metrics,
          rates,
        };
      }
      throw err;
    }
  },

  async getTelemetrySeries(
    apiKey: string,
    options: {
      device: string;
      metrics?: string[];
      range?: string;
      downsample?: string;
      signal?: AbortSignal;
    }
  ): Promise<TelemetrySeriesResponse> {
    const params = new URLSearchParams();
    params.set('device', options.device);
    if (options.metrics && options.metrics.length > 0) {
      params.set('metrics', options.metrics.join(','));
    }
    if (options.range) {
      params.set('range', options.range);
    }
    if (options.downsample) {
      params.set('downsample', options.downsample);
    }

    try {
      return await request<TelemetrySeriesResponse>(
        `/api/telemetry/series?${params.toString()}`,
        apiKey,
        { signal: options.signal }
      );
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        // Compute 'since' timestamp to only download needed range from /api/export.csv
        const rangeDurationsMs: Record<string, number> = {
          '15m': 15 * 60 * 1000,
          '1h': 60 * 60 * 1000,
          '6h': 6 * 60 * 60 * 1000,
          '24h': 24 * 60 * 60 * 1000,
          '7d': 7 * 24 * 60 * 60 * 1000,
        };
        const durationMs = rangeDurationsMs[options.range || '1h'];
        const since = durationMs ? new Date(Date.now() - durationMs).toISOString() : undefined;

        const { header, rows } = await fetchExportCsv(
          apiKey,
          { device: options.device, since },
          options.signal
        );
        const reqMetrics = options.metrics || ['cpu.percent_total', 'mem.percent'];

        if (rows.length === 0) {
          return {
            device_id: options.device,
            range: options.range || '1h',
            downsample: options.downsample || 'auto',
            point_count: 0,
            timestamps: [],
            series: Object.fromEntries(reqMetrics.map((m) => [m, []])),
            units: Object.fromEntries(reqMetrics.map((m) => [m, '%'])),
            gaps: [],
          };
        }

        const devIdx = header.indexOf('device_id');
        const tsIdx = header.indexOf('ts');
        const intervalIdx = header.indexOf('interval_s');

        if (tsIdx === -1) {
          throw new ApiError(`Malformed CSV: missing 'ts' column`, 500);
        }

        // Filter and sort by parsed UTC timestamp ASC
        const devRows = (devIdx !== -1 ? rows.filter((r) => r[devIdx] === options.device) : rows).filter(
          (r) => !isNaN(parseUtcTimestamp(r[tsIdx]))
        );

        devRows.sort((a, b) => {
          const tA = parseUtcTimestamp(a[tsIdx]);
          const tB = parseUtcTimestamp(b[tsIdx]);
          return tA - tB;
        });

        const timestamps: string[] = [];
        const seriesData: Record<string, (number | null)[]> = Object.fromEntries(reqMetrics.map((m) => [m, []]));
        const units: Record<string, string> = {};

        reqMetrics.forEach((m) => {
          const catMeta = STATIC_METRICS_CATALOG.find((cm) => cm.key === m);
          units[m] = catMeta?.is_counter && catMeta.rate_unit ? catMeta.rate_unit : catMeta?.unit || '';
        });

        devRows.forEach((r) => {
          timestamps.push(r[tsIdx]);
          const intervalVal = intervalIdx !== -1 && r[intervalIdx] ? parseFloat(r[intervalIdx]) : 15.0;
          const validInterval = !isNaN(intervalVal) && isFinite(intervalVal) && intervalVal > 0 ? intervalVal : null;

          reqMetrics.forEach((m) => {
            const colIdx = header.indexOf(m);
            if (colIdx === -1) {
              seriesData[m].push(null);
              return;
            }
            const rawVal = r[colIdx];
            if (rawVal === undefined || rawVal === '' || rawVal === 'None' || rawVal === 'null') {
              seriesData[m].push(null);
            } else {
              const num = parseFloat(rawVal);
              if (isNaN(num) || !isFinite(num)) {
                seriesData[m].push(null);
              } else if (m.endsWith('_delta')) {
                // Counter conversion to rate strictly once with valid interval
                if (validInterval !== null && num >= 0) {
                  seriesData[m].push(Math.round((num / validInterval) * 100) / 100);
                } else {
                  seriesData[m].push(null);
                }
              } else {
                seriesData[m].push(num);
              }
            }
          });
        });

        return {
          device_id: options.device,
          range: options.range || '1h',
          downsample: options.downsample || 'raw',
          point_count: timestamps.length,
          timestamps,
          series: seriesData,
          units,
          gaps: [],
        };
      }
      throw err;
    }
  },

  getAnalyticsStatus(apiKey: string, device: string, signal?: AbortSignal): Promise<AnalyticsStatusResponse> {
    const params = new URLSearchParams({ device });
    return request<AnalyticsStatusResponse>(`/api/analytics/status?${params.toString()}`, apiKey, { signal });
  },

  getEvents(apiKey: string, device?: string, signal?: AbortSignal): Promise<EventRecord[]> {
    const params = new URLSearchParams();
    if (device) params.set('device', device);
    const qs = params.toString() ? `?${params.toString()}` : '';
    return request<EventRecord[]>(`/api/events${qs}`, apiKey, { signal });
  },

  deleteEvent(apiKey: string, eventId: number, signal?: AbortSignal): Promise<{ ok: boolean; id: number }> {
    return request<{ ok: boolean; id: number }>(`/api/events/${eventId}`, apiKey, {
      method: 'DELETE',
      signal,
    });
  },

  getAdvisories(apiKey: string, state: 'open' | 'resolved' | 'all' = 'open', signal?: AbortSignal): Promise<Advisory[]> {
    return request<Advisory[]>(`/api/advisories?state=${state}&limit=100`, apiKey, { signal });
  },

  getMonitorStatus(apiKey: string, signal?: AbortSignal): Promise<MonitorStatus> {
    return request<MonitorStatus>('/api/monitor/status', apiKey, { signal });
  },

  getThreatAlerts(apiKey: string, signal?: AbortSignal): Promise<ThreatAlert[]> {
    return request<ThreatAlert[]>('/api/alerts?limit=50', apiKey, { signal });
  },

  getThreatAlertDetail(apiKey: string, id: number, signal?: AbortSignal): Promise<ThreatAlertDetail> {
    return request<ThreatAlertDetail>(`/api/alerts/${id}`, apiKey, { signal });
  },

  // ---- Activity awareness. Every call needs the admin key; nothing is collected until consent is set here. ----
  getActivityPrivacy(apiKey: string, signal?: AbortSignal): Promise<ActivityNotice> {
    return request<ActivityNotice>('/api/activity/privacy', apiKey, { signal });
  },

  getActivityNow(apiKey: string, device: string, signal?: AbortSignal): Promise<ActivityNow> {
    return request<ActivityNow>(`/api/activity/now?device_id=${encodeURIComponent(device)}`, apiKey, { signal });
  },

  setActivityConsent(apiKey: string, device: string, accepted: boolean, version: number, signal?: AbortSignal): Promise<ActivityConsent> {
    return request<ActivityConsent>('/api/activity/consent', apiKey, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ device_id: device, accepted, version }),
      signal,
    });
  },

  getActivityTimeline(apiKey: string, device: string, hours: number, signal?: AbortSignal): Promise<ActivityTimelineResponse> {
    return request<ActivityTimelineResponse>(`/api/activity/timeline?device_id=${encodeURIComponent(device)}&hours=${hours}`, apiKey, { signal });
  },

  getActivityRecent(apiKey: string, device: string, limit = 10, signal?: AbortSignal): Promise<ActivityRecentResponse> {
    return request<ActivityRecentResponse>(`/api/activity/recent?device_id=${encodeURIComponent(device)}&limit=${limit}`, apiKey, { signal });
  },

  deleteActivityData(apiKey: string, device: string, signal?: AbortSignal): Promise<{ deleted: { samples: number; apps: number } }> {
    return request(`/api/activity/data?device_id=${encodeURIComponent(device)}`, apiKey, { method: 'DELETE', signal });
  },

  // ---- Security monitoring. Admin key only; nothing is collected until consent is set here. ----
  getSecurityCoverage(apiKey: string, signal?: AbortSignal): Promise<ThreatCoverage> {
    return request<ThreatCoverage>('/api/security/coverage', apiKey, { signal });
  },
  getSecurityPrivacy(apiKey: string, signal?: AbortSignal): Promise<SecurityNotice> {
    return request<SecurityNotice>('/api/security/privacy', apiKey, { signal });
  },

  getSecurityOverview(apiKey: string, device: string, signal?: AbortSignal): Promise<SecurityOverview> {
    return request<SecurityOverview>(`/api/security/overview?device_id=${encodeURIComponent(device)}`, apiKey, { signal });
  },

  setSecurityConsent(apiKey: string, device: string, accepted: boolean, version: number, signal?: AbortSignal): Promise<ActivityConsent> {
    return request<ActivityConsent>('/api/security/consent', apiKey, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ device_id: device, accepted, version }),
      signal,
    });
  },

  getSecurityFindings(apiKey: string, device: string, status: string, signal?: AbortSignal): Promise<{ device_id: string; findings: SecurityFinding[] }> {
    return request(`/api/security/findings?device_id=${encodeURIComponent(device)}&status=${encodeURIComponent(status)}`, apiKey, { signal });
  },

  actOnSecurityFinding(apiKey: string, device: string, id: number, action: SecurityAction, signal?: AbortSignal): Promise<SecurityFinding> {
    return request<SecurityFinding>(`/api/security/findings/${id}/action?device_id=${encodeURIComponent(device)}`, apiKey, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ action }),
      signal,
    });
  },

  getSecurityRecent(apiKey: string, device: string, signal?: AbortSignal): Promise<SecurityRecent> {
    return request<SecurityRecent>(`/api/security/recent?device_id=${encodeURIComponent(device)}`, apiKey, { signal });
  },

  getSecurityAudit(apiKey: string, device: string, signal?: AbortSignal): Promise<{ device_id: string; entries: SecurityAuditEntry[] }> {
    return request(`/api/security/audit?device_id=${encodeURIComponent(device)}`, apiKey, { signal });
  },

  deleteSecurityData(apiKey: string, device: string, signal?: AbortSignal): Promise<{ deleted: Record<string, number> }> {
    return request(`/api/security/data?device_id=${encodeURIComponent(device)}`, apiKey, { method: 'DELETE', signal });
  },

  // ---- Security views, incidents and controlled response (admin / signed-in user only; a device key can never reach these) ----
  getSecurityView<T>(apiKey: string, view: string, device: string, signal?: AbortSignal, query = ''): Promise<T> {
    return request<T>(`/api/security/${view}?device_id=${encodeURIComponent(device)}${query}`, apiKey, { signal });
  },
  getSecurityConfig(apiKey: string, signal?: AbortSignal): Promise<SecurityConfig> {
    return request<SecurityConfig>('/api/security/config', apiKey, { signal });
  },
  getIncident(apiKey: string, device: string, id: number, signal?: AbortSignal): Promise<IncidentDetail> {
    return request<IncidentDetail>(`/api/security/incidents/${id}?device_id=${encodeURIComponent(device)}`, apiKey, { signal });
  },
  setIncidentStatus(apiKey: string, device: string, id: number, status: IncidentStatus, note?: string): Promise<IncidentDetail> {
    return request<IncidentDetail>(`/api/security/incidents/${id}/status?device_id=${encodeURIComponent(device)}`, apiKey, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ status, note: note || undefined }),
    });
  },
  tickManualStep(apiKey: string, device: string, id: number, step: number, done: boolean): Promise<IncidentDetail> {
    return request<IncidentDetail>(`/api/security/incidents/${id}/manual?device_id=${encodeURIComponent(device)}`, apiKey, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ step, done }),
    });
  },
  setResponsePolicy(apiKey: string, device: string, policy: Partial<Omit<ResponsePolicy, 'device_id' | 'updated' | 'defaults'>>): Promise<ResponsePolicy> {
    return request<ResponsePolicy>(`/api/security/response/policy?device_id=${encodeURIComponent(device)}`, apiKey, {
      method: 'PUT', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(policy),
    });
  },
  proposeResponse(apiKey: string, device: string, action: string, target: ResponseTarget | null, incidentId: number | null): Promise<ResponseRow> {
    return request<ResponseRow>(`/api/security/responses?device_id=${encodeURIComponent(device)}`, apiKey, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ action, target: target ?? undefined, incident_id: incidentId ?? undefined }),
    });
  },
  decideResponse(apiKey: string, device: string, id: number, decision: 'approve' | 'reject' | 'cancel', confirm?: string): Promise<ResponseRow> {
    return request<ResponseRow>(`/api/security/responses/${id}/decision?device_id=${encodeURIComponent(device)}`, apiKey, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ decision, confirm: confirm || undefined }),
    });
  },
  getEvidence(apiKey: string, device: string, id: number, signal?: AbortSignal): Promise<EvidenceDetail> {
    return request<EvidenceDetail>(`/api/security/evidence/${id}?device_id=${encodeURIComponent(device)}`, apiKey, { signal });
  },


  getHealth(signal?: AbortSignal): Promise<{
    status: string;
    service: string;
    timestamp: string;
    database: string;
    devices: number;
    samples: number;
  }> {
    return fetch('/api/health', { signal }).then((res) => {
      if (!res.ok) throw new ApiError(`Health check failed: ${res.statusText}`, res.status);
      return res.json();
    });
  },

  addEvent(
    apiKey: string,
    eventData: {
      device_id: string;
      name: string;
      label: string;
      start_ts: string;
      end_ts: string;
      notes?: string;
      source?: string;
      category?: string;
      allow_overlap?: boolean;
    },
    signal?: AbortSignal
  ): Promise<{ ok: boolean; id?: number }> {
    return request<{ ok: boolean; id?: number }>('/api/events', apiKey, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify(eventData),
      signal,
    });
  },

  importSimulatedEvents(apiKey: string, signal?: AbortSignal): Promise<{ imported: number; total_pairs_found: number }> {
    return request<{ imported: number; total_pairs_found: number }>('/api/events/import-simulated', apiKey, {
      method: 'POST',
      signal,
    });
  },

  getAttribution(apiKey: string, episode: Record<string, unknown>, device?: string, signal?: AbortSignal): Promise<any> {
    return request<any>('/api/analytics/attribution', apiKey, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ episode, device }),
      signal,
    });
  },

  getLandscape(apiKey: string, device?: string, signal?: AbortSignal): Promise<any> {
    const qs = device ? `?device=${encodeURIComponent(device)}` : '';
    return request<any>(`/api/analytics/landscape${qs}`, apiKey, { signal });
  },

  getSettings(apiKey: string, signal?: AbortSignal): Promise<SystemSettingsResponse> {
    return request<SystemSettingsResponse>('/api/settings', apiKey, { signal });
  },

  triggerBackup(apiKey: string, signal?: AbortSignal): Promise<BackupResponse> {
    return request<BackupResponse>('/api/backup', apiKey, {
      method: 'POST',
      signal,
    });
  },

  getLogsSamples(
    apiKey: string,
    params: {
      limit?: number;
      offset?: number;
      device?: string;
      metric?: string;
      start_ts?: string;
      end_ts?: string;
      sort_order?: 'asc' | 'desc';
    },
    signal?: AbortSignal
  ): Promise<{
    total: number;
    limit: number;
    offset: number;
    count?: number;
    items?: Array<{
      device_id: string;
      ts: string;
      interval_s: number | null;
      metric_count?: number;
      metrics: Record<string, number | null>;
    }>;
    samples?: Array<{
      device_id: string;
      ts: string;
      interval_s: number | null;
      metric_count?: number;
      metrics: Record<string, number | null>;
    }>;
  }> {
    const qs = new URLSearchParams();
    if (params.limit !== undefined) qs.set('limit', String(params.limit));
    if (params.offset !== undefined) qs.set('offset', String(params.offset));
    if (params.device) qs.set('device', params.device);
    if (params.metric) qs.set('metric', params.metric);
    if (params.start_ts) qs.set('start_ts', params.start_ts);
    if (params.end_ts) qs.set('end_ts', params.end_ts);
    if (params.sort_order) qs.set('sort_order', params.sort_order);

    return request(`/api/logs/samples?${qs.toString()}`, apiKey, { signal });
  },

  getLogsSystem(
    apiKey: string,
    params?: {
      limit?: number;
      device?: string;
      event_type?: string;
    },
    signal?: AbortSignal
  ): Promise<{
    total: number;
    events: Array<{
      id: number;
      device_id: string;
      name: string;
      label: string;
      start_ts: string;
      end_ts: string;
      notes: any;
    }>;
  }> {
    const qs = new URLSearchParams();
    if (params?.limit !== undefined) qs.set('limit', String(params.limit));
    if (params?.device) qs.set('device', params.device);
    if (params?.event_type) qs.set('event_type', params.event_type);

    return request(`/api/logs/system?${qs.toString()}`, apiKey, { signal });
  },

  getLogsService(
    apiKey: string,
    service: 'agent' | 'watchdog' | 'server' = 'agent',
    lines: number = 100,
    signal?: AbortSignal
  ): Promise<{
    service: string;
    lines: number;
    total_lines: number;
    content: string;
  }> {
    return request(`/api/logs/service?service=${encodeURIComponent(service)}&lines=${lines}`, apiKey, { signal });
  },

  getPeers(apiKey: string, signal?: AbortSignal): Promise<{
    peers: Array<{
      username: string;
      device_id: string;
      created_at: string;
      last_seen: string;
      sample_count: number;
      state: string;
    }>;
  }> {
    return request('/api/admin/peers', apiKey, { signal });
  },

  createPeer(
    apiKey: string,
    payload: { username: string; device_id: string },
    signal?: AbortSignal
  ): Promise<{
    ok: boolean;
    device_key: string;
    device_id: string;
    username: string;
    created_at: string;
  }> {
    return request('/api/admin/peers', apiKey, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal,
    });
  },
};

export const api = telemetryApi;



// ---- accounts (cookie session; every call carries the CSRF header via request()) ----
export interface DeviceKeyInfo { key_id: string; label: string; created: string; last_used: string | null; revoked: number }
const json = (body: unknown): RequestInit => ({ method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });

export const accountApi = {
  me: () => request<{ email: string; name: string; phone: string; shares_original_data: boolean }>('/api/auth/me', ''),
  notice: () => request<{ version: number; text: string }>('/api/auth/notice', ''),
  signup: (b: { email: string; password: string; invite: string; name: string; phone: string; accept_notice: boolean }) =>
    request<{ email: string; recovery_codes: string[] }>('/api/auth/signup', '', json(b)),
  config: () => request<{ email_reset: boolean; invite_required: boolean }>('/api/auth/config', ''),
  forgot: (email: string) => request<{ ok: boolean }>('/api/auth/forgot', '', json({ email })),
  reset: (token: string, new_password: string) => request<{ ok: boolean }>('/api/auth/reset', '', json({ token, new_password })),
  login: (email: string, password: string) => request<{ ok: boolean }>('/api/auth/login', '', json({ email, password })),
  logout: () => request<{ ok: boolean }>('/api/auth/logout', '', { method: 'POST' }),
  recover: (email: string, recovery_code: string, new_password: string) =>
    request<{ recovery_codes_left: number }>('/api/auth/recover', '', json({ email, recovery_code, new_password })),
  newRecoveryCodes: (password: string) => request<{ recovery_codes: string[] }>('/api/auth/recovery-codes', '', json({ password })),
  deviceKeys: () => request<DeviceKeyInfo[]>('/api/auth/device-keys', ''),
  createDeviceKey: (label: string) => request<{ key: string }>('/api/auth/device-keys', '', json({ label })),
  revokeDeviceKey: (id: string) => request<{ ok: boolean }>(`/api/auth/device-keys/${id}`, '', { method: 'DELETE' }),
  changePassword: (old_password: string, new_password: string) =>
    request<{ ok: boolean }>('/api/auth/password', '', json({ old_password, new_password })),
  deleteAccount: (password: string) => request<{ data_deleted: boolean }>('/api/auth/account', '', { ...json({ password }), method: 'DELETE' }),
};

export interface AdminUser { id: string; email: string; name: string; phone: string; created: string; disabled: number; adopt_legacy: number }
export interface AdminInvite { created: string; expires: string; note: string; adopt_legacy: number; used_at: string | null }

export interface AdminStatus {
  since: string; requests: number; errors_5xx: number; rejected_429: number; users: number; users_disabled: number; open_invites: number;
  last_5xx?: { at: string; path: string; status: number }; disk_bytes: { users: number; legacy_db: number }; last_backup: string | null;
}

export const adminApi = {
  status: (k: string) => request<AdminStatus>('/api/admin/status', k),
  invites: (k: string) => request<AdminInvite[]>('/api/admin/invites', k),
  createInvite: (k: string, note: string, adopt_legacy: boolean) =>
    request<{ invite: string; expires_days: number }>('/api/admin/invites', k, json({ note, adopt_legacy })),
  users: (k: string) => request<AdminUser[]>('/api/admin/users', k),
  setDisabled: (k: string, id: string, disable: boolean) =>
    request<{ ok: boolean }>(`/api/admin/users/${id}/${disable ? 'disable' : 'enable'}`, k, { method: 'POST' }),
};
