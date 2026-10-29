import React, { useState, useEffect, useCallback, useTransition } from 'react';
import { useAuth } from '../../hooks/useAuth';
import { useTelemetry } from '../../hooks/useTelemetry';
import { telemetryApi, downloadCsv } from '../../services/api';
import { Drawer } from '../common/Drawer';
import { Button } from '../common/Button';
import { StatusDot } from '../common/StatusDot';
import { EmptyState } from '../common/EmptyState';
import { LoadingState } from '../common/LoadingState';
import { formatLocalTime } from '../../utils/formatters';
import {
  FileText,
  Terminal,
  Download,
  RefreshCw,
  ChevronLeft,
  ChevronRight,
  Radio,
} from 'lucide-react';

export const LogsView: React.FC = () => {
  const { apiKey } = useAuth();
  const { devices, selectedDevice, setSelectedDevice, latestTelemetry } = useTelemetry();
  const [activeTab, setActiveTab] = useState<'samples' | 'services'>('samples');

  // Samples state
  const [samples, setSamples] = useState<any[]>([]);
  const [samplesTotal, setSamplesTotal] = useState(0);
  const [samplesLoading, setSamplesLoading] = useState(false);
  const [samplesPage, setSamplesPage] = useState(0);
  const [samplesLimit] = useState(50);
  const [selectedMetric, setSelectedMetric] = useState('');
  const [sortOrder, setSortOrder] = useState<'desc' | 'asc'>('desc');
  const [selectedSampleDetails, setSelectedSampleDetails] = useState<any | null>(null);

  // Service Logs state
  const [serviceName, setServiceName] = useState<'agent' | 'watchdog' | 'server'>('agent');
  const [serviceLines, setServiceLines] = useState(100);
  const [serviceLog, setServiceLog] = useState<{ lines: number; total_lines: number; content: string } | null>(null);
  const [serviceLoading, setServiceLoading] = useState(false);
  const [liveTail, setLiveTail] = useState(false);

  const [, startTransition] = useTransition();

  // Load raw samples
  const fetchSamples = useCallback(async () => {
    if (!apiKey) return;
    setSamplesLoading(true);
    try {
      const res = await telemetryApi.getLogsSamples(apiKey, {
        limit: samplesLimit,
        offset: samplesPage * samplesLimit,
        device: selectedDevice === 'all' ? undefined : selectedDevice,
        metric: selectedMetric || undefined,
        sort_order: sortOrder,
      });
      const rawItems = res.items || res.samples || [];
      startTransition(() => {
        setSamples(rawItems);
        setSamplesTotal(res.total ?? rawItems.length);
      });
    } catch (err) {
      console.error('Failed fetching raw samples:', err);
    } finally {
      setSamplesLoading(false);
    }
  }, [apiKey, samplesLimit, samplesPage, selectedDevice, selectedMetric, sortOrder]);

  // Load service logs
  const fetchServiceLogs = useCallback(async () => {
    if (!apiKey) return;
    setServiceLoading(true);
    try {
      const res = await telemetryApi.getLogsService(apiKey, serviceName, serviceLines);
      startTransition(() => {
        setServiceLog(res);
      });
    } catch (err) {
      console.error('Failed fetching service logs:', err);
    } finally {
      setServiceLoading(false);
    }
  }, [apiKey, serviceName, serviceLines]);

  useEffect(() => {
    if (activeTab === 'samples') {
      fetchSamples();
    } else {
      fetchServiceLogs();
    }
  }, [activeTab, fetchSamples, fetchServiceLogs]);

  // Live-tail auto-refresh effect
  useEffect(() => {
    if (activeTab !== 'services' || !liveTail) return;
    const interval = setInterval(fetchServiceLogs, 4000);
    return () => clearInterval(interval);
  }, [activeTab, liveTail, fetchServiceLogs]);

  const handleExportCsv = () => {
    if (!apiKey) return;
    const qs = new URLSearchParams();
    qs.set('format', 'csv');
    qs.set('limit', '1000');
    if (selectedDevice && selectedDevice !== 'all') qs.set('device', selectedDevice);
    if (selectedMetric) qs.set('metric', selectedMetric);
    qs.set('sort_order', sortOrder);

    const url = `/api/logs/samples?${qs.toString()}`;
    void downloadCsv(url, apiKey, 'habitus-readings.csv');
  };

  const totalPages = Math.ceil(samplesTotal / samplesLimit) || 1;

  // Only what the page can know: it is being served, and the newest sample is fresh. The supervisor has no status endpoint, so its card shows the log only.
  const agentUp = latestTelemetry?.status === 'online';
  const servicesInfo: { name: 'agent' | 'server' | 'watchdog'; title: string; desc: string; status?: 'online' | 'offline'; label: string }[] = [
    {
      name: 'agent',
      title: 'Telemetry agent',
      desc: 'Samples about 75 readings every few seconds (15 s by default) and sends them to the server.',
      status: agentUp ? 'online' : 'offline',
      label: agentUp ? 'Reporting' : 'Not reporting',
    },
    {
      name: 'server',
      title: 'Server',
      desc: 'Receives and stores the readings, and serves this website.',
      status: 'online',
      label: 'Running',
    },
    {
      name: 'watchdog',
      title: 'Supervisor',
      desc: 'Every 30 s checks that the server, agent, alert monitor and samplers are running, and restarts any that stopped. The monitor and samplers write their own logs to server_data.',
      label: 'Log only',
    },
  ];

  return (
    <div className="w-full max-w-6xl mx-auto px-6 py-12 md:py-16 space-y-12">
      {/* Top Header & Tab Pill */}
      <section className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-6 pb-6 border-b border-[var(--ln)]">
        <div className="space-y-2">
          <h1 className="font-light text-[clamp(32px,5vw,56px)] leading-[1.05] tracking-[-0.035em] text-[var(--tx)] sora">
            Telemetry and logs
          </h1>
          <p className="text-[var(--mu)] text-base">
            The raw readings stored for each device, and the logs of the services that collect them.
          </p>
        </div>

        {/* Tab Switcher */}
        <div className="inline-flex p-1 rounded-full border border-[var(--ln)] bg-[var(--gl)]">
          <button
            onClick={() => setActiveTab('samples')}
            className={`px-4 py-1.5 rounded-full text-xs font-medium border-none cursor-pointer flex items-center gap-2 ${
              activeTab === 'samples'
                ? 'bg-[var(--tx)] text-[var(--bg)]'
                : 'text-[var(--mu)] bg-transparent hover:text-[var(--tx)]'
            }`}
          >
            <FileText className="w-3.5 h-3.5" />
            <span>Raw samples ({samplesTotal.toLocaleString()})</span>
          </button>
          <button
            onClick={() => setActiveTab('services')}
            className={`px-4 py-1.5 rounded-full text-xs font-medium border-none cursor-pointer flex items-center gap-2 ${
              activeTab === 'services'
                ? 'bg-[var(--tx)] text-[var(--bg)]'
                : 'text-[var(--mu)] bg-transparent hover:text-[var(--tx)]'
            }`}
          >
            <Terminal className="w-3.5 h-3.5" />
            <span>Service logs</span>
          </button>
        </div>
      </section>

      {/* Tab 1: Raw Samples Table */}
      {activeTab === 'samples' && (
        <section className="space-y-6">
          {/* Controls Bar */}
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="flex items-center gap-3 flex-wrap">
              <select
                value={selectedDevice}
                onChange={(e) => setSelectedDevice(e.target.value)}
                className="px-3.5 py-1.5 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-xs text-[var(--tx)] focus:outline-none focus:border-[var(--vio)] cursor-pointer"
              >
                <option value="all" className="bg-[var(--bg)]">All devices</option>
                {devices.map((d) => (
                  <option key={d.device_id} value={d.device_id} className="bg-[var(--bg)]">
                    {d.device_id}
                  </option>
                ))}
              </select>

              <select
                value={sortOrder}
                onChange={(e) => setSortOrder(e.target.value as 'asc' | 'desc')}
                className="px-3.5 py-1.5 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-xs text-[var(--tx)] focus:outline-none focus:border-[var(--vio)] cursor-pointer"
              >
                <option value="desc" className="bg-[var(--bg)]">Newest first</option>
                <option value="asc" className="bg-[var(--bg)]">Oldest first</option>
              </select>

              <input
                type="text"
                value={selectedMetric}
                onChange={(e) => setSelectedMetric(e.target.value)}
                placeholder="Filter by metric key (e.g. cpu.percent_total)"
                className="px-3.5 py-1.5 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-xs text-[var(--tx)] placeholder:text-[var(--mu)] focus:outline-none focus:border-[var(--vio)] min-w-[240px]"
              />
            </div>

            <div className="flex items-center gap-2">
              <Button size="sm" onClick={handleExportCsv} title="Download CSV dataset">
                <Download className="w-3.5 h-3.5" />
                <span>Export CSV</span>
              </Button>
              <Button size="sm" variant="round" onClick={fetchSamples} title="Refresh table">
                <RefreshCw className={`w-3.5 h-3.5 ${samplesLoading ? 'animate-spin' : ''}`} />
              </Button>
            </div>
          </div>

          {/* Hairline Table Container */}
          <div className="rounded-[20px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md overflow-hidden">
            {samplesLoading && samples.length === 0 ? (
              <div className="p-8">
                <LoadingState message="Loading telemetry samples..." rows={3} />
              </div>
            ) : samples.length === 0 ? (
              <EmptyState
                title="No samples found"
                message="No telemetry points match the selected filters or host device."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs border-collapse">
                  <thead>
                    <tr className="border-b border-[var(--ln)] text-[var(--mu)] bg-[var(--gl)]/50">
                      <th className="py-3 px-4 font-normal">Timestamp</th>
                      <th className="py-3 px-4 font-normal">Host device</th>
                      <th className="py-3 px-4 font-normal">Interval</th>
                      <th className="py-3 px-4 font-normal">CPU load</th>
                      <th className="py-3 px-4 font-normal">RAM used</th>
                      <th className="py-3 px-4 font-normal">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--ln)] text-[var(--tx)]">
                    {samples.map((row, idx) => {
                      const cpu = row.metrics ? row.metrics['cpu.percent_total'] : null;
                      const mem = row.metrics ? row.metrics['mem.percent'] : null;

                      return (
                        <tr
                          key={idx}
                          onClick={() => setSelectedSampleDetails(row)}
                          className="hover:bg-[var(--gl)]/60 cursor-pointer transition-colors"
                        >
                          <td className="py-3 px-4 font-mono text-[var(--mu)]">
                            {formatLocalTime(row.ts)}
                          </td>
                          <td className="py-3 px-4 font-medium">{row.device_id}</td>
                          <td className="py-3 px-4 tabular-nums">
                            {row.interval_s ? `${row.interval_s.toFixed(1)} s` : '15.0 s'}
                          </td>
                          <td className="py-3 px-4 tabular-nums">
                            {cpu !== null && cpu !== undefined ? `${Number(cpu).toFixed(1)}%` : '—'}
                          </td>
                          <td className="py-3 px-4 tabular-nums">
                            {mem !== null && mem !== undefined ? `${Number(mem).toFixed(1)}%` : '—'}
                          </td>
                          <td className="py-3 px-4">
                            <button
                              type="button"
                              onClick={(e) => { e.stopPropagation(); setSelectedSampleDetails(row); }}
                              className="text-[var(--vio)] hover:underline bg-transparent border-none p-0 cursor-pointer text-inherit"
                            >
                              Inspect JSON
                            </button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}

            {/* Pagination footer */}
            <div className="p-3 border-t border-[var(--ln)] flex items-center justify-between text-xs text-[var(--mu)] bg-[var(--gl)]/30">
              <span>
                Page {samplesPage + 1} of {totalPages} ({samplesTotal.toLocaleString()} total)
              </span>
              <div className="flex items-center gap-1.5">
                <button
                  onClick={() => setSamplesPage(Math.max(0, samplesPage - 1))}
                  disabled={samplesPage === 0}
                  className="p-1 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-[var(--tx)] disabled:opacity-30 cursor-pointer disabled:cursor-not-allowed"
                >
                  <ChevronLeft className="w-3.5 h-3.5" />
                </button>
                <button
                  onClick={() => setSamplesPage(Math.min(totalPages - 1, samplesPage + 1))}
                  disabled={samplesPage >= totalPages - 1}
                  className="p-1 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-[var(--tx)] disabled:opacity-30 cursor-pointer disabled:cursor-not-allowed"
                >
                  <ChevronRight className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          </div>
        </section>
      )}

      {/* Tab 2: Service Logs & Status */}
      {activeTab === 'services' && (
        <section className="space-y-8">
          {/* Services Overview Cards */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {servicesInfo.map((s) => (
              <button
                key={s.name}
                onClick={() => setServiceName(s.name)}
                className={`p-5 rounded-2xl border text-left transition-all cursor-pointer ${
                  serviceName === s.name
                    ? 'border-[var(--tx)] bg-[var(--gl)] shadow-md'
                    : 'border-[var(--ln)] bg-[var(--gl)]/50 hover:bg-[var(--gl)]'
                }`}
              >
                <div className="flex items-center justify-between mb-2">
                  <div className="flex items-center gap-2">
                    {s.status && <StatusDot status={s.status} size={8} />}
                    <b className="font-normal text-base text-[var(--tx)] sora">{s.title}</b>
                  </div>
                  <span className="text-[11px] font-mono uppercase" style={{ color: s.status === 'offline' ? 'var(--amb)' : s.status ? 'var(--sig)' : 'var(--mu)' }}>{s.label}</span>
                </div>
                <p className="text-xs text-[var(--mu)] leading-relaxed">{s.desc}</p>
              </button>
            ))}
          </div>

          {/* Console Output Terminal */}
          <div className="rounded-[24px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md overflow-hidden space-y-0">
            {/* Terminal Header */}
            <div className="p-4 border-b border-[var(--ln)] flex flex-wrap items-center justify-between gap-3 bg-[var(--gl)]/60">
              <div className="flex items-center gap-2.5">
                <Terminal className="w-4 h-4 text-[var(--vio)]" />
                <span className="text-xs font-mono text-[var(--tx)]">
                  {serviceName}.log ({serviceLog?.total_lines || 0} lines)
                </span>
              </div>

              <div className="flex items-center gap-3">
                <button
                  onClick={() => setLiveTail(!liveTail)}
                  className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-medium border border-[var(--ln)] transition-colors cursor-pointer ${
                    liveTail
                      ? 'bg-[var(--sig)] text-[var(--bg)]'
                      : 'bg-[var(--gl)] text-[var(--mu)] hover:text-[var(--tx)]'
                  }`}
                >
                  <Radio className={`w-3 h-3 ${liveTail ? 'animate-pulse' : ''}`} />
                  <span>Live tail</span>
                </button>

                <select
                  value={serviceLines}
                  onChange={(e) => setServiceLines(Number(e.target.value))}
                  className="px-2.5 py-1 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-xs text-[var(--tx)] focus:outline-none"
                >
                  <option value={50} className="bg-[var(--bg)]">50 lines</option>
                  <option value={100} className="bg-[var(--bg)]">100 lines</option>
                  <option value={200} className="bg-[var(--bg)]">200 lines</option>
                  <option value={500} className="bg-[var(--bg)]">500 lines</option>
                </select>

                <Button size="sm" variant="round" onClick={fetchServiceLogs} title="Refresh logs">
                  <RefreshCw className={`w-3.5 h-3.5 ${serviceLoading ? 'animate-spin' : ''}`} />
                </Button>
              </div>
            </div>

            {/* Log Output Body */}
            <div className="p-5 max-h-[500px] overflow-y-auto font-mono text-xs leading-relaxed text-[var(--tx)]/90 bg-black/40">
              {serviceLoading && !serviceLog ? (
                <div className="text-[var(--mu)] animate-pulse">Streaming daemon log lines...</div>
              ) : !serviceLog || !serviceLog.content ? (
                <div className="text-[var(--mu)]">No log output recorded for this service.</div>
              ) : (
                <pre className="whitespace-pre-wrap font-mono select-text">
                  {serviceLog.content}
                </pre>
              )}
            </div>
          </div>
        </section>
      )}

      {/* Raw JSON Inspection Drawer */}
      <Drawer
        isOpen={!!selectedSampleDetails}
        onClose={() => setSelectedSampleDetails(null)}
        title="Raw observation sample"
        subtitle={selectedSampleDetails?.ts ? formatLocalTime(selectedSampleDetails.ts) : undefined}
      >
        {selectedSampleDetails && (
          <div className="space-y-4">
            <div className="flex items-center justify-between text-xs text-[var(--mu)] pb-2 border-b border-[var(--ln)]">
              <span>Device: {selectedSampleDetails.device_id}</span>
              <span>Interval: {selectedSampleDetails.interval_s || 15} s</span>
            </div>

            <div className="p-4 rounded-2xl border border-[var(--ln)] bg-black/40 font-mono text-xs text-[var(--tx)] overflow-x-auto max-h-[600px]">
              <pre>{JSON.stringify(selectedSampleDetails, null, 2)}</pre>
            </div>
          </div>
        )}
      </Drawer>
    </div>
  );
};
