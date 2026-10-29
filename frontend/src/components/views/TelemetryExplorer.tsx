import React, { useState, useEffect, useRef, useMemo } from 'react';
import ReactECharts from 'echarts-for-react';
import { useTelemetry } from '../../hooks/useTelemetry';
import { useAuth } from '../../hooks/useAuth';
import { telemetryApi } from '../../services/api';
import type { TelemetrySeriesResponse } from '../../types/api';
import { LoadingState } from '../common/LoadingState';
import { ErrorState } from '../common/ErrorState';
import { EmptyState } from '../common/EmptyState';
import { Button } from '../common/Button';
import { AnomalyLandscape } from '../device/AnomalyLandscape';
import { getActiveThemeColors } from '../../utils/themeHelper';
import {
  Search,
  Box,
  Check,
} from 'lucide-react';

interface MetricPreset {
  id: string;
  name: string;
  metrics: string[];
  description: string;
}

const PRESETS: MetricPreset[] = [
  {
    id: 'cpu_mem',
    name: 'CPU & memory',
    metrics: ['cpu.percent_total', 'mem.percent'],
    description: 'System-wide processor utilization and physical memory percentages',
  },
  {
    id: 'network',
    name: 'Network rates',
    metrics: ['net.bytes_sent_delta', 'net.bytes_recv_delta'],
    description: 'Transmitted and received bandwidth derived across collection intervals',
  },
  {
    id: 'diskio',
    name: 'Disk throughput',
    metrics: ['diskio.read_bytes_delta', 'diskio.write_bytes_delta'],
    description: 'Storage read and write rate in bytes per second',
  },
  {
    id: 'sockets',
    name: 'Connections & procs',
    metrics: ['conn.established', 'proc.total'],
    description: 'Active established TCP sockets and total process counts',
  },
];

const VALID_RANGES = [
  { value: '15m', label: '15 minutes' },
  { value: '1h', label: '1 hour' },
  { value: '6h', label: '6 hours' },
  { value: '24h', label: '24 hours' },
  { value: '7d', label: '7 days' },
  { value: 'all', label: 'All recorded' },
];

export const TelemetryExplorer: React.FC = () => {
  const { selectedDevice, catalog, devices } = useTelemetry();
  const { apiKey } = useAuth();

  const [activePreset, setActivePreset] = useState<string>('cpu_mem');
  const [selectedMetrics, setSelectedMetrics] = useState<string[]>([
    'cpu.percent_total',
    'mem.percent',
  ]);
  const [range, setRange] = useState<string>('1h');
  const [view3D, setView3D] = useState<boolean>(false);
  const [searchFilter, setSearchFilter] = useState<string>('');

  const [seriesData, setSeriesData] = useState<TelemetrySeriesResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  const abortControllerRef = useRef<AbortController | null>(null);

  const activeDevice = devices.find((d) => d.device_id === selectedDevice) || devices[0];
  const now = Date.now();
  const lastSampleMs = activeDevice?.last_sample ? new Date(activeDevice.last_sample).getTime() : 0;
  const isOnline = lastSampleMs > 0 && now - lastSampleMs < 120000;

  // Filter catalog
  const supportedMetrics = useMemo(() => {
    return catalog.filter((m) => m.is_supported_by_os !== false);
  }, [catalog]);

  const filteredCatalog = useMemo(() => {
    if (!searchFilter.trim()) return supportedMetrics;
    const q = searchFilter.toLowerCase();
    return supportedMetrics.filter(
      (m) => m.key.toLowerCase().includes(q) || m.label.toLowerCase().includes(q)
    );
  }, [supportedMetrics, searchFilter]);

  // Group metrics
  const metricGroups = useMemo(() => {
    const groups: Record<string, typeof supportedMetrics> = {};
    for (const m of filteredCatalog) {
      const g = m.key.split('.')[0] || 'other';
      if (!groups[g]) groups[g] = [];
      groups[g].push(m);
    }
    return groups;
  }, [filteredCatalog]);

  const toggleMetric = (key: string) => {
    setActivePreset('custom');
    if (selectedMetrics.includes(key)) {
      if (selectedMetrics.length > 1) {
        setSelectedMetrics(selectedMetrics.filter((m) => m !== key));
      }
    } else {
      if (selectedMetrics.length < 8) {
        setSelectedMetrics([...selectedMetrics, key]);
      }
    }
  };

  // Fetch series
  useEffect(() => {
    if (!selectedDevice || !apiKey || selectedMetrics.length === 0) return;

    if (abortControllerRef.current) {
      abortControllerRef.current.abort();
    }
    const controller = new AbortController();
    abortControllerRef.current = controller;

    setLoading(true);
    setError(null);

    telemetryApi
      .getTelemetrySeries(apiKey, {
        device: selectedDevice,
        metrics: selectedMetrics,
        range,
        downsample: 'auto',
        signal: controller.signal,
      })
      .then((data: TelemetrySeriesResponse) => {
        setSeriesData(data);
        setLoading(false);
      })
      .catch((err: any) => {
        if (err.name === 'AbortError') return;
        setError(err.message || 'Error loading telemetry series');
        setLoading(false);
      });

    return () => controller.abort();
  }, [selectedDevice, apiKey, selectedMetrics, range]);

  // ECharts Config with tokens
  const getEChartsOption = () => {
    if (!seriesData || seriesData.timestamps.length === 0) return {};

    const colors = getActiveThemeColors(isOnline ? 'online' : 'offline');
    const colorPalette = [
      colors.sig,
      colors.vio,
      colors.amb,
      colors.rest,
      '#38bdf8',
      '#c084fc',
      '#34d399',
    ];

    const formattedTimes = seriesData.timestamps.map((t) => {
      const d = new Date(t);
      return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    });

    const series = selectedMetrics.map((metricKey, idx) => {
      const color = colorPalette[idx % colorPalette.length];
      const vals = seriesData.series[metricKey] || [];
      const meta = catalog.find((m) => m.key === metricKey);
      const label = meta ? meta.label : metricKey;
      const unit = meta ? meta.unit : '';

      return {
        name: label,
        type: 'line',
        smooth: true,
        showSymbol: seriesData.point_count <= 40,
        symbolSize: 4,
        data: vals,
        connectNulls: false, // preserves explicit gaps without fake zeros
        lineStyle: { width: 2, color },
        itemStyle: { color },
        areaStyle: {
          color: {
            type: 'linear',
            x: 0,
            y: 0,
            x2: 0,
            y2: 1,
            colorStops: [
              { offset: 0, color: `${color}28` },
              { offset: 1, color: `${color}00` },
            ],
          },
        },
        tooltip: {
          valueFormatter: (value: unknown) => {
            if (value === null || value === undefined) return 'Gap / Missing';
            const num = Number(value);
            return `${num.toFixed(1)} ${unit}`;
          },
        },
      };
    });

    return {
      backgroundColor: 'transparent',
      animationDuration: 400,
      tooltip: {
        trigger: 'axis',
        backgroundColor: colors.gl,
        borderColor: colors.ln,
        borderWidth: 1,
        padding: 12,
        textStyle: { color: colors.tx, fontFamily: 'Segoe UI, system-ui, sans-serif', fontSize: 12 },
        axisPointer: {
          type: 'cross',
          lineStyle: { color: colors.vio, width: 1, type: 'dashed' },
        },
      },
      legend: {
        type: 'scroll',
        textStyle: { color: colors.mu, fontFamily: 'Segoe UI, system-ui, sans-serif', fontSize: 12 },
        top: 0,
        icon: 'circle',
      },
      grid: {
        left: '2%',
        right: '2%',
        bottom: '12%',
        top: '12%',
        containLabel: true,
      },
      xAxis: {
        type: 'category',
        boundaryGap: false,
        data: formattedTimes,
        axisLine: { lineStyle: { color: colors.ln } },
        axisLabel: { color: colors.mu, fontFamily: 'Segoe UI, system-ui, sans-serif', fontSize: 11 },
      },
      yAxis: {
        type: 'value',
        splitLine: {
          lineStyle: {
            color: 'rgba(233,237,251,0.08)',
            type: 'dashed',
          },
        },
        axisLabel: { color: colors.mu, fontFamily: 'Segoe UI, system-ui, sans-serif', fontSize: 11 },
      },
      dataZoom: [
        {
          type: 'inside',
          start: 0,
          end: 100,
          zoomOnMouseWheel: true,
        },
        {
          type: 'slider',
          start: 0,
          end: 100,
          height: 16,
          bottom: '1%',
          borderColor: 'transparent',
          backgroundColor: colors.gl,
          fillerColor: 'rgba(139,124,255,0.15)',
          handleStyle: { color: colors.vio, borderColor: colors.vio },
          textStyle: { color: colors.mu, fontFamily: 'Segoe UI, system-ui, sans-serif', fontSize: 10 },
        },
      ],
      series,
    };
  };

  return (
    <div className="w-full max-w-7xl mx-auto px-6 py-10 space-y-10">
      {/* Top Controls & Presets */}
      <section className="flex flex-col md:flex-row items-start md:items-center justify-between gap-6 pb-6 border-b border-[var(--ln)]">
        <div className="space-y-1.5">
          <h1 className="font-light text-[clamp(28px,4vw,44px)] leading-[1.05] tracking-[-0.035em] text-[var(--tx)] sora">
            Metrics explorer
          </h1>
          <p className="text-sm text-[var(--mu)]">
            Chart any reading from {activeDevice?.device_id || 'this laptop'} over time. Missing data shows as a gap, never as zero.
          </p>
        </div>

        {/* View Mode & Range Presets */}
        <div className="flex items-center gap-3 flex-wrap max-w-full">
          <div className="inline-flex max-w-full overflow-x-auto p-1 rounded-full border border-[var(--ln)] bg-[var(--gl)]">
            {VALID_RANGES.map((r) => (
              <button
                key={r.value}
                onClick={() => setRange(r.value)}
                className={`px-3 py-1 rounded-full text-xs font-medium border-none cursor-pointer whitespace-nowrap ${
                  range === r.value
                    ? 'bg-[var(--tx)] text-[var(--bg)]'
                    : 'text-[var(--mu)] bg-transparent hover:text-[var(--tx)]'
                }`}
              >
                {r.label}
              </button>
            ))}
          </div>

          <Button
            size="sm"
            onClick={() => setView3D(!view3D)}
            title="Toggle between 2D time series and 3D ribbon landscape"
          >
            <Box className="w-3.5 h-3.5" />
            <span>{view3D ? '2D chart' : '3D ribbons'}</span>
          </Button>
        </div>
      </section>

      {/* Main Workspace Layout */}
      <div className="grid grid-cols-1 lg:grid-cols-[280px_1fr] gap-8 items-start">
        {/* Left Rail: Metric Picker */}
        <aside className="p-5 rounded-[22px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md space-y-5">
          <div className="space-y-3">
            <span className="text-xs text-[var(--mu)] uppercase tracking-wider block font-medium">
              Common presets
            </span>
            <div className="space-y-1.5">
              {PRESETS.map((p) => (
                <button
                  key={p.id}
                  onClick={() => {
                    setActivePreset(p.id);
                    setSelectedMetrics(p.metrics);
                  }}
                  className={`w-full px-3.5 py-2.5 rounded-xl text-left text-xs font-medium transition-colors border-none cursor-pointer flex items-center justify-between ${
                    activePreset === p.id
                      ? 'bg-[var(--tx)] text-[var(--bg)]'
                      : 'text-[var(--tx)] bg-transparent hover:bg-[var(--ln)]'
                  }`}
                >
                  <span>{p.name}</span>
                  {activePreset === p.id && <Check className="w-3.5 h-3.5" />}
                </button>
              ))}
            </div>
          </div>

          {/* Search Metric */}
          <div className="space-y-2 pt-2 border-t border-[var(--ln)]">
            <span className="text-xs text-[var(--mu)] uppercase tracking-wider block font-medium">
              Select metrics ({selectedMetrics.length}/8)
            </span>
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-[var(--mu)] absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchFilter}
                onChange={(e) => setSearchFilter(e.target.value)}
                placeholder="Search metrics..."
                className="w-full pl-9 pr-3 py-1.5 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-xs text-[var(--tx)] placeholder:text-[var(--mu)] focus:outline-none focus:border-[var(--vio)]"
              />
            </div>
          </div>

          {/* Metric Group Accordion */}
          <div className="max-h-[380px] overflow-y-auto space-y-4 pr-1">
            {Object.keys(metricGroups).map((group) => (
              <div key={group} className="space-y-1.5">
                <span className="text-[11px] text-[var(--mu)] uppercase tracking-wider font-mono">
                  {group}
                </span>
                <div className="space-y-1">
                  {metricGroups[group].map((m) => {
                    const isChecked = selectedMetrics.includes(m.key);
                    return (
                      <button
                        key={m.key}
                        onClick={() => toggleMetric(m.key)}
                        className={`w-full px-2.5 py-1.5 rounded-lg text-left text-xs transition-colors border-none cursor-pointer flex items-center justify-between gap-2 ${
                          isChecked
                            ? 'bg-[var(--vio)]/20 text-[var(--tx)] font-medium'
                            : 'text-[var(--mu)] bg-transparent hover:text-[var(--tx)] hover:bg-[var(--ln)]/50'
                        }`}
                      >
                        <span className="truncate">{m.label}</span>
                        {isChecked && <Check className="w-3 h-3 text-[var(--vio)] flex-none" />}
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </div>
        </aside>

        {/* Main Chart Area */}
        <main className="p-6 rounded-[24px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md min-h-[520px] flex flex-col justify-center">
          {loading && !seriesData ? (
            <LoadingState message="Loading time-series telemetry observations..." rows={3} />
          ) : error && !seriesData ? (
            <ErrorState message={error} />
          ) : view3D ? (
            <div className="w-full h-[520px]">
              <AnomalyLandscape
                selectedMetrics={selectedMetrics}
                range={range}
                seriesData={seriesData}
              />
            </div>
          ) : seriesData && seriesData.timestamps.length > 0 ? (
            <div className="w-full space-y-3">
              <div className="flex items-center justify-between text-xs text-[var(--mu)] px-2">
                <span>{seriesData.point_count} observations plotted without interpolation</span>
                {!isOnline && (
                  <span className="text-[var(--rest)]">Host offline • Showing last recorded telemetry</span>
                )}
              </div>
              <ReactECharts
                option={getEChartsOption()}
                style={{ height: '460px', width: '100%' }}
                notMerge={true}
              />
            </div>
          ) : (
            <EmptyState
              title="No observations in range"
              message="No telemetry points were recorded within this time window. Try extending the query range above."
            />
          )}
        </main>
      </div>
    </div>
  );
};
