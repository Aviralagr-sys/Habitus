import React, { useState, useEffect, useMemo, useRef, Suspense } from 'react';
import { Canvas } from '@react-three/fiber';
import { OrbitControls, Text } from '@react-three/drei';
import * as THREE from 'three';
import ReactECharts from 'echarts-for-react';
import { useTelemetry } from '../../hooks/useTelemetry';
import { useAuth } from '../../hooks/useAuth';
import { telemetryApi } from '../../services/api';
import { Badge } from '../common/Badge';
import { EmptyState } from '../common/EmptyState';
import {
  RotateCcw,
  Layers,
  Clock,
  Zap,
  Sliders,
  X,
  ShieldAlert,
  ShieldCheck,
  Activity,
} from 'lucide-react';
import { MultivariateRibbons } from './MultivariateRibbons';


interface LandscapeData {
  status: 'ready' | 'empty';
  device_id: string;
  time_bins: string[];
  metric_groups: string[];
  matrix: number[][]; // [bins][groups]
  alert_threshold: number;
  labelled_windows: Array<{
    id: number;
    name: string;
    label: string;
    start_ts: string;
    end_ts: string;
    notes?: string;
  }>;
  reason?: string;
  message?: string;
}

interface SelectedPeak {
  timeBin: string;
  metricGroup: string;
  zScore: number;
  tier: 'alert' | 'investigate' | 'log';
  timeIdx: number;
  groupIdx: number;
  overlappingEvent?: {
    name: string;
    label: string;
    notes?: string;
  } | null;
}

interface HoveredPeak {
  timeBin: string;
  metricGroup: string;
  zScore: number;
  tier: 'alert' | 'investigate' | 'log';
}

// ---------------------------------------------------------------------------
// Real-time FPS Meter via requestAnimationFrame
// ---------------------------------------------------------------------------

function useMeasuredFps() {
  const [fpsInfo, setFpsInfo] = useState<{ fps: number; frameTimeMs: number }>({
    fps: 60,
    frameTimeMs: 16.6,
  });

  useEffect(() => {
    let animId: number;
    let lastTime = performance.now();
    let frameCount = 0;
    let accumulatedTime = 0;

    const loop = (currentTime: number) => {
      const delta = currentTime - lastTime;
      lastTime = currentTime;
      accumulatedTime += delta;
      frameCount++;

      if (accumulatedTime >= 500) {
        const avgDelta = accumulatedTime / frameCount;
        const currentFps = Math.round(1000 / avgDelta);
        setFpsInfo({
          fps: Math.min(currentFps, 144),
          frameTimeMs: Math.round(avgDelta * 10) / 10,
        });
        accumulatedTime = 0;
        frameCount = 0;
      }
      animId = requestAnimationFrame(loop);
    };

    animId = requestAnimationFrame(loop);
    return () => cancelAnimationFrame(animId);
  }, []);

  return fpsInfo;
}

// ---------------------------------------------------------------------------
// 3D Scene Components
// ---------------------------------------------------------------------------

function LandscapeBars({
  matrix,
  groups,
  timeBins,
  threshold,
  onSelectPeak,
  onHoverPeak,
  selectedPeak,
}: {
  matrix: number[][];
  groups: string[];
  timeBins: string[];
  threshold: number;
  onSelectPeak: (peak: SelectedPeak) => void;
  onHoverPeak: (peak: HoveredPeak | null) => void;
  selectedPeak: SelectedPeak | null;
}) {
  const numBins = timeBins.length;
  const numGroups = groups.length;

  // Geometry dimensions
  const barWidth = 0.22;
  const barDepth = 0.35;
  const spacingX = 0.35;
  const spacingZ = 0.55;

  const totalWidth = numBins * spacingX;
  const totalDepth = numGroups * spacingZ;
  const offsetX = -totalWidth / 2;
  const offsetZ = -totalDepth / 2;

  // Scale height dynamically to the actual data range
  const maxVal = useMemo(() => {
    let m = threshold;
    for (const row of matrix) {
      for (const v of row) {
        if (v > m) m = v;
      }
    }
    return Math.max(m, 1.0);
  }, [matrix, threshold]);

  const TARGET_MAX_HEIGHT = 2.4;
  const heightScale = TARGET_MAX_HEIGHT / maxVal;
  const thresholdY = threshold * heightScale;

  // Color helper based on z-score
  const getColor = (z: number) => {
    if (z >= threshold) return '#ef4444'; // alert red
    if (z >= 2.0) return '#f59e0b'; // investigate amber
    if (z >= 1.0) return '#06b6d4'; // mild cyan
    return '#1e293b'; // baseline dark slate
  };

  // Step for rendering time tick labels along X axis
  const timeStep = Math.max(1, Math.floor(numBins / 6));

  return (
    <group>
      {/* Thin Outline Border at Alert Threshold Height (No opaque plane) */}
      <lineSegments position={[0, thresholdY, 0]} rotation={[-Math.PI / 2, 0, 0]}>
        <edgesGeometry args={[new THREE.PlaneGeometry(totalWidth + 0.6, totalDepth + 0.6)]} />
        <lineBasicMaterial color="#ef4444" transparent opacity={0.75} />
      </lineSegments>

      {/* Thin Grid Outline Lines across the Threshold Height */}
      <gridHelper
        args={[Math.max(totalWidth, totalDepth) + 0.6, Math.min(numBins, 16), '#ef4444', '#7f1d1d']}
        position={[0, thresholdY, 0]}
      />

      {/* Axis Title: Metric Groups */}
      <Text
        position={[offsetX - 1.8, 0.05, 0]}
        rotation={[-Math.PI / 2, 0, -Math.PI / 2]}
        fontSize={0.26}
        color="#38bdf8"
        anchorX="center"
        anchorY="middle"
      >
        Metric Groups →
      </Text>

      {/* Axis Labels for Groups along Z */}
      {groups.map((grp, gIdx) => (
        <Text
          key={`label-${grp}`}
          position={[offsetX - 0.8, 0.05, offsetZ + gIdx * spacingZ]}
          rotation={[-Math.PI / 2, 0, -Math.PI / 2]}
          fontSize={0.20}
          color="#94a3b8"
          anchorX="right"
          anchorY="middle"
        >
          {grp}
        </Text>
      ))}

      {/* Time Axis Labels along X */}
      {timeBins.map((t, bIdx) => {
        if (bIdx % timeStep !== 0 && bIdx !== numBins - 1) return null;
        const d = new Date(t);
        const timeStr = d.toLocaleTimeString('en-IN', {
          timeZone: 'Asia/Kolkata',
          hour: '2-digit',
          minute: '2-digit',
        });
        return (
          <Text
            key={`time-label-${bIdx}`}
            position={[offsetX + bIdx * spacingX, 0.05, offsetZ + totalDepth + 0.5]}
            rotation={[-Math.PI / 2, 0, 0]}
            fontSize={0.18}
            color="#94a3b8"
            anchorX="center"
            anchorY="top"
          >
            {timeStr}
          </Text>
        );
      })}

      {/* Axis Title: Time */}
      <Text
        position={[0, 0.05, offsetZ + totalDepth + 1.2]}
        rotation={[-Math.PI / 2, 0, 0]}
        fontSize={0.26}
        color="#38bdf8"
        anchorX="center"
        anchorY="top"
      >
        Time (IST) →
      </Text>

      {/* Bars Grid */}
      {matrix.map((row, bIdx) =>
        row.map((val, gIdx) => {
          const height = Math.max(0.06, val * heightScale);
          const posX = offsetX + bIdx * spacingX;
          const posZ = offsetZ + gIdx * spacingZ;
          const posY = height / 2;

          const isSelected =
            selectedPeak?.timeIdx === bIdx && selectedPeak?.groupIdx === gIdx;
          const color = isSelected ? '#a855f7' : getColor(val);

          const tier: 'alert' | 'investigate' | 'log' =
            val >= threshold ? 'alert' : val >= 2.0 ? 'investigate' : 'log';

          return (
            <mesh
              key={`${bIdx}-${gIdx}`}
              position={[posX, posY, posZ]}
              onPointerOver={(e) => {
                e.stopPropagation();
                onHoverPeak({
                  timeBin: timeBins[bIdx],
                  metricGroup: groups[gIdx],
                  zScore: val,
                  tier,
                });
              }}
              onPointerOut={() => {
                onHoverPeak(null);
              }}
              onClick={(e) => {
                e.stopPropagation();
                onSelectPeak({
                  timeBin: timeBins[bIdx],
                  metricGroup: groups[gIdx],
                  zScore: val,
                  tier,
                  timeIdx: bIdx,
                  groupIdx: gIdx,
                });
              }}
            >
              <boxGeometry args={[barWidth, height, barDepth]} />
              <meshStandardMaterial
                color={color}
                roughness={0.3}
                metalness={0.2}
                emissive={isSelected ? '#7e22ce' : val >= threshold ? '#7f1d1d' : '#000000'}
                emissiveIntensity={isSelected ? 0.6 : val >= threshold ? 0.3 : 0}
              />
            </mesh>
          );
        })
      )}
    </group>
  );
}

// ---------------------------------------------------------------------------
// Main Component
// ---------------------------------------------------------------------------

export interface AnomalyLandscapeProps {
  selectedMetrics?: string[];
  range?: string;
  seriesData?: any;
}

export const AnomalyLandscape: React.FC<AnomalyLandscapeProps> = ({
  selectedMetrics,
  range,
  seriesData: _seriesData,
}) => {
  const { selectedDevice } = useTelemetry();
  const { apiKey } = useAuth();
  const fpsInfo = useMeasuredFps();

  const [loading, setLoading] = useState(true);
  const [data, setData] = useState<LandscapeData | null>(null);
  const [error, setError] = useState<string | null>(null);

  // View Controls
  const [viewMode, setViewMode] = useState<'ribbons' | 'bars' | 'heatmap'>(() => {
    try {
      const c = document.createElement('canvas');
      const supported = Boolean(c.getContext('webgl') || c.getContext('experimental-webgl'));
      const reduced =
        typeof window !== 'undefined' &&
        window.matchMedia &&
        window.matchMedia('(prefers-reduced-motion: reduce)').matches;
      if (!supported || reduced) return 'heatmap';
    } catch {
      return 'heatmap';
    }
    return 'ribbons';
  });
  const [activeGroups, setActiveGroups] = useState<Record<string, boolean>>({});
  const [timeRangeSlice, setTimeRangeSlice] = useState<number>(36); // show last N bins (default 36 = 3h)
  const [selectedPeak, setSelectedPeak] = useState<SelectedPeak | null>(null);
  const [hoveredPeak, setHoveredPeak] = useState<HoveredPeak | null>(null);
  const [resetTrigger, setResetTrigger] = useState<number>(0);

  // Synchronize timeRangeSlice with external range button clicks
  useEffect(() => {
    if (!range) return;
    switch (range) {
      case '15m':
        setTimeRangeSlice(3);
        break;
      case '1h':
        setTimeRangeSlice(12);
        break;
      case '6h':
        setTimeRangeSlice(72);
        break;
      case '24h':
        setTimeRangeSlice(288);
        break;
      case '7d':
        setTimeRangeSlice(2016);
        break;
      case 'all':
        setTimeRangeSlice(999999);
        break;
      default:
        break;
    }
  }, [range]);

  // Synchronize activeGroups with external selectedMetrics and presets
  useEffect(() => {
    if (!data?.metric_groups || !selectedMetrics || selectedMetrics.length === 0) return;

    const matchedGroups = new Set<string>();
    selectedMetrics.forEach((m) => {
      const lower = m.toLowerCase();
      if (lower.includes('cpu')) matchedGroups.add('cpu');
      if (lower.includes('mem')) matchedGroups.add('memory');
      if (lower.includes('swap')) matchedGroups.add('swap');
      if (lower.includes('disk') && (lower.includes('read') || lower.includes('in'))) matchedGroups.add('disk_read');
      if (lower.includes('disk') && (lower.includes('write') || lower.includes('out'))) matchedGroups.add('disk_write');
      if (lower.includes('net') && (lower.includes('recv') || lower.includes('in') || lower.includes('bytes_recv'))) matchedGroups.add('net_in');
      if (lower.includes('net') && (lower.includes('sent') || lower.includes('out') || lower.includes('bytes_sent'))) matchedGroups.add('net_out');
      if (lower.includes('conn') || lower.includes('socket')) matchedGroups.add('connections');
      if (lower.includes('proc')) matchedGroups.add('processes');
      if (lower.includes('load')) matchedGroups.add('load');
    });

    if (matchedGroups.size > 0) {
      const newActive: Record<string, boolean> = {};
      data.metric_groups.forEach((g) => {
        newActive[g] = matchedGroups.has(g);
      });
      setActiveGroups(newActive);
    }
  }, [selectedMetrics, data?.metric_groups]);

  const controlsRef = useRef<any>(null);

  // Fetch landscape data
  useEffect(() => {
    let active = true;
    const fetchLandscape = async () => {
      try {
        setLoading(true);
        setError(null);
        const res = await telemetryApi.getLandscape(apiKey, selectedDevice);
        if (!active) return;
        setData(res);

        // Initialize all metric groups as active
        if (res.metric_groups) {
          const init: Record<string, boolean> = {};
          res.metric_groups.forEach((g: string) => {
            init[g] = true;
          });
          setActiveGroups(init);
        }
      } catch (err: any) {
        if (!active) return;
        setError(err?.message || 'Failed to load analytical landscape.');
      } finally {
        if (active) setLoading(false);
      }
    };
    fetchLandscape();
    return () => {
      active = false;
    };
  }, [apiKey, selectedDevice]);

  // Reset Camera
  const handleResetCamera = () => {
    if (viewMode === 'ribbons') {
      setResetTrigger((c) => c + 1);
    } else if (controlsRef.current) {
      controlsRef.current.reset();
    }
  };

  // Filter matrix by time slice and active metric groups
  const filteredData = useMemo(() => {
    if (!data || data.status !== 'ready' || !data.matrix) return null;

    // Slice time bins to last N
    const totalBins = data.time_bins.length;
    const startIndex = Math.max(0, totalBins - timeRangeSlice);
    const slicedTimeBins = data.time_bins.slice(startIndex);

    // Filter metric groups
    const selectedGroupIndices: number[] = [];
    const activeGroupNames: string[] = [];
    data.metric_groups.forEach((grp, idx) => {
      if (activeGroups[grp] !== false) {
        selectedGroupIndices.push(idx);
        activeGroupNames.push(grp);
      }
    });

    const slicedMatrix = data.matrix.slice(startIndex).map((row) =>
      selectedGroupIndices.map((gIdx) => row[gIdx] || 0)
    );

    return {
      timeBins: slicedTimeBins,
      groups: activeGroupNames,
      matrix: slicedMatrix,
      threshold: data.alert_threshold || 3.5,
      startIndex,
    };
  }, [data, timeRangeSlice, activeGroups]);

  // Handle peak selection with event correlation
  const handleSelectPeak = (peak: SelectedPeak) => {
    const peakDate = new Date(peak.timeBin);
    let overlap: SelectedPeak['overlappingEvent'] = null;

    if (data?.labelled_windows) {
      for (const win of data.labelled_windows) {
        const t0 = new Date(win.start_ts);
        const t1 = new Date(win.end_ts);
        if (peakDate >= t0 && peakDate <= t1) {
          overlap = {
            name: win.name,
            label: win.label,
            notes: win.notes,
          };
          break;
        }
      }
    }

    setSelectedPeak({
      ...peak,
      overlappingEvent: overlap,
    });
  };

  // 2D ECharts Heatmap Option
  const getHeatmapOption = () => {
    if (!filteredData) return {};
    const { timeBins, groups, matrix, threshold } = filteredData;

    const heatmapData: Array<[number, number, number]> = [];
    matrix.forEach((row, bIdx) => {
      row.forEach((val, gIdx) => {
        heatmapData.push([bIdx, gIdx, val]);
      });
    });

    const formattedTimes = timeBins.map((t) => {
      const d = new Date(t);
      return d.toLocaleTimeString('en-IN', {
        timeZone: 'Asia/Kolkata',
        hour: '2-digit',
        minute: '2-digit',
      });
    });

    return {
      backgroundColor: 'transparent',
      tooltip: {
        position: 'top',
        backgroundColor: '#0b132b',
        borderColor: '#334155',
        textStyle: { color: '#f1f5f9', fontFamily: 'monospace', fontSize: 11 },
        formatter: (p: any) => {
          const [bIdx, gIdx, val] = p.data;
          const time = timeBins[bIdx];
          const grp = groups[gIdx];
          const isAlert = val >= threshold;
          return `
            <div style="font-weight:bold;margin-bottom:2px">${grp} @ ${new Date(time).toLocaleTimeString()}</div>
            <div>Robust |Z|: <b>${val.toFixed(2)}σ</b></div>
            <div>Tier: <b style="color:${isAlert ? '#f87171' : val >= 2.0 ? '#fbbf24' : '#38bdf8'}">${isAlert ? 'ALERT' : val >= 2.0 ? 'INVESTIGATE' : 'LOG'}</b></div>
          `;
        },
      },
      grid: {
        top: 20,
        bottom: 50,
        left: 90,
        right: 40,
      },
      xAxis: {
        type: 'category',
        data: formattedTimes,
        axisLine: { lineStyle: { color: '#334155' } },
        axisLabel: { color: '#64748b', fontSize: 10, fontFamily: 'monospace' },
        splitArea: { show: false },
      },
      yAxis: {
        type: 'category',
        data: groups,
        axisLine: { lineStyle: { color: '#334155' } },
        axisLabel: { color: '#94a3b8', fontSize: 11, fontFamily: 'monospace' },
        splitArea: { show: false },
      },
      visualMap: {
        min: 0,
        max: Math.max(threshold * 1.2, 5),
        calculable: true,
        orient: 'horizontal',
        left: 'center',
        bottom: 0,
        inRange: {
          color: ['#0f172a', '#0284c7', '#f59e0b', '#ef4444'],
        },
        textStyle: { color: '#64748b', fontFamily: 'monospace', fontSize: 10 },
      },
      series: [
        {
          name: 'Robust Z-Score',
          type: 'heatmap',
          data: heatmapData,
          label: { show: false },
          emphasis: {
            itemStyle: {
              shadowBlur: 10,
              shadowColor: 'rgba(0, 0, 0, 0.5)',
            },
          },
        },
      ],
    };
  };

  if (loading) {
    return (
      <div className="p-12 text-center text-xs font-mono text-[var(--mu)]">
        <div className="inline-block animate-spin w-6 h-6 border-2 border-cyan-400 border-t-transparent rounded-full mb-3"></div>
        <div>Generating Anomaly Landscape matrix (10 groups x 5-min bins)...</div>
      </div>
    );
  }

  if (error || !data || data.status === 'empty') {
    return (
      <div className="p-6">
        <EmptyState
          title="Analytical Landscape Matrix Empty"
          message={
            data?.message ||
            error ||
            'No analytical landscape observations exist yet. The background pipeline will generate the matrix once sufficient 5-min bins accumulate.'
          }
        />
      </div>
    );
  }

  return (
    <div className="space-y-4 font-mono">
      {/* View Header & Primary Controls */}
      <div className="p-4 rounded-2xl border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5">
          <Layers className="w-4 h-4 text-[var(--sig)]" />
          <span className="font-semibold text-[var(--tx)] text-xs">
            Anomaly Landscape (Analytical 3D Surface & Heatmap)
          </span>
          <Badge variant="accent" size="sm">
            Threshold τ = {data.alert_threshold.toFixed(2)}σ
          </Badge>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          {/* Mode Switcher */}
          <div className="flex items-center rounded-full border border-[var(--ln)] bg-[var(--gl)] p-0.5">
            <button
              type="button"
              onClick={() => setViewMode('ribbons')}
              className={`px-3 py-1 rounded-full text-[11px] font-medium transition-all cursor-pointer ${
                viewMode === 'ribbons'
                  ? 'bg-[var(--tx)] text-[var(--bg)] shadow-sm'
                  : 'text-[var(--mu)] hover:text-[var(--tx)]'
              }`}
            >
              3D Ribbons
            </button>
            <button
              type="button"
              onClick={() => setViewMode('bars')}
              className={`px-3 py-1 rounded-full text-[11px] font-medium transition-all cursor-pointer ${
                viewMode === 'bars'
                  ? 'bg-[var(--tx)] text-[var(--bg)] shadow-sm'
                  : 'text-[var(--mu)] hover:text-[var(--tx)]'
              }`}
            >
              3D Matrix
            </button>
            <button
              type="button"
              onClick={() => setViewMode('heatmap')}
              className={`px-3 py-1 rounded-full text-[11px] font-medium transition-all cursor-pointer ${
                viewMode === 'heatmap'
                  ? 'bg-[var(--tx)] text-[var(--bg)] shadow-sm'
                  : 'text-[var(--mu)] hover:text-[var(--tx)]'
              }`}
            >
              2D Heatmap
            </button>
          </div>

          {/* Reset Camera in 3D */}
          {(viewMode === 'ribbons' || viewMode === 'bars') && (
            <button
              type="button"
              onClick={handleResetCamera}
              className="px-3 py-1 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-[var(--tx)] hover:border-[var(--tx)] text-[11px] font-medium flex items-center gap-1.5 transition-all cursor-pointer"
              title="Reset 3D camera view"
            >
              <RotateCcw className="w-3 h-3" />
              <span>Reset Camera</span>
            </button>
          )}

          {/* Performance Reporter Measured via requestAnimationFrame */}
          <span className="text-[10px] text-[var(--mu)] font-mono flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-[var(--gl)] border border-[var(--ln)]">
            <span className="w-1.5 h-1.5 rounded-full bg-[var(--sig)] animate-pulse"></span>
            <span>{fpsInfo.fps} FPS ({fpsInfo.frameTimeMs}ms)</span>
          </span>
        </div>
      </div>

      {/* Colour Legend Bar & Hover Values Display */}
      <div className="p-3 rounded-xl border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-sm flex flex-wrap items-center justify-between gap-3 text-xs">
        {/* Colour Legend */}
        <div className="flex items-center gap-3 flex-wrap">
          <span className="text-[var(--mu)] font-semibold text-[11px]">Legend:</span>
          <div className="flex items-center gap-1.5">
            <div className="w-3 h-3 rounded-sm bg-[#1e293b] border border-[var(--ln)]"></div>
            <span className="text-[10px] text-[var(--mu)]">&lt; 1.0σ (Baseline)</span>
          </div>
          <div className="flex items-center gap-1.5">
            <div className="w-3 h-3 rounded-sm bg-[#06b6d4]"></div>
            <span className="text-[10px] text-[var(--sig)]">1.0 – 2.0σ (Mild)</span>
          </div>
          <div className="flex items-center gap-1.5">
            <div className="w-3 h-3 rounded-sm bg-[#f59e0b]"></div>
            <span className="text-[10px] text-amber-300">2.0 – {data.alert_threshold.toFixed(1)}σ (Investigate)</span>
          </div>
          <div className="flex items-center gap-1.5">
            <div className="w-3 h-3 rounded-sm bg-[#ef4444]"></div>
            <span className="text-[10px] text-rose-300">&ge; {data.alert_threshold.toFixed(1)}σ (Alert)</span>
          </div>
          <div className="flex items-center gap-1.5 ml-2 pl-2 border-l border-[var(--ln)]">
            <div className="w-3 h-0.5 bg-[#ef4444] border-t border-dashed border-rose-400"></div>
            <span className="text-[10px] text-[var(--rest)]">Threshold Grid (3.5σ)</span>
          </div>
        </div>

        {/* Hover Values HUD */}
        <div className="flex items-center gap-2 ml-auto text-[11px]">
          {hoveredPeak ? (
            <div className="flex items-center gap-2 px-2.5 py-1 rounded-full bg-[var(--gl)] border border-[var(--ln)] text-[var(--tx)]">
              <Activity className="w-3.5 h-3.5 text-[var(--sig)]" />
              <span>
                <strong>{hoveredPeak.metricGroup}</strong> @{' '}
                {new Date(hoveredPeak.timeBin).toLocaleTimeString()} IST:
              </span>
              <span className="font-bold text-amber-300">
                |Z| = {hoveredPeak.zScore.toFixed(2)}σ
              </span>
              <Badge
                variant={
                  hoveredPeak.tier === 'alert'
                    ? 'offline'
                    : hoveredPeak.tier === 'investigate'
                    ? 'stale'
                    : 'default'
                }
                size="sm"
              >
                {hoveredPeak.tier.toUpperCase()}
              </Badge>
            </div>
          ) : (
            <span className="text-[10px] text-[var(--mu)] italic">
              Hover ribbon or bar for instant values
            </span>
          )}
        </div>
      </div>

      {/* Metric Group Filter Toggles */}
      <div className="p-3 rounded-xl border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-sm flex flex-wrap items-center gap-2 text-[11px]">
        <Sliders className="w-3.5 h-3.5 text-[var(--mu)]" />
        <span className="text-[var(--mu)] font-semibold mr-1">Groups:</span>
        {data.metric_groups.map((grp) => {
          const isOn = activeGroups[grp] !== false;
          return (
            <button
              key={grp}
              type="button"
              onClick={() =>
                setActiveGroups((prev) => ({
                  ...prev,
                  [grp]: !isOn,
                }))
              }
              className={`px-2.5 py-1 rounded-full border transition-all cursor-pointer text-[10px] font-mono ${
                isOn
                  ? 'bg-[var(--tx)] text-[var(--bg)] border-transparent font-bold'
                  : 'bg-transparent border-[var(--ln)] text-[var(--mu)] line-through hover:border-[var(--tx)]'
              }`}
            >
              {grp}
            </button>
          );
        })}

        {/* Time Slice Range Select */}
        <div className="ml-auto flex items-center gap-1.5 text-[10px] text-[var(--mu)]">
          <Clock className="w-3 h-3 text-[var(--mu)]" />
          <span>Span:</span>
          <select
            value={timeRangeSlice}
            onChange={(e) => setTimeRangeSlice(Number(e.target.value))}
            className="px-2.5 py-1 rounded-full border border-[var(--ln)] bg-[var(--gl)] text-[var(--tx)] text-[10px] cursor-pointer focus:outline-none"
          >
            <option value={12}>Last 1h (12 bins)</option>
            <option value={24}>Last 2h (24 bins)</option>
            <option value={36}>Last 3h (36 bins)</option>
            <option value={72}>Last 6h (72 bins)</option>
            <option value={144}>Last 12h (144 bins)</option>
            <option value={288}>Last 24h (288 bins)</option>
          </select>
        </div>
      </div>

      {/* Main Visualizer Area & Peak Side Panel */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
        {/* Visualizer Canvas */}
        <div className={selectedPeak ? 'lg:col-span-8' : 'lg:col-span-12'}>
          {viewMode === 'ribbons' && filteredData ? (
            <div className="relative w-full">
              <MultivariateRibbons
                matrix={filteredData.matrix}
                groups={filteredData.groups}
                timeBins={filteredData.timeBins}
                threshold={filteredData.threshold}
                activeGroups={activeGroups}
                onSelectPeak={handleSelectPeak}
                onHoverPeak={setHoveredPeak}
                resetTrigger={resetTrigger}
              />
              <div className="absolute bottom-3.5 right-3.5 z-20 px-3 py-1.5 rounded-full bg-[var(--gl)] border border-[var(--ln)] text-[10.5px] font-mono text-[var(--mu)] backdrop-blur-md pointer-events-none shadow-md">
                Drag to orbit • Scroll to zoom • Hover/Click peak
              </div>
            </div>
          ) : viewMode === 'bars' && filteredData ? (
            <div className="relative w-full h-[500px] rounded-2xl overflow-hidden border border-[var(--ln)] bg-black/40">
              <Canvas
                camera={{ position: [5, 6, 9], fov: 45 }}
                className="w-full h-full cursor-grab active:cursor-grabbing"
              >
                <ambientLight intensity={0.7} />
                <directionalLight position={[10, 15, 10]} intensity={1.1} />
                <pointLight position={[-8, -5, -8]} intensity={0.3} color="#06b6d4" />

                <OrbitControls
                  ref={controlsRef}
                  enableDamping
                  dampingFactor={0.08}
                  maxPolarAngle={Math.PI / 2.05}
                  minDistance={3}
                  maxDistance={25}
                />

                <Suspense fallback={null}>
                  <LandscapeBars
                    matrix={filteredData.matrix}
                    groups={filteredData.groups}
                    timeBins={filteredData.timeBins}
                    threshold={filteredData.threshold}
                    onSelectPeak={handleSelectPeak}
                    onHoverPeak={setHoveredPeak}
                    selectedPeak={selectedPeak}
                  />
                </Suspense>
              </Canvas>
              <div className="absolute bottom-2 left-2 z-10 px-2.5 py-1 rounded-full bg-[var(--gl)] border border-[var(--ln)] text-[10px] text-[var(--mu)] backdrop-blur-md pointer-events-none">
                Drag to orbit • Scroll to zoom • Hover bar for values • Click peak to inspect
              </div>
            </div>
          ) : (
            <div className="relative w-full h-[500px] rounded-2xl overflow-hidden border border-[var(--ln)] bg-black/40 p-2">
              <ReactECharts
                option={getHeatmapOption()}
                style={{ height: '100%', width: '100%' }}
                notMerge={true}
                lazyUpdate={true}
              />
              <div className="absolute bottom-2 left-2 z-10 px-2.5 py-1 rounded-full bg-[var(--gl)] border border-[var(--ln)] text-[10px] text-[var(--mu)] backdrop-blur-md pointer-events-none">
                Hover cell for robust |z| details
              </div>
            </div>
          )}
        </div>


        {/* Selected Peak Inspection Side Panel */}
        {selectedPeak && (
          <div className="lg:col-span-4 p-4 rounded-xl border border-[var(--ln)] bg-[var(--bg)]/90 backdrop-blur-md space-y-3 font-mono text-xs">
            <div className="flex items-center justify-between pb-2 border-b border-[var(--ln)]">
              <div className="flex items-center gap-1.5 font-bold text-[var(--tx)]">
                <Zap className="w-4 h-4 text-[var(--amb)]" />
                <span>Peak Inspection</span>
              </div>
              <button
                type="button"
                onClick={() => setSelectedPeak(null)}
                className="text-[var(--mu)] hover:text-[var(--tx)] cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-2">
              <div className="flex justify-between items-center">
                <span className="text-[var(--mu)]">Metric Group:</span>
                <span className="font-bold text-[var(--sig)]">{selectedPeak.metricGroup}</span>
              </div>

              <div className="flex justify-between items-center">
                <span className="text-[var(--mu)]">Timestamp:</span>
                <span className="text-[var(--tx)] text-[11px]">
                  {new Date(selectedPeak.timeBin).toLocaleTimeString()} IST
                </span>
              </div>

              <div className="flex justify-between items-center">
                <span className="text-[var(--mu)]">Robust |Z| Score:</span>
                <span className="font-bold text-[var(--tx)]">{selectedPeak.zScore.toFixed(2)}σ</span>
              </div>

              <div className="flex justify-between items-center">
                <span className="text-[var(--mu)]">Severity Tier:</span>
                <Badge
                  variant={
                    selectedPeak.tier === 'alert'
                      ? 'offline'
                      : selectedPeak.tier === 'investigate'
                      ? 'stale'
                      : 'online'
                  }
                  size="sm"
                >
                  {selectedPeak.tier.toUpperCase()}
                </Badge>
              </div>

              {/* Overlapping Activity / Event Attribution Verdict */}
              <div className="pt-2 border-t border-[var(--ln)]">
                <div className="text-[10px] text-[var(--mu)] uppercase font-semibold mb-1">
                  Correlated Context
                </div>
                {selectedPeak.overlappingEvent ? (
                  <div className="p-2.5 rounded-lg border border-purple-500/40 bg-purple-950/30 text-purple-200 text-[11px] space-y-1">
                    <div className="flex items-center gap-1.5 font-bold">
                      <ShieldCheck className="w-3.5 h-3.5 text-[var(--vio)]" />
                      <span>{selectedPeak.overlappingEvent.name}</span>
                    </div>
                    <div className="text-[10px] text-purple-300/80">
                      Classification: {selectedPeak.overlappingEvent.label}
                    </div>
                    {selectedPeak.overlappingEvent.notes && (
                      <div className="text-[10px] text-[var(--mu)] italic">
                        "{selectedPeak.overlappingEvent.notes}"
                      </div>
                    )}
                  </div>
                ) : (
                  <div className="p-2.5 rounded-lg border border-amber-500/30 bg-amber-950/20 text-amber-300 text-[11px] flex items-start gap-2">
                    <ShieldAlert className="w-3.5 h-3.5 shrink-0 mt-0.5 text-[var(--amb)]" />
                    <div>
                      <div className="font-semibold">Unexplained Candidate</div>
                      <div className="text-[10px] text-[var(--mu)] mt-0.5">
                        No user activity logged during this interval. Requires investigation.
                      </div>
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
