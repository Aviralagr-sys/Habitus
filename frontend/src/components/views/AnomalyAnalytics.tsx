import React, { useState } from 'react';
import ReactECharts from 'echarts-for-react';
import { useTelemetry } from '../../hooks/useTelemetry';
import { LoadingState } from '../common/LoadingState';
import { ErrorState } from '../common/ErrorState';
import { EmptyState } from '../common/EmptyState';
import { Drawer } from '../common/Drawer';
import { getActiveThemeColors } from '../../utils/threeHelper';
export const AnomalyAnalytics: React.FC = () => {
  const { selectedDevice, analyticsStatus, loading, error, refresh, devices, advisories, monitorStatus } = useTelemetry();
  const [selectedAnomalyDrawer, setSelectedAnomalyDrawer] = useState<{
    time: string;
    score: number;
    zScore: number | null;
    fft: number | null;
    explanation: string;
  } | null>(null);

  const activeDevice = devices.find((d) => d.device_id === selectedDevice) || devices[0];
  const colors = getActiveThemeColors();
  const spikeAlerts = advisories.filter((a) => a.spike && a.device_id === activeDevice?.device_id).length;

  // The live detector works from the monitor alone, so this is shown whether or not the daily model has produced scores.
  const liveDetector = (
    <section className="p-5 rounded-2xl border border-[var(--ln)] bg-[var(--gl)] space-y-2">
      <div className="flex items-center justify-between gap-3">
        <h2 className="text-base font-normal text-[var(--tx)] sora">Live spike detector</h2>
        <span className="text-xs font-mono text-[var(--mu)]">
          {!monitorStatus ? 'status unavailable' : monitorStatus.running ? `running · ${spikeAlerts} open` : 'monitor stopped'}
        </span>
      </div>
      <p className="text-xs text-[var(--mu)] leading-relaxed">
        On every monitor check, each reading is compared with this device&apos;s own last 6 hours, and an unusual, sustained jump raises an alert on its own. It needs no model to be built first. See{' '}
        <a href="#/security" className="underline text-[var(--tx)]">Security, Resource anomalies</a> for the history and the limits for each metric.
      </p>
    </section>
  );

  if (loading && !analyticsStatus) {
    return <LoadingState message="Loading the daily-pattern model..." rows={4} />;
  }

  if (error && !analyticsStatus) {
    return <ErrorState message={error} onRetry={() => void refresh()} />;
  }

  if (!analyticsStatus) {
    return (
      <div className="w-full max-w-6xl mx-auto px-6 py-12 space-y-8">
        <EmptyState
          title="No daily-pattern scores for this device"
          message="The slower daily-pattern model has produced nothing for this device yet, or this server is older than this page (restart the Habitus services). The live spike detector does not depend on it."
        />
        {liveDetector}
      </div>
    );
  }

  const {
    pipeline,
    has_usable_scores,
    peer_usable_count,
    corroboration_status,
    timeline,
    latest_score,
  } = analyticsStatus;

  const validTimelinePoints = timeline.filter(
    (t) => t.anomaly_score !== null && !isNaN(t.anomaly_score)
  );

  // Time-aligned stacked ECharts options
  const getStackedOptions = () => {
    if (validTimelinePoints.length === 0) return {};

    const times = validTimelinePoints.map((t) => {
      const d = new Date(t.ts);
      return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    });
    const scores = validTimelinePoints.map((t) => t.anomaly_score);
    const zScores = validTimelinePoints.map((t) => t.z_score);
    const fftPeaks = validTimelinePoints.map((t) => t.fft_peak_strength);

    return {
      backgroundColor: 'transparent',
      tooltip: {
        trigger: 'axis',
        backgroundColor: colors.gl,
        borderColor: colors.ln,
        textStyle: { color: colors.tx, fontFamily: 'Segoe UI, system-ui, sans-serif', fontSize: 12 },
        axisPointer: {
          type: 'cross',
          lineStyle: { color: colors.vio, width: 1, type: 'dashed' },
        },
        formatter: (params: any) => {
          if (!params || !params.length) return '';
          const idx = params[0].dataIndex;
          const pt = validTimelinePoints[idx];
          const utcStr = pt ? new Date(pt.ts).toUTCString() : '';
          let res = `<div style="font-size:11px;color:${colors.mu};margin-bottom:4px;">${params[0].axisValue} (UTC: ${utcStr})</div>`;
          params.forEach((p: any) => {
            res += `<div style="display:flex;justify-content:space-between;gap:12px;font-size:11px;"><span style="color:${p.color};">${p.seriesName}:</span><b>${typeof p.value === 'number' ? p.value.toFixed(3) : p.value}</b></div>`;
          });
          return res;
        },
      },
      legend: {
        textStyle: { color: colors.mu, fontFamily: 'Segoe UI, system-ui, sans-serif', fontSize: 11 },
        top: 0,
        icon: 'circle',
      },
      grid: [
        { left: '3%', right: '3%', top: '8%', height: '24%', containLabel: true },
        { left: '3%', right: '3%', top: '38%', height: '24%', containLabel: true },
        { left: '3%', right: '3%', top: '68%', height: '24%', containLabel: true },
      ],
      xAxis: [
        {
          type: 'category',
          gridIndex: 0,
          data: times,
          axisLine: { lineStyle: { color: colors.ln } },
          axisLabel: { show: false },
        },
        {
          type: 'category',
          gridIndex: 1,
          data: times,
          axisLine: { lineStyle: { color: colors.ln } },
          axisLabel: { show: false },
        },
        {
          type: 'category',
          gridIndex: 2,
          data: times,
          axisLine: { lineStyle: { color: colors.ln } },
          axisLabel: { color: colors.mu, fontFamily: 'Segoe UI, system-ui, sans-serif', fontSize: 10 },
        },
      ],
      yAxis: [
        {
          gridIndex: 0,
          type: 'value',
          name: 'Anomaly score',
          nameTextStyle: { color: colors.mu, fontSize: 10 },
          splitLine: { lineStyle: { color: 'rgba(233,237,251,0.08)', type: 'dashed' } },
          axisLabel: { color: colors.mu, fontSize: 10 },
        },
        {
          gridIndex: 1,
          type: 'value',
          name: 'Forecast |Z|',
          nameTextStyle: { color: colors.mu, fontSize: 10 },
          splitLine: { lineStyle: { color: 'rgba(233,237,251,0.08)', type: 'dashed' } },
          axisLabel: { color: colors.mu, fontSize: 10 },
        },
        {
          gridIndex: 2,
          type: 'value',
          name: 'FFT strength',
          nameTextStyle: { color: colors.mu, fontSize: 10 },
          splitLine: { lineStyle: { color: 'rgba(233,237,251,0.08)', type: 'dashed' } },
          axisLabel: { color: colors.mu, fontSize: 10 },
        },
      ],
      series: [
        {
          name: 'Composite anomaly score',
          type: 'line',
          xAxisIndex: 0,
          yAxisIndex: 0,
          data: scores,
          smooth: true,
          lineStyle: { color: colors.sig, width: 2 },
          areaStyle: { color: 'rgba(110,231,208,0.12)' },
          markLine: {
            symbol: 'none',
            data: [
              {
                yAxis: 0.6,
                name: 'Decision threshold',
                lineStyle: { color: colors.rest, type: 'dashed', width: 1.5 },
                label: { formatter: 'Threshold (0.60)', color: colors.rest, fontSize: 10, position: 'insideEndTop' },
              },
            ],
          },
        },
        {
          name: 'SARIMA standardized residual',
          type: 'line',
          xAxisIndex: 1,
          yAxisIndex: 1,
          data: zScores,
          smooth: true,
          lineStyle: { color: colors.vio, width: 2 },
          areaStyle: { color: 'rgba(139,124,255,0.12)' },
        },
        {
          name: 'FFT spectral peak',
          type: 'line',
          xAxisIndex: 2,
          yAxisIndex: 2,
          data: fftPeaks,
          smooth: true,
          lineStyle: { color: colors.amb, width: 2 },
          areaStyle: { color: 'rgba(255,180,84,0.12)' },
        },
      ],
    };
  };

  return (
    <div className="w-full max-w-6xl mx-auto px-6 py-12 md:py-16 space-y-16">
      {/* Top Heading */}
      <section className="space-y-3 pb-8 border-b border-[var(--ln)]">
        <h1 className="font-light text-[clamp(32px,5vw,56px)] leading-[1.05] tracking-[-0.035em] text-[var(--tx)] sora">
          Anomaly analytics
        </h1>
        <p className="text-[var(--mu)] text-lg max-w-2xl leading-relaxed">
          Two detectors watch {activeDevice?.device_id || 'this laptop'}. The live spike detector runs on every monitor check. This page shows the slower one: a daily-pattern model (SARIMA, or an hourly STL baseline early on) that scores each 5-minute window.
        </p>
      </section>

      {liveDetector}

      {/* Honest Operational State Banners */}
      <div className="space-y-3">
        {analyticsStatus.status === 'stale' && (
          <div className="p-4 rounded-2xl border border-[var(--amb)]/40 bg-[var(--amb)]/10 text-[var(--amb)] flex items-center justify-between text-sm">
            <span><strong>Out of date:</strong> the daily-pattern scores were last refreshed over 30 minutes ago, so they describe an earlier window. The live spike detector is not affected.</span>
            <span className="font-mono text-xs px-2.5 py-1 rounded-full bg-[var(--amb)]/20">out of date</span>
          </div>
        )}

        {(!has_usable_scores || analyticsStatus.status === 'insufficient_history') && (
          <div className="p-4 rounded-2xl border border-[var(--vio)]/40 bg-[var(--vio)]/10 text-[var(--tx)] flex items-center justify-between text-sm">
            <span><strong>Still learning:</strong> there is not enough history for usable daily-pattern scores yet. The live spike detector is not affected.</span>
            <span className="font-mono text-xs px-2.5 py-1 rounded-full bg-[var(--vio)]/20 text-[var(--vio)]">learning</span>
          </div>
        )}

        {pipeline?.state === 'fallback_only' && (
          <div className="p-4 rounded-2xl border border-[var(--ln)] bg-[var(--gl)] text-[var(--mu)] flex items-center justify-between text-sm">
            <span><strong>Hourly baseline for now:</strong> the full daily cycle needs 48 hours of history. Until then scores use a simpler hourly baseline and are less certain.</span>
            <span className="font-mono text-xs px-2.5 py-1 rounded-full bg-[var(--gl)] text-[var(--mu)] border border-[var(--ln)]">less certain</span>
          </div>
        )}

        {(peer_usable_count <= 1 || corroboration_status === 'insufficient_fleet_devices') && (
          <div className="p-4 rounded-2xl border border-[var(--ln)] bg-[var(--gl)] text-[var(--mu)] flex items-center justify-between text-sm">
            <span><strong>One device:</strong> only one device is reporting, so scores are not compared across devices. With two or more, a change seen everywhere counts as routine and one seen on a single device counts for more.</span>
            <span className="font-mono text-xs px-2.5 py-1 rounded-full bg-[var(--gl)] text-[var(--mu)] border border-[var(--ln)]">one device</span>
          </div>
        )}
      </div>

      {/* Tiers Legend */}
      <section className="grid grid-cols-1 md:grid-cols-3 gap-4">
        <div className="p-4 rounded-2xl border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md flex items-center gap-3.5">
          <span className="w-2.5 h-2.5 rounded-full bg-[var(--mu)]" />
          <div>
            <span className="text-sm font-medium text-[var(--tx)] block">Log tier (&lt; 0.40)</span>
            <span className="text-xs text-[var(--mu)]">Ordinary variation, kept for history.</span>
          </div>
        </div>

        <div className="p-4 rounded-2xl border border-[var(--amb)]/30 bg-[var(--gl)] backdrop-blur-md flex items-center gap-3.5">
          <span className="w-2.5 h-2.5 rounded-full bg-[var(--amb)]" />
          <div>
            <span className="text-sm font-medium text-[var(--amb)] block">Investigate tier (0.40 – 0.59)</span>
            <span className="text-xs text-[var(--mu)]">Worth a look: updates, builds, or a burst of traffic.</span>
          </div>
        </div>

        <div className="p-4 rounded-2xl border border-[var(--rest)]/30 bg-[var(--gl)] backdrop-blur-md flex items-center gap-3.5">
          <span className="w-2.5 h-2.5 rounded-full bg-[var(--rest)]" />
          <div>
            <span className="text-sm font-medium text-[var(--rest)] block">Alert tier (≥ 0.60)</span>
            <span className="text-xs text-[var(--mu)]">Likely not routine: sustained mining, beaconing or large uploads.</span>
          </div>
        </div>
      </section>

      {/* Summary Metrics Band */}
      <section className="grid grid-cols-2 md:grid-cols-4 gap-0 border-t border-[var(--ln)] pt-2">
        <div className="p-6 pl-0 border-b md:border-b-0 border-[var(--ln)]">
          <span className="text-xs text-[var(--mu)] block mb-1">Latest score</span>
          <h3 className="text-3xl font-light tabular-nums text-[var(--tx)] sora">
            {latest_score !== null ? latest_score.toFixed(3) : '—'}
          </h3>
          <span className="text-xs text-[var(--sig)] mt-1 block">
            {has_usable_scores ? 'From the daily-pattern model' : 'No score yet'}
          </span>
        </div>

        <div className="p-6 md:border-l border-b md:border-b-0 border-[var(--ln)]">
          <span className="text-xs text-[var(--mu)] block mb-1">Forecast residual</span>
          <h3 className="text-3xl font-light tabular-nums text-[var(--tx)] sora">
            {timeline.length > 0 && timeline[timeline.length - 1].z_score !== null
              ? timeline[timeline.length - 1].z_score?.toFixed(2)
              : '—'}
          </h3>
          <span className="text-xs text-[var(--mu)] mt-1 block">Miss vs. the forecast, in std. devs</span>
        </div>

        <div className="p-6 md:border-l border-[var(--ln)]">
          <span className="text-xs text-[var(--mu)] block mb-1">Periodicity peak</span>
          <h3 className="text-3xl font-light tabular-nums text-[var(--tx)] sora">
            {timeline.length > 0 && timeline[timeline.length - 1].fft_peak_strength !== null
              ? timeline[timeline.length - 1].fft_peak_strength?.toFixed(2)
              : '—'}
          </h3>
          <span className="text-xs text-[var(--mu)] mt-1 block">How regular the leftover error is</span>
        </div>

        <div className="p-6 md:border-l border-[var(--ln)]">
          <span className="text-xs text-[var(--mu)] block mb-1">Devices compared</span>
          <h3 className="text-3xl font-light tabular-nums text-[var(--tx)] sora">
            {peer_usable_count}
          </h3>
          <span className="text-xs text-[var(--mu)] mt-1 block truncate">
            {corroboration_status.replace(/_/g, ' ')}
          </span>
        </div>
      </section>

      {/* 3 Stacked Time-Aligned Chart Lanes */}
      <section className="space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-xl font-normal text-[var(--tx)] sora">
            Score, forecast error and periodicity
          </h2>
          <span className="text-xs text-[var(--mu)]">
            5-minute windows, alert line at 0.60 | Times in your local time zone (UTC in the tooltip)
          </span>
        </div>

        <div className="p-6 rounded-[24px] border border-[var(--ln)] bg-[var(--gl)] backdrop-blur-md">
          {validTimelinePoints.length > 0 ? (
            <ReactECharts
              option={getStackedOptions()}
              style={{ height: '540px', width: '100%' }}
              notMerge={true}
              onEvents={{
                click: (params: any) => {
                  const idx = params.dataIndex;
                  const pt = validTimelinePoints[idx];
                  if (pt) {
                    setSelectedAnomalyDrawer({
                      time: new Date(pt.ts).toLocaleString(),
                      score: pt.anomaly_score ?? 0,
                      zScore: pt.z_score ?? null,
                      fft: pt.fft_peak_strength ?? null,
                      explanation:
                        (pt.anomaly_score ?? 0) >= 0.6
                          ? 'The forecast error and the regular, repeating pattern were both high in this window.'
                          : 'Within the normal range for this time of day.',
                    });
                  }
                },
              }}
            />
          ) : (
            <EmptyState
              title="No scored windows yet"
              message={pipeline ? `Windows are still being collected: ${pipeline.valid_bins} of ${pipeline.total_required_bins} for the daily model.` : 'Windows are still being collected.'}
            />
          )}
        </div>
      </section>

      {/* How the scores are made */}
      <section className="space-y-6">
        <h2 className="text-xl font-normal text-[var(--tx)] sora">
          How the scores are made
        </h2>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
          <div className="p-5 rounded-2xl border border-[var(--ln)] bg-[var(--gl)] space-y-2">
            <b className="font-normal text-sm text-[var(--tx)] sora block">1. Resample</b>
            <p className="text-xs text-[var(--mu)] leading-relaxed">
              15-second samples are averaged into 5-minute windows. A gap longer than 15 minutes stays a gap; it is never filled with zeros.
            </p>
          </div>

          <div className="p-5 rounded-2xl border border-[var(--ln)] bg-[var(--gl)] space-y-2">
            <div className="flex items-center justify-between">
              <b className="font-normal text-sm text-[var(--tx)] sora">2. Forecast</b>
              <span className="text-xs text-[var(--sig)] font-mono">
                {pipeline ? `${pipeline.valid_bins} / ${pipeline.total_required_bins}` : '—'}
              </span>
            </div>
            <p className="text-xs text-[var(--mu)] leading-relaxed">
              The daily-pattern model ({pipeline?.model_order || 'SARIMA'}) predicts each window. With less than 48 hours of history an hourly STL baseline is used instead.
            </p>
          </div>

          <div className="p-5 rounded-2xl border border-[var(--ln)] bg-[var(--gl)] space-y-2">
            <b className="font-normal text-sm text-[var(--tx)] sora block">3. Periodicity</b>
            <p className="text-xs text-[var(--mu)] leading-relaxed">
              A frequency analysis (FFT) of the forecast error picks out work that repeats on a schedule, such as beaconing or mining.
            </p>
          </div>

          <div className="p-5 rounded-2xl border border-[var(--ln)] bg-[var(--gl)] space-y-2">
            <div className="flex items-center justify-between">
              <b className="font-normal text-sm text-[var(--tx)] sora">4. Compare devices</b>
              <span className="text-xs text-[var(--mu)]">{peer_usable_count} {peer_usable_count === 1 ? 'device' : 'devices'}</span>
            </div>
            <p className="text-xs text-[var(--mu)] leading-relaxed">
              A change on every device is treated as routine (an update, say); one seen on a single device counts for more.
            </p>
          </div>
        </div>
      </section>

      {/* Anomaly Inspection Drawer */}
      <Drawer
        isOpen={!!selectedAnomalyDrawer}
        onClose={() => setSelectedAnomalyDrawer(null)}
        title="Anomaly window analysis"
        subtitle={selectedAnomalyDrawer?.time}
      >
        {selectedAnomalyDrawer && (
          <div className="space-y-6 text-sm text-[var(--mu)]">
            <div className="space-y-3">
              <div className="flex justify-between py-2 border-b border-[var(--ln)]">
                <span>Anomaly score</span>
                <span className="text-[var(--tx)] font-medium tabular-nums">
                  {selectedAnomalyDrawer.score.toFixed(3)}
                </span>
              </div>
              <div className="flex justify-between py-2 border-b border-[var(--ln)]">
                <span>Forecast error (z-score)</span>
                <span className="text-[var(--tx)] font-medium tabular-nums">
                  {selectedAnomalyDrawer.zScore?.toFixed(2) ?? 'N/A'}
                </span>
              </div>
              <div className="flex justify-between py-2 border-b border-[var(--ln)]">
                <span>FFT spectral peak</span>
                <span className="text-[var(--tx)] font-medium tabular-nums">
                  {selectedAnomalyDrawer.fft?.toFixed(2) ?? 'N/A'}
                </span>
              </div>
            </div>

            <div className="p-4 rounded-2xl border border-[var(--ln)] bg-[var(--gl)] text-xs text-[var(--tx)] leading-relaxed">
              <strong className="block mb-1 text-[var(--mu)]">What this means:</strong>
              {selectedAnomalyDrawer.explanation}
            </div>
          </div>
        )}
      </Drawer>
    </div>
  );
};
