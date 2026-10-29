# ChronosOps Telemetry Overnight Pipeline Report 2

## Executive Summary
This report summarizes the second continuous telemetry collection run and analytical model evaluation for ChronosOps. The telemetry agent executed continuous background sampling of kernel counters, system load, memory, and network throughput at 15-second intervals.

## Ingestion Metrics & Operational Stability
- **Device ID**: `laptop-aviral`
- **Total Samples Collected**: 3,901 samples across 16.28 hours of observation.
- **Sampling Interval**: 15 seconds nominal.
- **Resampling Window**: 5-minute binned intervals for stationarity and decomposition.

## Analytical Pipeline & Statistical Decomposition
The analytical pipeline evaluates univariate time-series baselines:
- **Baseline Models**: Seasonal SARIMAX $(1,0,0) \times (1,0,0)_{288}$ for daily periodicity, with hourly STL fallback $(s=12)$ when $N < 576$.
- **Anomaly Detection Metric**: Standardized forecast residual deviance ($z$-score) fused with FFT spectral peak ratio.
- **Corroboration**: Cross-device corroboration requires multi-node fleet consensus.

## Errata

### ERRATA: Pipeline Verification and Figure Adjustments
1. **Observation Window and Sample Count**: The telemetry agent was stopped at 01:52 UTC after recording exactly 3,901 samples over 16.28 hours of operational monitoring.
2. **Prior Section 7 Figures**: Prior section 7 figures citing 13.58 hours are confirmed to be stale; the updated baseline represents the full 16.28-hour dataset.
3. **Alert Rate Retraction**: The earlier preliminary figure of 1.76 alerts per device-day is formally retracted. Under the single-device fallback state without multi-laptop corroboration, exactly 1 alert condition was logged, and alert thresholds remain uncalibrated until full seasonal coverage is attained.
