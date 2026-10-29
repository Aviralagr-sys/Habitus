"""
analysis/config.py — Analytical Pipeline Parameters and Derivations.

Integrity & Parameter Rationale:
  - ALERT_THRESHOLD (tau = 0.6):
      Derived from calibration optimization to balance detection sensitivity against
      the operational requirement of <= 3 alerts per device-day on attack-free workloads.
  - PERSISTENCE_K (k = 2):
      Requires an anomaly score to remain >= tau for at least 2 consecutive 5-minute bins
      (10 minutes total duration) before raising an actionable alert. This suppresses
      transient single-bin benign bursts (such as short bursty downloads or brief CPU spikes).
  - SMOOTH_MAGNITUDE_C (c = 4.0):
      Used in the bounded smooth score transform S(z) = 1 - exp(-|z| / c).
      Ensures smooth gradient across standard deviations: z=3 -> 0.528, z=5 -> 0.714,
      z=10 -> 0.918, z=26 -> 0.999. Eliminates the artificial 3-sigma hard cap while
      keeping scores strictly bounded in [0, 1].
  - RELATIVE_SCALE_FLOOR (0.05):
      Floor for robust scale estimation: scale = max(1.4826 * MAD, 0.05 * |median|, EPSILON).
      Prevents division by zero or inflated z-scores on near-constant low-variance series.
"""

from __future__ import annotations

from typing import List, Dict

# Detection Thresholds
ALERT_THRESHOLD: float = 0.6
PERSISTENCE_K: int = 2
SMOOTH_MAGNITUDE_C: float = 4.0
LEVEL_SHIFT_TAU: float = 2.5
LEVEL_SHIFT_MIN_BINS: int = 5

# Scale & Stability Floors
RELATIVE_SCALE_FLOOR: float = 0.05
EPSILON_SCALE: float = 1e-6

# Cadence & Resampling
SAMPLING_INTERVAL_S: int = 15
BIN_CADENCE_MINUTES: int = 5
MAX_GAP_INTERPOLATE_MINUTES: int = 15

# State Machine Bin Thresholds (5-minute bins)
MIN_OBS_BASIC: int = 30           # 2.5 hours
MIN_OBS_DAILY_SARIMA: int = 576   # 48 hours (2 daily cycles)
MIN_OBS_WEEKLY_SARIMA: int = 4032 # 14 days (2 weekly cycles)

# Severity Tiers (W1)
SEVERITY_TIERS: List[str] = ["log", "investigate", "alert"]
TIER_INVESTIGATE_THRESHOLD: float = 0.40
TIER_ALERT_THRESHOLD: float = 0.60

# Key Analysis Metrics (Modelled metrics)
KEY_METRICS: List[str] = [
    "cpu.percent_total",
    "net.bytes_sent_delta",
    "net.bytes_recv_delta",
    "conn.established",
    "conn.syn_sent",
    "conn.unique_remote_hosts",
    "diskio.write_bytes_delta",
]
REQUIRED_METRICS: List[str] = KEY_METRICS

# Symmetric & Unit-Free Scoring Weights: (w_z, w_p)
# Derivation & Calibration Rationale (W1):
#   - No metric magnitude weight is below tau (0.60): every metric can reach 'alert' tier
#     on high-magnitude excursion when corroborated.
#   - Symmetric network weights: net.bytes_sent_delta and net.bytes_recv_delta both use (0.75, 0.25).
#   - Pattern Rule: Inbound-only or inbound+CPU/disk anomalies (download, software update,
#     compile/build, video stream shapes) are triaged as 'investigate' by design unless corroborated
#     by outbound bytes, connection novelty (conn.unique_remote_hosts, conn.syn_sent), or periodicity >= 0.6.
#   - Core system metrics (cpu, disk, established conns) use (0.70, 0.30).
#   - Fast network novelty metrics (syn_sent, unique_remote_hosts) use (0.80, 0.20).
METRIC_WEIGHTS: Dict[str, Tuple[float, float]] = {
    "net.bytes_sent_delta": (0.75, 0.25),
    "net.bytes_recv_delta": (0.75, 0.25),

    "cpu.percent_total": (0.70, 0.30),
    "conn.established": (0.70, 0.30),
    "conn.syn_sent": (0.80, 0.20),
    "conn.unique_remote_hosts": (0.80, 0.20),
    "diskio.read_bytes_delta": (0.70, 0.30),
    "diskio.write_bytes_delta": (0.70, 0.30),
}

