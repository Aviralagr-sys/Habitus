"""
analysis/real_data_report.py — Real-data Alert Rate and Quantile Diagnostics.

Performs empirical distribution analysis on real telemetry observations:
  - Observation hours and 5-minute bin counts
  - Pipeline baseline warm-up state
  - |z| empirical quantiles (50th, 90th, 99th, 99.9th)
  - Fraction of points with |z| > 3.0 (heavy-tail verification)
  - Alert frequency per hour and per device-day with persistence k >= 2 and de-duplication
  - Top alerting metrics breakdown

Writes data/processed/real_data_alert_rate.json.
Strictly read-only on live SQLite database (mode=ro).
"""

from __future__ import annotations

import argparse
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np
import pandas as pd
import sqlite3

from analysis.config import ALERT_THRESHOLD, PERSISTENCE_K
from analysis.baseline_sarima import get_pipeline_state
from analysis.score import transform_z_to_score

logging.basicConfig(level=logging.INFO, format="[real_data_report] %(levelname)s: %(message)s")
logger = logging.getLogger(__name__)


def generate_real_data_alert_report(
    db_path: Path = Path("server_data/telemetry.db"),
    processed_dir: Path = Path("data/processed"),
    out_file: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    Computes real-data alert rate metrics and saves to JSON.
    """
    out_path = out_file or (processed_dir / "real_data_alert_rate.json")
    out_path.parent.mkdir(parents=True, exist_ok=True)

    # 1. Query live database read-only
    db_uri = f"file:{db_path.resolve().as_posix()}?mode=ro"
    devices = []
    with sqlite3.connect(db_uri, uri=True) as conn:
        c = conn.cursor()
        for r in c.execute("SELECT device_id FROM devices ORDER BY device_id").fetchall():
            devices.append(r[0])

    if not devices:
        logger.warning(f"No devices found in database {db_path}.")
        report = {"generated_at": datetime.now(timezone.utc).isoformat(), "devices": {}}
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        return report

    report_devices: Dict[str, Any] = {}

    for dev in devices:
        score_file = processed_dir / f"{dev}_anomaly_scores.parquet"
        if not score_file.exists():
            logger.warning(f"Scores parquet missing for {dev} at {score_file}")
            continue

        df_scores = pd.read_parquet(score_file)
        if df_scores.empty:
            continue

        unique_ts = np.sort(df_scores["ts"].unique())
        bin_count = len(unique_ts)
        obs_hours = float(bin_count * 5.0 / 60.0)

        # Pipeline state
        state_info = get_pipeline_state(bin_count)
        pipeline_state = state_info.get("state", "fallback_only")

        # |z| empirical quantiles
        z_valid = df_scores["z_score"].dropna().values
        abs_z = np.abs(z_valid)

        if len(abs_z) > 0:
            q50 = float(round(float(np.quantile(abs_z, 0.50)), 4))
            q90 = float(round(float(np.quantile(abs_z, 0.90)), 4))
            q99 = float(round(float(np.quantile(abs_z, 0.99)), 4))
            q999 = float(round(float(np.quantile(abs_z, 0.999)), 4))
            frac_gt_3 = float(round(float(np.mean(abs_z > 3.0)), 4))
        else:
            q50 = q90 = q99 = q999 = frac_gt_3 = 0.0

        # Alert calculation with persistence k >= 2 and de-duplication
        # Max-metric score per timestamp
        ts_scores: List[float] = []
        for t in unique_ts:
            sub = df_scores[df_scores["ts"] == t]
            if "anomaly_score" in sub.columns:
                m_scores = [float(s) for s in sub["anomaly_score"].dropna() if not np.isnan(s)]
            else:
                m_scores = [transform_z_to_score(z) for z in sub["z_score"].dropna()]
            ts_scores.append(max(m_scores) if m_scores else 0.0)

        scores_arr = np.array(ts_scores)
        is_elevated = (scores_arr >= ALERT_THRESHOLD)

        # 1. Raw alert episodes: any run of elevated bins of length >= PERSISTENCE_K
        raw_alert_episodes = 0
        streak = 0
        for elevated in is_elevated:
            if elevated:
                streak += 1
                if streak == PERSISTENCE_K:
                    raw_alert_episodes += 1
            else:
                streak = 0

        # 2. De-duplicated alert episodes: 30-min (6-bin) cooldown de-duplication window
        deduped_alert_episodes = 0
        streak = 0
        in_alert = False
        cooldown = 0  # 30-min (6 bins) de-duplication window

        for elevated in is_elevated:
            if cooldown > 0:
                cooldown -= 1
            if elevated:
                streak += 1
                if streak >= PERSISTENCE_K and not in_alert and cooldown == 0:
                    deduped_alert_episodes += 1
                    in_alert = True
                    cooldown = 6  # Suppress duplicate alerts within 30 min of onset
            else:
                streak = 0
                in_alert = False

        # Poisson 95% confidence interval (exact Garwood / chi2 formula)
        from scipy.stats import chi2
        if deduped_alert_episodes == 0:
            lower_ci = 0.0
        else:
            lower_ci = float(round(0.5 * chi2.ppf(0.025, 2 * deduped_alert_episodes) / obs_hours, 4))
        upper_ci = float(round(0.5 * chi2.ppf(0.975, 2 * (deduped_alert_episodes + 1)) / obs_hours, 4))
        poisson_ci = {"lower": lower_ci, "upper": upper_ci}

        # Per W3: State fallback_only or < 48h -> rate = not_available_fallback_state
        if pipeline_state == "fallback_only" or obs_hours < 48.0:
            alerts_per_hour = "not_available_fallback_state"
            alerts_per_device_day = "not_available_fallback_state"
        else:
            alerts_per_hour = float(round(deduped_alert_episodes / obs_hours if obs_hours > 0 else 0.0, 4))
            alerts_per_device_day = float(round(alerts_per_hour * 24.0, 4))

        # Top alerting metrics
        metric_alert_counts: Dict[str, int] = {}
        for m, g in df_scores.groupby("metric"):
            high_z = (np.abs(g["z_score"].dropna().values) >= 3.0).sum()
            metric_alert_counts[str(m)] = int(high_z)

        # Sort top alerting metrics by count descending
        sorted_metrics = sorted(metric_alert_counts.items(), key=lambda kv: kv[1], reverse=True)
        top_alerting = [{"metric": m, "count": c} for m, c in sorted_metrics]

        report_devices[dev] = {
            "pipeline_state": pipeline_state,
            "observation_hours": obs_hours,
            "observation_hours_by_state": {
                pipeline_state: obs_hours
            },
            "bin_count": bin_count,
            "z_quantiles": {
                "50": q50,
                "90": q90,
                "99": q99,
                "99.9": q999,
            },
            "fraction_abs_z_gt_3": frac_gt_3,
            "raw_alert_episodes": raw_alert_episodes,
            "deduped_alert_episodes": deduped_alert_episodes,
            "poisson_ci_95": poisson_ci,
            "alerts_per_hour": alerts_per_hour,
            "alerts_per_device_day": alerts_per_device_day,
            "persistence_k": PERSISTENCE_K,
            "top_alerting_metrics": top_alerting,
        }

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "devices": report_devices,
    }

    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    logger.info(f"Saved real-data alert rate report to {out_path}")
    return report


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Generate real-data alert rate report.")
    parser.add_argument("--db", type=Path, default=Path("server_data/telemetry.db"), help="Path to SQLite DB")
    parser.add_argument("--processed", type=Path, default=Path("data/processed"), help="Processed data dir")
    parser.add_argument("--out", type=Path, default=Path("data/processed/real_data_alert_rate.json"), help="Output JSON")
    args = parser.parse_args(argv)

    generate_real_data_alert_report(db_path=args.db, processed_dir=args.processed, out_file=args.out)


if __name__ == "__main__":
    main()
