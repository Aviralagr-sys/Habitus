"""
analysis/run_all.py — Master orchestrator for the telemetry time-series analysis pipeline.

Rebuilds all analytical artifacts strictly read-only from the central database.
Writes data/processed/run_manifest.json with execution metadata and timestamps.
Provides manifest staleness detection.
"""

from __future__ import annotations

import argparse
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
import sqlite3

from telemetry.export import load_wide, resample
from analysis.extract import identify_and_interpolate_gaps
from analysis.decompose import decompose_device_metrics
from analysis.baseline_sarima import forecast_device_metrics
from analysis.periodicity import process_device_residuals
from analysis.score import score_device_features
from analysis.cross_device import run_cross_device_pipeline
from analysis.evaluate import run_evaluation

logging.basicConfig(level=logging.INFO, format="[run_all] %(levelname)s: %(message)s")
logger = logging.getLogger(__name__)


def check_manifest_staleness(manifest: Dict[str, Any], current_db_max_ts: str) -> Tuple[bool, str]:
    """
    Evaluates whether processed artifacts are stale relative to the live database.
    Stale policy: if the live database contains observations more than 1 hour
    newer than manifest's db_max_ts (or built_at), returns (True, reason).
    """
    if not manifest:
        return True, "No manifest found; analytical artifacts have never been built."

    manifest_ts_str = manifest.get("db_max_ts") or manifest.get("built_at")
    if not manifest_ts_str:
        return True, "Manifest lacks valid timestamp fields (built_at / db_max_ts)."

    try:
        t_manifest = pd.to_datetime(manifest_ts_str, utc=True)
        t_current = pd.to_datetime(current_db_max_ts, utc=True)
        diff_seconds = (t_current - t_manifest).total_seconds()
        diff_hours = diff_seconds / 3600.0

        if diff_seconds > 3600.0:
            return True, f"Artifacts are stale: live database has samples {diff_hours:.2f}h newer than processed artifacts."
        return False, f"Artifacts are fresh: gap is {diff_hours:.2f}h (within 1h threshold)."
    except Exception as e:
        return True, f"Failed to parse timestamps for staleness check ({type(e).__name__}: {e})"


def run_pipeline(
    db_path: Path = Path("server_data/telemetry.db"),
    out_dir: Path = Path("data/processed"),
    seed: int = 42,
) -> Dict[str, Any]:
    """
    Executes the end-to-end analytical pipeline from db_path to out_dir.
    Strictly reads database in read-only mode using URI connection.
    """
    np.random.seed(seed)
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    db_path = Path(db_path)
    if not db_path.exists():
        raise FileNotFoundError(f"Database {db_path} does not exist.")

    # Strictly read-only connection
    db_uri = f"file:{db_path.resolve().as_posix()}?mode=ro"
    with sqlite3.connect(db_uri, uri=True) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*), MIN(ts), MAX(ts) FROM samples")
        n_samples, db_min_ts, db_max_ts = cursor.fetchone()

    logger.info(f"Connected read-only to DB: {n_samples} samples, range {db_min_ts} to {db_max_ts}")

    stages: Dict[str, str] = {}
    built_at = datetime.now(timezone.utc).isoformat()

    if n_samples == 0:
        manifest = {
            "built_at": built_at,
            "db_max_ts": db_max_ts or built_at,
            "db_min_ts": db_min_ts,
            "n_samples": 0,
            "stages": {"extract": "empty_database"},
            "devices": [],
        }
        with open(out_dir / "run_manifest.json", "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)
        return manifest

    # 1. Extraction & Resampling (5min)
    try:
        df_wide = load_wide(db_uri)
        df_resampled = resample(df_wide, "5min")
        
        # Identify dropped columns (all-NaN or zero-variance)
        meta_cols = {"device_id", "ts", "interval_s", "n_samples"}
        dropped_cols: Dict[str, str] = {}
        metric_cols = [c for c in df_resampled.columns if c not in meta_cols]
        for col in metric_cols:
            s = df_resampled[col]
            if s.isna().all():
                dropped_cols[col] = "All observations are NaN; hardware sensor not exposed on this platform"
            elif s.dropna().nunique() <= 1:
                dropped_cols[col] = "Zero variance series; constant value provides no predictive variation"

        with open(out_dir / "dropped_columns.json", "w", encoding="utf-8") as f:
            json.dump(dropped_cols, f, indent=2)

        # Process per device
        devices = sorted(df_resampled["device_id"].unique().tolist())
        all_gaps = []
        for dev in devices:
            dev_df = df_resampled[df_resampled["device_id"] == dev].copy()
            clean_df, gaps = identify_and_interpolate_gaps(dev_df, freq_min=5, max_gap_min=15)
            clean_df.to_parquet(out_dir / f"{dev}.parquet", index=False)
            all_gaps.extend(gaps)

            # Save raw samples per device for high-frequency periodicity/beacon analysis
            if "device_id" in df_wide.columns:
                raw_dev = df_wide[df_wide["device_id"] == dev].copy()
                raw_dev.to_parquet(out_dir / f"{dev}_raw.parquet", index=False)



        if all_gaps:
            pd.DataFrame(all_gaps).to_csv(out_dir / "gaps_log.csv", index=False)
        else:
            pd.DataFrame(columns=["device_id", "gap_start", "gap_end", "num_bins", "duration_min", "action"]).to_csv(
                out_dir / "gaps_log.csv", index=False
            )
        with open(out_dir / "gaps.json", "w", encoding="utf-8") as f:
            json.dump(all_gaps, f, indent=2, default=str)

        stages["extract"] = "success"
    except Exception as e:
        logger.error(f"Extract stage failed: {e}")
        stages["extract"] = f"failed: {e}"

    # 2. Decomposition
    try:
        for dev in devices:
            p_in = out_dir / f"{dev}.parquet"
            decompose_device_metrics(p_in, out_dir=out_dir, stride=72)



        stages["decompose"] = "success"
    except Exception as e:
        logger.error(f"Decompose stage failed: {e}")
        stages["decompose"] = f"failed: {e}"

    # 3. SARIMA Baseline
    try:
        for dev in devices:
            p_in = out_dir / f"{dev}.parquet"
            forecast_device_metrics(p_in, out_dir=out_dir)
        stages["baseline_sarima"] = "success"
    except Exception as e:
        logger.error(f"SARIMA stage failed: {e}")
        stages["baseline_sarima"] = f"failed: {e}"

    # 4. Periodicity
    try:
        for dev in devices:
            p_in = out_dir / f"{dev}_baseline_forecasts.parquet"
            if p_in.exists():
                process_device_residuals(p_in, out_dir=out_dir)
        stages["periodicity"] = "success"
    except Exception as e:
        logger.error(f"Periodicity stage failed: {e}")
        stages["periodicity"] = f"failed: {e}"

    # 5. Anomaly Scoring
    try:
        for dev in devices:
            fc_path = out_dir / f"{dev}_baseline_forecasts.parquet"
            pd_path = out_dir / f"{dev}_periodicity.parquet"
            if fc_path.exists() and pd_path.exists():
                score_device_features(fc_path, pd_path, out_dir=out_dir)
        stages["score"] = "success"
    except Exception as e:
        logger.error(f"Score stage failed: {e}")
        stages["score"] = f"failed: {e}"

    # 6. Cross-Device
    try:
        run_cross_device_pipeline(data_dir=out_dir, out_dir=out_dir)
        stages["cross_device"] = "success"
    except Exception as e:
        logger.error(f"Cross-device stage failed: {e}")
        stages["cross_device"] = f"failed: {e}"

    # 7. Ground-truth Evaluation
    try:
        run_evaluation(db_path=db_path, scores_dir=out_dir, out_dir=out_dir)
        stages["evaluate"] = "success"
    except Exception as e:
        logger.error(f"Evaluate stage failed: {e}")
        stages["evaluate"] = f"failed: {e}"

    # 8. Manifest
    manifest = {
        "built_at": built_at,
        "db_max_ts": db_max_ts,
        "db_min_ts": db_min_ts,
        "n_samples": n_samples,
        "stages": stages,
        "devices": devices,
    }
    with open(out_dir / "run_manifest.json", "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2)

    logger.info(f"Pipeline complete. Manifest saved to {out_dir / 'run_manifest.json'}")
    return manifest


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Rebuild analytical artifacts from live DB.")
    parser.add_argument("--db", type=Path, default=Path("server_data/telemetry.db"), help="Path to SQLite DB")
    parser.add_argument("--out", "--out-dir", dest="out", type=Path, default=Path("data/processed"), help="Output directory")
    parser.add_argument("--seed", type=int, default=42, help="Fixed random seed")
    args = parser.parse_args(argv)

    run_pipeline(db_path=args.db, out_dir=args.out, seed=args.seed)


if __name__ == "__main__":
    main()
