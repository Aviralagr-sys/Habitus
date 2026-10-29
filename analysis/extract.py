"""
analysis/extract.py — Data extraction and preprocessing pipeline.

1. Loads wide-format metrics from SQLite using telemetry.export.load_wide.
2. Resamples per-device data to 5-minute intervals using telemetry.export.resample.
3. Detects and logs gaps marked by n_samples == 0.
4. Linearly interpolates only short gaps (duration <= 15 minutes).
   Longer gaps (> 15 minutes) are retained as NaNs to avoid fabricating data across offline periods.
   All-NaN columns (e.g. unexposed sensors on certain OSes) are left untouched.
5. Writes per-device Parquet files (data/processed/<device_id>.parquet) and gaps_log.csv.
"""

from __future__ import annotations

import argparse
import logging
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

from telemetry.export import load_wide, resample

logging.basicConfig(level=logging.INFO, format="[extract] %(levelname)s: %(message)s")
logger = logging.getLogger(__name__)


def build_aggregation_mapping(columns: List[str]) -> Dict[str, str]:
    """Returns aggregation rules: 'sum' for _delta columns, 'mean' for gauges."""
    return {c: ("sum" if c.endswith("_delta") else "mean") for c in columns}


def interpolate_short_gaps(df: pd.DataFrame, max_gap_minutes: int = 15, freq_min: int = 5) -> pd.DataFrame:
    """Linearly interpolates gaps <= max_gap_minutes while preserving longer gaps as NaNs."""
    df_out, _ = identify_and_interpolate_gaps(df, freq_min=freq_min, max_gap_min=max_gap_minutes)
    return df_out


def identify_and_interpolate_gaps(
    df_dev: pd.DataFrame,
    freq_min: int = 5,
    max_gap_min: int = 15,
) -> Tuple[pd.DataFrame, List[Dict[str, object]]]:
    """
    Identifies continuous runs where n_samples == 0.
    Gaps with duration <= max_gap_min are linearly interpolated.
    Gaps with duration > max_gap_min are retained as NaNs.
    Columns that are entirely NaN are never interpolated.
    """
    if df_dev.empty:
        return df_dev.copy(), []

    df = df_dev.copy().sort_values("ts").reset_index(drop=True)
    device_id = df["device_id"].iloc[0]

    # Flag gap rows
    is_gap = (df["n_samples"] == 0) | df["n_samples"].isna()
    
    # Identify contiguous gap blocks
    gap_runs: List[Dict[str, object]] = []
    interpolatable_indices: List[int] = []

    if is_gap.any():
        # Create block IDs for consecutive True/False values
        block_ids = (is_gap != is_gap.shift()).cumsum()
        
        for block_id, group in df.groupby(block_ids):
            if not is_gap.loc[group.index[0]]:
                continue  # valid samples block, not a gap
            
            indices = group.index.tolist()
            num_bins = len(indices)
            duration_min = num_bins * freq_min
            start_ts = group["ts"].iloc[0]
            end_ts = group["ts"].iloc[-1]
            
            # Check boundary conditions: need valid values before and after to interpolate
            has_prev = indices[0] > 0
            has_next = indices[-1] < (len(df) - 1)
            can_interpolate = (duration_min <= max_gap_min) and has_prev and has_next

            action = "interpolated" if can_interpolate else "retained_gap"
            if (duration_min <= max_gap_min) and not (has_prev and has_next):
                action = "boundary_gap_retained"

            gap_runs.append({
                "device_id": device_id,
                "gap_start": start_ts,
                "gap_end": end_ts,
                "num_bins": num_bins,
                "duration_min": duration_min,
                "action": action,
            })

            if can_interpolate:
                interpolatable_indices.extend(indices)

    # Initialize is_interpolated column
    df["is_interpolated"] = False

    if interpolatable_indices:
        interp_mask = pd.Series(False, index=df.index)
        interp_mask.loc[interpolatable_indices] = True
        df["is_interpolated"] = interp_mask

        # Identify numeric metric columns to interpolate (exclude device_id, ts, interval_s, n_samples)
        meta_cols = {"device_id", "ts", "interval_s", "n_samples", "is_interpolated"}
        metric_cols = [c for c in df.columns if c not in meta_cols]
        for c in metric_cols:
            if not pd.api.types.is_numeric_dtype(df[c]):
                df[c] = pd.to_numeric(df[c], errors="coerce")

        # Interpolate along time/linear axis
        df_interp = df[metric_cols].interpolate(method="linear")

        for col in metric_cols:
            # Leave entirely NaN columns as NaN (e.g. unsupported sensors)
            if df[col].notna().any():
                df.loc[interp_mask, col] = df_interp.loc[interp_mask, col]

    return df, gap_runs


def process_telemetry_dataset(
    db_path: Path,
    out_dir: Path,
    freq: str = "5min",
    max_gap_min: int = 15,
    device: Optional[str] = None,
    since: Optional[str] = None,
    until: Optional[str] = None,
) -> Dict[str, object]:
    """
    Main extraction pipeline:
    1. Loads raw wide samples from db.
    2. Resamples per-device data to regular 5-minute bins.
    3. Analyzes and interpolates gaps <= max_gap_min.
    4. Writes per-device Parquet and gaps_log.csv.
    """
    logger.info(f"Loading data from {db_path} (device={device or 'all'})...")
    df_raw = load_wide(db_path, device=device, since=since, until=until)

    if df_raw.empty:
        logger.warning("No data found matching criteria.")
        return {"processed_devices": 0, "total_rows": 0, "gaps_count": 0}

    logger.info(f"Loaded {len(df_raw)} raw samples across {df_raw['device_id'].nunique()} devices.")
    logger.info(f"Resampling to frequency {freq}...")
    df_resampled = resample(df_raw, freq)

    # Determine bin size in minutes
    freq_td = pd.to_timedelta(freq)
    freq_min = int(freq_td.total_seconds() // 60) or 5

    out_dir.mkdir(parents=True, exist_ok=True)
    all_gaps: List[Dict[str, object]] = []
    device_counts = {}

    for dev_id, group in df_resampled.groupby("device_id"):
        processed_df, dev_gaps = identify_and_interpolate_gaps(
            group,
            freq_min=freq_min,
            max_gap_min=max_gap_min,
        )
        all_gaps.extend(dev_gaps)
        device_counts[dev_id] = len(processed_df)

        dev_out_file = out_dir / f"{dev_id}.parquet"
        processed_df.to_parquet(dev_out_file, index=False)
        logger.info(f"Saved {len(processed_df)} processed rows -> {dev_out_file}")

    # Write gaps log
    gaps_log_file = out_dir / "gaps_log.csv"
    if all_gaps:
        gaps_df = pd.DataFrame(all_gaps)
    else:
        gaps_df = pd.DataFrame(columns=[
            "device_id", "gap_start", "gap_end", "num_bins", "duration_min", "action"
        ])
    gaps_df.to_csv(gaps_log_file, index=False)
    logger.info(f"Logged {len(all_gaps)} gap intervals -> {gaps_log_file}")

    return {
        "processed_devices": len(device_counts),
        "device_rows": device_counts,
        "gaps_count": len(all_gaps),
        "gaps_log": str(gaps_log_file),
    }


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Extract, resample, and process telemetry data")
    parser.add_argument("--db", type=Path, default=Path("server_data/telemetry.db"), help="Path to telemetry SQLite DB")
    parser.add_argument("--out-dir", type=Path, default=Path("data/processed"), help="Output directory for processed parquet files")
    parser.add_argument("--freq", default="5min", help="Resampling frequency (default: 5min)")
    parser.add_argument("--max-gap-min", type=int, default=15, help="Max gap duration in minutes to interpolate (default: 15)")
    parser.add_argument("--device", help="Process a specific device only")
    parser.add_argument("--since", help="Start UTC timestamp (ISO)")
    parser.add_argument("--until", help="End UTC timestamp (ISO)")
    args = parser.parse_args(argv)

    summary = process_telemetry_dataset(
        db_path=args.db,
        out_dir=args.out_dir,
        freq=args.freq,
        max_gap_min=args.max_gap_min,
        device=args.device,
        since=args.since,
        until=args.until,
    )
    print(f"Extraction summary: {summary}")


if __name__ == "__main__":
    main()
