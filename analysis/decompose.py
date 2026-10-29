"""
analysis/decompose.py — Rolling Trailing-Window STL / MSTL Decomposition.

Objective:
  Per device & key metric:
    - Perform rolling, trailing-window STL (or MSTL) decomposition.
    - Baseline = Trend + Seasonal.
    - Zero look-ahead leakage: at timestamp t, decomposition is performed strictly on
      a trailing window ending at t. Future data is never used.
    - Daily seasonal period s = 288 (for 5-minute sampling).
    - Weekly seasonality (s = 2016) only enabled when >= 14 days (N >= 4032) of usable
      history are available.
    - Never bridge long gaps (> 15 min NaNs) or replace missing values with zero;
      split data into valid contiguous segments.
    - For segments with insufficient history (< 2 * period), emit explicit status
      'insufficient_history' / 'gap_segment_too_short' rather than fabricating components.
    - Preserves is_interpolated flags and output schema.
"""

from __future__ import annotations

import argparse
import logging
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from statsmodels.tsa.seasonal import STL

try:
    from statsmodels.tsa.seasonal import MSTL
    HAS_MSTL = True
except ImportError:
    HAS_MSTL = False

logging.basicConfig(level=logging.INFO, format="[decompose] %(levelname)s: %(message)s")
logger = logging.getLogger(__name__)

REQUIRED_METRICS = [
    "cpu.percent_total",
    "net.bytes_sent_delta",
    "net.bytes_recv_delta",
    "conn.established",
    "diskio.write_bytes_delta",
]



DAILY_SEASONAL_PERIOD = 288        # 24h * 12 (5-min intervals)
WEEKLY_SEASONAL_PERIOD = 2016      # 7d * 288
MIN_OBS_WEEKLY_MSTL = 4032         # 14 days (2 full weekly cycles)


def decompose_trailing_window(
    y_window: np.ndarray,
    period: int = DAILY_SEASONAL_PERIOD,
    allow_weekly: bool = False,
    robust: bool = False,
) -> Tuple[float, float, float, str]:
    """
    Fits STL (or MSTL) on a trailing window of observations y_window.
    Returns the trailing estimates at the end of the window:
      (trend_end, seasonal_end, resid_end, method_used)
    """
    n_win = len(y_window)
    use_mstl = HAS_MSTL and allow_weekly and (n_win >= MIN_OBS_WEEKLY_MSTL)

    if use_mstl:
        try:
            mstl = MSTL(y_window, periods=(period, WEEKLY_SEASONAL_PERIOD))
            res = mstl.fit()
            # In MSTL, res.seasonal can be a DataFrame or 2D array
            seasonal_comp = res.seasonal
            if isinstance(seasonal_comp, pd.DataFrame):
                seasonal_val = float(seasonal_comp.iloc[-1].sum())
            else:
                seasonal_val = float(np.sum(seasonal_comp[-1]))
            trend_val = float(res.trend[-1])
            resid_val = float(res.resid[-1])
            return trend_val, seasonal_val, resid_val, "mstl"
        except Exception as e:
            logger.warning(f"MSTL fitting failed ({e}); falling back to single-period STL.")

    # Single-period STL
    stl = STL(y_window, period=period, seasonal=7, robust=robust)
    res = stl.fit()
    trend_val = float(res.trend[-1])
    seasonal_val = float(res.seasonal[-1])
    resid_val = float(res.resid[-1])
    return trend_val, seasonal_val, resid_val, "stl"


def decompose_series_rolling(
    series: pd.Series,
    is_interpolated: pd.Series,
    period: int = DAILY_SEASONAL_PERIOD,
    allow_weekly: bool = False,
    window_length: Optional[int] = None,
    stride: int = 1,
    robust: bool = False,
) -> pd.DataFrame:
    """
    Decomposes a single metric series using a rolling trailing window.
    Strictly causal: components at index t use only data in [t - W + 1 : t + 1].
    Splits into contiguous non-NaN segments so missing gaps are never bridged.
    """
    n = len(series)
    W = window_length or (2 * period)  # Minimum 2 complete seasonal cycles

    trend = np.full(n, np.nan, dtype=float)
    seasonal = np.full(n, np.nan, dtype=float)
    resid = np.full(n, np.nan, dtype=float)
    method_col = ["none"] * n
    status_col = ["none"] * n

    # Identify continuous valid (non-NaN) segments
    is_valid = series.notna().values
    if not is_valid.any():
        for i in range(n):
            status_col[i] = "all_missing"
        return pd.DataFrame({
            "trend": trend,
            "seasonal": seasonal,
            "resid": resid,
            "method": method_col,
            "status": status_col,
        })

    # Group consecutive valid points into blocks
    block_ids = (~is_valid).cumsum()
    valid_indices = np.where(is_valid)[0]

    # Process each contiguous valid segment independently
    for block_id in np.unique(block_ids[is_valid]):
        seg_indices = np.where((block_ids == block_id) & is_valid)[0]
        L = len(seg_indices)

        if L < 2 * period:
            # Segment has insufficient continuous history for STL
            for idx in seg_indices:
                status_col[idx] = "gap_segment_too_short"
            continue

        # In warm-up period (first W-1 points of the segment)
        for i in range(min(W - 1, L)):
            status_col[seg_indices[i]] = "insufficient_history"

        # Trailing-window rolling decomposition for points where >= W history exists
        seg_values = series.iloc[seg_indices].values.astype(float)

        last_trend = np.nan
        last_seasonal = np.nan
        last_resid = np.nan
        last_method = "stl"

        for k in range(W - 1, L):
            curr_idx = seg_indices[k]

            # Fit at every stride step (or stride=1 for every single point)
            if (k - (W - 1)) % stride == 0 or k == (L - 1):
                y_win = seg_values[k - W + 1 : k + 1]
                try:
                    t_val, s_val, r_val, m_used = decompose_trailing_window(
                        y_window=y_win,
                        period=period,
                        allow_weekly=allow_weekly,
                        robust=robust,
                    )
                    last_trend, last_seasonal, last_resid, last_method = t_val, s_val, r_val, m_used
                    trend[curr_idx] = t_val
                    seasonal[curr_idx] = s_val
                    resid[curr_idx] = r_val
                    method_col[curr_idx] = m_used
                    status_col[curr_idx] = "success"
                except Exception as e:
                    logger.warning(f"STL fitting failed at index {curr_idx}: {e}")
                    status_col[curr_idx] = "fit_error"
            else:
                # Interpolate trailing estimate between stride updates if stride > 1
                trend[curr_idx] = last_trend
                seasonal[curr_idx] = last_seasonal
                resid[curr_idx] = seg_values[k] - (last_trend + last_seasonal)
                method_col[curr_idx] = last_method
                status_col[curr_idx] = "success"

    # Mark missing gap rows
    for i in range(n):
        if not is_valid[i]:
            status_col[i] = "missing_gap"

    return pd.DataFrame({
        "trend": trend,
        "seasonal": seasonal,
        "resid": resid,
        "method": method_col,
        "status": status_col,
    })


def decompose_device_metrics(
    parquet_path: Path,
    out_dir: Path,
    metrics: Optional[List[str]] = None,
    period: int = DAILY_SEASONAL_PERIOD,
    allow_weekly: bool = False,
    stride: int = 1,
    robust: bool = False,
) -> pd.DataFrame:
    """
    Processes all eligible metrics for a single device Parquet file.
    Writes data/processed/<device_id>_decomposition.parquet.
    """
    df = pd.read_parquet(parquet_path)
    dev_id = df["device_id"].iloc[0] if "device_id" in df.columns else parquet_path.stem

    df["ts"] = pd.to_datetime(df["ts"], utc=True)
    df = df.sort_values("ts").reset_index(drop=True)
    is_interp = df["is_interpolated"] if "is_interpolated" in df.columns else pd.Series(False, index=df.index)

    target_metrics = metrics or REQUIRED_METRICS
    records = []

    for metric in target_metrics:
        if metric not in df.columns:
            logger.info(f"[{dev_id}] Metric '{metric}' not in dataset; skipping.")
            continue

        series = df[metric]
        if series.isna().all():
            logger.info(f"[{dev_id}] Metric '{metric}' is all-NaN (unsupported sensor); skipping.")
            continue

        logger.info(f"[{dev_id}] Decomposing '{metric}' ({len(series)} rows, period={period})...")
        decomp_df = decompose_series_rolling(
            series=series,
            is_interpolated=is_interp,
            period=period,
            allow_weekly=allow_weekly,
            stride=stride,
            robust=robust,
        )

        for i in range(len(df)):
            records.append({
                "device_id": dev_id,
                "ts": df["ts"].iloc[i],
                "metric": metric,
                "actual": float(series.iloc[i]) if pd.notna(series.iloc[i]) else np.nan,
                "trend": float(decomp_df["trend"].iloc[i]) if pd.notna(decomp_df["trend"].iloc[i]) else np.nan,
                "seasonal": float(decomp_df["seasonal"].iloc[i]) if pd.notna(decomp_df["seasonal"].iloc[i]) else np.nan,
                "resid": float(decomp_df["resid"].iloc[i]) if pd.notna(decomp_df["resid"].iloc[i]) else np.nan,
                "method": str(decomp_df["method"].iloc[i]),
                "status": str(decomp_df["status"].iloc[i]),
                "is_interpolated": bool(is_interp.iloc[i]),
            })

    out_df = pd.DataFrame(records)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / f"{dev_id}_decomposition.parquet"
    out_df.to_parquet(out_file, index=False)
    logger.info(f"[{dev_id}] Saved {len(out_df)} decomposition rows -> {out_file}")

    return out_df


def process_all_devices(
    data_dir: Path,
    out_dir: Path,
    device: Optional[str] = None,
    period: int = DAILY_SEASONAL_PERIOD,
    allow_weekly: bool = False,
    stride: int = 1,
    robust: bool = False,
) -> Dict[str, object]:
    """
    Scans data_dir for processed device Parquets and runs rolling decomposition.
    """
    if device:
        files = [data_dir / f"{device}.parquet"]
    else:
        files = sorted(list(data_dir.glob("*.parquet")))
        # Exclude previously generated derived analytical parquets
        derived_suffixes = (
            "_forecasts.parquet",
            "_decomposition.parquet",
            "_periodicity.parquet",
            "_anomaly_scores.parquet",
            "_evaluation.parquet",
            "_cross_device_corroboration.parquet",
            "_cross_device.parquet",
        )
        files = [f for f in files if not any(f.name.endswith(sfx) for sfx in derived_suffixes)]

    if not files:
        logger.warning(f"No processed device datasets found in '{data_dir}'.")
        return {"devices_processed": 0, "total_rows": 0}

    all_dfs = []
    for f in files:
        dev_df = decompose_device_metrics(
            parquet_path=f,
            out_dir=out_dir,
            period=period,
            allow_weekly=allow_weekly,
            stride=stride,
            robust=robust,
        )
        all_dfs.append(dev_df)

    total_rows = sum(len(d) for d in all_dfs)
    return {
        "devices_processed": len(files),
        "total_decomposition_rows": total_rows,
        "output_dir": str(out_dir),
    }


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Rolling Trailing-Window STL/MSTL Decomposition")
    parser.add_argument("--data-dir", type=Path, default=Path("data/processed"), help="Processed Parquet directory")
    parser.add_argument("--out-dir", type=Path, default=Path("data/processed"), help="Output directory")
    parser.add_argument("--device", help="Process specific device only")
    parser.add_argument("--period", type=int, default=DAILY_SEASONAL_PERIOD, help="Daily period (default 288 for 5-min bins)")
    parser.add_argument("--allow-weekly", action="store_true", help="Allow weekly seasonality if >= 14 days of data are present")
    parser.add_argument("--stride", type=int, default=1, help="Stride step for rolling updates (default 1)")
    parser.add_argument("--robust", action="store_true", help="Enable robust fitting in STL")
    args = parser.parse_args(argv)

    summary = process_all_devices(
        data_dir=args.data_dir,
        out_dir=args.out_dir,
        device=args.device,
        period=args.period,
        allow_weekly=args.allow_weekly,
        stride=args.stride,
        robust=args.robust,
    )
    print(f"Decomposition complete: {summary}")


if __name__ == "__main__":
    main()
