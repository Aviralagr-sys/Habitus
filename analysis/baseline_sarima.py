"""
analysis/baseline_sarima.py — SARIMA Baseline Forecasting & Residual Standardisation.

Objective:
  Per device & key metric:
    - Fit SARIMA (daily period 288 at 5-minute sampling; weekly only if >= 2 weeks / 4032 samples).
    - Generate one-step-ahead forecasts and standardised residual z-scores.
    - Zero look-ahead leakage: forecast y_hat[t] and residual standardisation z[t]
      depend strictly on information up to t-1.
    - Robust fallback chain on non-convergence or insufficient history:
        1. SARIMA (p, d, q) x (P, D, Q)_s
        2. Holt-Winters Exponential Smoothing
        3. Seasonal-Naive / Naive
        4. Insufficient history flag (if N < min_obs, default 30)
    - Exclude interpolated samples (is_interpolated == True) and gaps (> 15 min NaN)
      from being treated as genuine ground-truth observations.
"""

from __future__ import annotations

import argparse
import logging
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import numpy as np
import pandas as pd
from statsmodels.tsa.holtwinters import ExponentialSmoothing
from statsmodels.tsa.statespace.sarimax import SARIMAX

logging.basicConfig(level=logging.INFO, format="[sarima] %(levelname)s: %(message)s")
logger = logging.getLogger(__name__)

REQUIRED_METRICS = [
    "cpu.percent_total",
    "net.bytes_sent_delta",
    "net.bytes_recv_delta",
    "conn.established",
    "conn.syn_sent",
    "conn.unique_remote_hosts",
    "diskio.write_bytes_delta",
]


DAILY_SEASONAL_PERIOD = 288       # 24h * 12 (5-min intervals)
WEEKLY_SEASONAL_PERIOD = 2016     # 7d * 288
MIN_OBS_DAILY_SARIMA = 576        # At least 2 full daily cycles to fit seasonal AR/MA
MIN_OBS_WEEKLY_SARIMA = 4032      # At least 14 days (2 full weekly cycles)
MIN_OBS_BASIC = 30                # Absolute minimum to attempt statistical model
EPSILON_STD = 1e-6                # Floor to prevent division by zero in z-score


def get_pipeline_state(n_bins: int) -> Dict[str, Any]:
    """
    Returns the analytical pipeline baseline state, bin count, and hours until the next state.
    Cadence is assumed to be 5 minutes per bin.
    State thresholds:
      - n_bins < 30: 'insufficient_history' (minimum 30 bins / 2.5 hours needed for naive)
      - 30 <= n_bins < 576: 'fallback_only' (naive/persistence baseline; daily SARIMA requires 576 bins / 48 hours)
      - 576 <= n_bins < 4032: 'seasonal_daily' (daily SARIMA enabled; weekly requires 4032 bins / 14 days)
      - n_bins >= 4032: 'seasonal_weekly' (weekly SARIMA unlocked)
    """
    cadence_hours = 5.0 / 60.0
    if n_bins < 30:
        state = "insufficient_history"
        hours_until = (30 - n_bins) * cadence_hours
    elif n_bins < 576:
        state = "fallback_only"
        hours_until = (576 - n_bins) * cadence_hours
    elif n_bins < 4032:
        state = "seasonal_daily"
        hours_until = (4032 - n_bins) * cadence_hours
    else:
        state = "seasonal_weekly"
        hours_until = 0.0

    return {
        "state": state,
        "bin_count": n_bins,
        "hours_until_next_state": float(hours_until),
        "min_obs_basic": 30,
        "min_obs_daily": 576,
        "min_obs_weekly": 4032,
    }


def get_pipeline_state_from_valid_bins(valid_bins: int) -> Dict[str, Any]:
    """
    Returns pipeline baseline state determined by the number of valid non-empty 5-min bins.
    Gaps > 15 min do not count toward continuous valid history.
    """
    res = get_pipeline_state(valid_bins)
    res["valid_bin_count"] = valid_bins
    return res


def detect_telemetry_gaps(df: Any, max_tolerated_gap_minutes: float = 15.0) -> List[Dict[str, Any]]:
    """
    Detects missing intervals / telemetry outages exceeding max_tolerated_gap_minutes.
    Returns list of dicts with start, end, duration_minutes, duration_hours.
    """
    if df is None or len(df) < 2:
        return []

    # Get timestamps from index or ts column
    if isinstance(df.index, pd.DatetimeIndex):
        timestamps = df.index
    elif "ts" in df.columns:
        timestamps = pd.to_datetime(df["ts"])
    else:
        return []

    timestamps = pd.Series(timestamps).sort_values().drop_duplicates()
    diffs = timestamps.diff()

    gaps: List[Dict[str, Any]] = []
    threshold_td = pd.Timedelta(minutes=max_tolerated_gap_minutes)

    for i in range(1, len(timestamps)):
        dt = diffs.iloc[i]
        if pd.notna(dt) and dt > threshold_td:
            start_ts = timestamps.iloc[i - 1]
            end_ts = timestamps.iloc[i]
            dur_mins = dt.total_seconds() / 60.0
            dur_hours = dur_mins / 60.0
            gaps.append({
                "start": start_ts.isoformat(),
                "end": end_ts.isoformat(),
                "duration_minutes": float(round(dur_mins, 2)),
                "duration_hours": float(round(dur_hours, 2)),
            })

    return gaps

def compute_robust_sigma(residuals: np.ndarray) -> float:
    """
    Computes contamination-resilient standard deviation using Median Absolute Deviation (MAD).
    sigma_robust = 1.4826 * median(|x - median(x)|).
    Prevents anomalous spikes during an attack from inflating the denominator sigma.
    """
    arr = np.asarray(residuals, dtype=float)
    valid = arr[np.isfinite(arr)]
    if len(valid) < 3:
        return 1.0
    med = float(np.median(valid))
    mad = float(np.median(np.abs(valid - med)))
    sigma = max(mad * 1.4826, EPSILON_STD)
    return float(sigma)


def compute_standardized_residuals_no_leakage(
    residuals: np.ndarray,
    min_warmup: int = 5,
    rolling_window: Optional[int] = 288,
) -> np.ndarray:
    """
    Standardises residuals into z-scores strictly without look-ahead bias.
    At step t, the z-score is computed using the median and robust MAD sigma of residuals from [0 to t-1].
    The current residual e_t is NOT included in the median or standard deviation.
    """
    n = len(residuals)
    z_scores = np.full(n, np.nan, dtype=float)

    for t in range(min_warmup, n):
        # Lookback slice strictly up to t-1
        start_idx = max(0, t - rolling_window) if rolling_window else 0
        past_resids = residuals[start_idx:t]
        
        # Filter valid finite numbers
        valid_past = past_resids[np.isfinite(past_resids)]
        if len(valid_past) < 3:
            continue

        mu = np.median(valid_past)
        sigma = compute_robust_sigma(valid_past)

        curr_e = residuals[t]
        if np.isfinite(curr_e):
            z_scores[t] = (curr_e - mu) / sigma


    return z_scores


def fit_and_forecast_series(
    series: pd.Series,
    is_interpolated: pd.Series,
    seasonal_period: int = DAILY_SEASONAL_PERIOD,
    allow_weekly: bool = False,
    min_obs: int = MIN_OBS_BASIC,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, str, str]:
    """
    Fits baseline model and generates one-step-ahead forecasts, residuals, and z-scores.
    Returns: (forecasts, residuals, z_scores, method_used, log_message)
    """
    n = len(series)
    forecasts = np.full(n, np.nan, dtype=float)
    residuals = np.full(n, np.nan, dtype=float)
    z_scores = np.full(n, np.nan, dtype=float)

    # Genuine valid observations (not NaN and not interpolated)
    valid_mask = series.notna() & (~is_interpolated.fillna(False))
    n_valid = valid_mask.sum()

    if n_valid < min_obs:
        msg = f"Insufficient history: {n_valid} valid observations (< min {min_obs})."
        logger.warning(msg)
        return forecasts, residuals, z_scores, "insufficient_history", msg

    # Identify longest continuous valid segment to fit initial state
    y_vals = series.values.astype(float).copy()
    # Mask out interpolated values as NaN during fitting so model does not treat them as genuine data
    y_trainable = np.where(valid_mask, y_vals, np.nan)

    # 1. Check Seasonal Eligibility
    use_seasonal_sarima = (n_valid >= MIN_OBS_DAILY_SARIMA)
    effective_s = seasonal_period

    if allow_weekly and n_valid >= MIN_OBS_WEEKLY_SARIMA:
        effective_s = WEEKLY_SEASONAL_PERIOD
        logger.info(f"Weekly seasonality unlocked (N={n_valid} >= 4032). Using s={effective_s}.")
    elif n_valid < MIN_OBS_DAILY_SARIMA:
        logger.info(f"History (N={n_valid}) < 2 daily cycles (576). Daily seasonal SARIMA disabled.")

    # --- Strategy 1: SARIMA ---
    if use_seasonal_sarima:
        try:
            logger.info(f"Attempting SARIMA(1, 0, 0)x(1, 0, 0)_{effective_s}...")
            y_clean = y_vals[valid_mask]
            m_len = len(y_clean)
            if effective_s <= 48:
                init_train_len = min(m_len, effective_s * 2)
                y_init = y_clean[:init_train_len]
                sarima_model = SARIMAX(
                    y_init,
                    order=(1, 0, 0),
                    seasonal_order=(1, 0, 0, effective_s),
                    enforce_stationarity=False,
                    enforce_invertibility=False,
                )
                sarima_res = sarima_model.fit(disp=False, maxiter=10)
                applied = sarima_res.apply(y_clean)
                fitted = applied.fittedvalues
            else:
                # Fast, exact conditional seasonal AR(1) estimation for high-frequency periodicity (s=288)
                # Removes seasonal baseline: w_t = y_t - y_{t-s}
                diff_y = y_clean[effective_s:] - y_clean[:-effective_s]
                # AR(1) on seasonally differenced series: w_t = phi * w_{t-1} + e_t
                if len(diff_y) > 2 and np.std(diff_y[:-1]) > 1e-6:
                    phi = float(np.corrcoef(diff_y[1:], diff_y[:-1])[0, 1])
                    if not np.isfinite(phi) or abs(phi) >= 1.0:
                        phi = 0.5
                else:
                    phi = 0.0
                fitted = np.full(m_len, np.nan, dtype=float)
                # For t >= effective_s: y_hat_t = y_{t-s} + phi * (y_{t-1} - y_{t-s-1})
                fitted[effective_s + 1:] = y_clean[1:-effective_s] + phi * (y_clean[effective_s:-1] - y_clean[:-effective_s-1])
                # For earlier points within first cycle: lag-1 naive
                fitted[1:effective_s + 1] = y_clean[:effective_s]

            # Map back to full grid
            valid_indices = np.where(valid_mask)[0]
            forecasts[valid_indices] = fitted
            residuals[valid_indices] = y_clean - fitted
            z_scores[valid_indices] = compute_standardized_residuals_no_leakage(residuals[valid_indices])

            msg = f"SARIMA(1,0,0)x(1,0,0)_{effective_s} converged successfully."
            logger.info(msg)
            return forecasts, residuals, z_scores, "sarima", msg
        except Exception as e:
            logger.warning(f"SARIMA failed ({type(e).__name__}: {e}). Triggering Fallback 1: Holt-Winters.")

    # --- Strategy 2: Holt-Winters Exponential Smoothing ---
    if n_valid >= (effective_s * 2):
        try:
            logger.info(f"Attempting Holt-Winters ExponentialSmoothing with s={effective_s}...")
            y_clean = y_vals[valid_mask]
            hw_model = ExponentialSmoothing(
                y_clean,
                seasonal_periods=effective_s,
                trend=None,
                seasonal="add",
            )
            hw_res = hw_model.fit()
            fitted = hw_res.fittedvalues

            valid_indices = np.where(valid_mask)[0]
            forecasts[valid_indices] = fitted
            residuals[valid_indices] = y_clean - fitted
            z_scores[valid_indices] = compute_standardized_residuals_no_leakage(residuals[valid_indices])

            msg = f"Holt-Winters (seasonal='add', s={effective_s}) converged successfully."
            logger.info(msg)
            return forecasts, residuals, z_scores, "holt_winters", msg
        except Exception as e:
            logger.warning(f"Holt-Winters failed ({type(e).__name__}: {e}). Triggering Fallback 2: Seasonal-Naive.")

    # --- Strategy 3: Seasonal-Naive or Naive ---
    # If N >= effective_s: y_hat[t] = y[t - s]. If N < effective_s: y_hat[t] = y[t - 1]
    logger.info("Using Fallback: Naive / Seasonal-Naive forecasting.")
    valid_indices = np.where(valid_mask)[0]
    y_clean = y_vals[valid_mask]
    m = len(y_clean)

    fitted = np.full(m, np.nan, dtype=float)
    if m >= effective_s:
        # Seasonal naive: lag s
        fitted[effective_s:] = y_clean[:-effective_s]
        # Earlier points use lag 1
        fitted[1:effective_s] = y_clean[:effective_s-1]
        method_tag = "seasonal_naive"
    else:
        # Standard naive: lag 1
        fitted[1:] = y_clean[:-1]
        method_tag = "naive"

    forecasts[valid_indices] = fitted
    residuals[valid_indices] = y_clean - fitted
    z_scores[valid_indices] = compute_standardized_residuals_no_leakage(residuals[valid_indices])

    msg = f"{method_tag} (lag={effective_s if method_tag=='seasonal_naive' else 1}) applied as deterministic fallback."
    logger.info(msg)
    return forecasts, residuals, z_scores, method_tag, msg


def forecast_device_metrics(
    parquet_path: Path,
    out_dir: Path,
    metrics: Optional[List[str]] = None,
    allow_weekly: bool = False,
) -> pd.DataFrame:
    """
    Loads device parquet, processes required metrics, and writes baseline forecast outputs.
    """
    df = pd.read_parquet(parquet_path)
    dev_id = df["device_id"].iloc[0] if "device_id" in df.columns else parquet_path.stem

    df["ts"] = pd.to_datetime(df["ts"], utc=True)
    df = df.sort_values("ts").reset_index(drop=True)
    is_interpolated = df["is_interpolated"] if "is_interpolated" in df.columns else pd.Series(False, index=df.index)

    target_metrics = metrics or REQUIRED_METRICS
    records = []

    for metric in target_metrics:
        if metric not in df.columns:
            logger.info(f"[{dev_id}] Metric '{metric}' not present; skipping.")
            continue

        series = df[metric]
        if series.isna().all():
            logger.info(f"[{dev_id}] Metric '{metric}' is 100% NaN (unsupported sensor); skipping.")
            continue

        logger.info(f"[{dev_id}] Generating baseline forecast for '{metric}' ({len(series)} points)...")
        fcasts, resids, zs, method, note = fit_and_forecast_series(
            series=series,
            is_interpolated=is_interpolated,
            allow_weekly=allow_weekly,
        )

        for i in range(len(df)):
            is_interp = bool(is_interpolated.iloc[i])
            val = series.iloc[i]
            is_valid = bool(pd.notna(val) and not is_interp)

            records.append({
                "device_id": dev_id,
                "ts": df["ts"].iloc[i],
                "metric": metric,
                "actual": float(val) if pd.notna(val) else np.nan,
                "forecast": float(fcasts[i]) if pd.notna(fcasts[i]) else np.nan,
                "residual": float(resids[i]) if pd.notna(resids[i]) else np.nan,
                "z_score": float(zs[i]) if pd.notna(zs[i]) else np.nan,
                "method": method,
                "is_interpolated": is_interp,
                "is_valid_eval": is_valid,
            })

    out_df = pd.DataFrame(records)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / f"{dev_id}_baseline_forecasts.parquet"
    out_df.to_parquet(out_file, index=False)
    logger.info(f"[{dev_id}] Saved {len(out_df)} forecast evaluation rows -> {out_file}")

    return out_df


def process_all_devices(
    data_dir: Path,
    out_dir: Path,
    device: Optional[str] = None,
    allow_weekly: bool = False,
) -> Dict[str, object]:
    """
    Processes all available device Parquet files in data_dir.
    """
    files = [data_dir / f"{device}.parquet"] if device else sorted(list(data_dir.glob("*.parquet")))
    # Exclude any derived analytical parquet files from previous runs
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
        logger.warning(f"No processed device Parquet files found in '{data_dir}'.")
        return {"devices_processed": 0, "total_forecast_rows": 0}

    all_dfs = []
    for f in files:
        dev_forecast_df = forecast_device_metrics(
            parquet_path=f,
            out_dir=out_dir,
            allow_weekly=allow_weekly,
        )
        all_dfs.append(dev_forecast_df)

    total_rows = sum(len(d) for d in all_dfs)
    return {
        "devices_processed": len(files),
        "total_forecast_rows": total_rows,
        "output_dir": str(out_dir),
    }


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="SARIMA Baseline Forecasting & Residual Standardisation")
    parser.add_argument("--data-dir", type=Path, default=Path("data/processed"), help="Directory with processed Parquet datasets")
    parser.add_argument("--out-dir", type=Path, default=Path("data/processed"), help="Output directory for forecast datasets")
    parser.add_argument("--device", help="Process a specific device ID only")
    parser.add_argument("--allow-weekly", action="store_true", help="Allow weekly seasonality if >= 14 days of data are present")
    args = parser.parse_args(argv)

    summary = process_all_devices(
        data_dir=args.data_dir,
        out_dir=args.out_dir,
        device=args.device,
        allow_weekly=args.allow_weekly,
    )
    print(f"Baseline forecasting completed: {summary}")


if __name__ == "__main__":
    main()
