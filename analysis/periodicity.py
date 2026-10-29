"""
analysis/periodicity.py — Residual Periodicity Analysis via FFT & ACF.

Objective:
  Analyse residual periodicity using FFT peak strength and Autocorrelation (ACF)
  over rolling 1-hour windows (12 observations at 5-minute sampling).
  
Rationale:
  Normal baseline series exhibit daily/weekly rhythms that are captured by SARIMA or STL.
  Residuals (e_t = y_t - y_hat_t) from benign operations should approximate uncorrelated noise.
  Periodic malware beaconing (e.g. C2 polling every 10, 15, or 20 minutes) injects artificial
  periodicity strictly into the residuals.
  
Features Computed:
  1. fft_peak_strength: Ratio of maximum AC spectral power to total AC power in [0, 1].
     Pure periodic signals approach 1.0; white noise averages ~ 1 / K_bins.
  2. acf_peak_strength: Maximum positive autocorrelation at lags >= 2 in [0, 1].
  3. dominant_period_min: Estimated periodicity in minutes (e.g. 10.0, 15.0, 20.0).
  
Data Integrity:
  - Strictly trailing / causal: window [t - W + 1 : t + 1] contains only data <= t.
  - Excludes interpolated points (is_interpolated == True) from periodicity calculations.
  - Gaps are not bridged; requires >= min_valid points in the window (default 8 of 12).
  - Explicit statuses: 'success', 'insufficient_history', 'missing_gap', 'zero_variance'.
"""

from __future__ import annotations

import argparse
import logging
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import numpy as np
import pandas as pd

logging.basicConfig(level=logging.INFO, format="[periodicity] %(levelname)s: %(message)s")
logger = logging.getLogger(__name__)

DEFAULT_WINDOW_BINS = 12       # 1 hour at 5-min cadence
MIN_VALID_OBS = 8              # Require at least 8 valid (non-interpolated) points in 12-bin window
CADENCE_MIN = 5.0              # 5 minutes per bin


def compute_fft_peak_ratio(x: np.ndarray, cadence_min: float = CADENCE_MIN) -> Tuple[float, float]:
    """
    Computes normalized FFT peak power ratio in [0, 1] and dominant period in minutes.
    - Mean-centers x to remove DC offset.
    - Ratio = max(power) / sum(power) for frequencies k >= 1.
    - Returns (peak_ratio, dominant_period_min).
    """
    x = np.asarray(x, dtype=float)
    n = len(x)
    if n < 4 or np.all(x == x[0]) or not np.all(np.isfinite(x)):
        return 0.0, np.nan

    x_centered = x - np.mean(x)
    fft_vals = np.fft.rfft(x_centered)
    # Exclude DC component at index 0
    power = np.abs(fft_vals[1:]) ** 2
    total_power = np.sum(power)

    if total_power < 1e-12:
        return 0.0, np.nan

    max_idx = int(np.argmax(power))
    k = max_idx + 1  # frequency index in 1 ... n//2
    period_samples = n / k
    raw_ratio = float(power[max_idx] / total_power)
    dominant_period_min = float(period_samples * cadence_min)

    # Normalize Fisher's g-statistic by removing expected uniform floor 1/K:
    k_bins = len(power)
    if k_bins > 1:
        peak_ratio = max(0.0, (raw_ratio - (1.0 / k_bins)) / (1.0 - (1.0 / k_bins)))
    else:
        peak_ratio = raw_ratio

    return min(1.0, max(0.0, peak_ratio)), dominant_period_min



def compute_acf_peak_strength(
    x: np.ndarray,
    cadence_min: float = CADENCE_MIN,
    max_lag: Optional[int] = None,
) -> Tuple[float, float]:
    """
    Computes maximum positive autocorrelation at lag >= 2 in [0, 1].
    Lag 0 is skipped (identity 1.0) and lag 1 is skipped to avoid confusing generic
    short-term AR(1) persistence with genuine multi-step periodic cycling.
    Returns (max_acf, lag_period_min).
    """
    x = np.asarray(x, dtype=float)
    n = len(x)
    if n < 5 or np.all(x == x[0]) or not np.all(np.isfinite(x)):
        return 0.0, np.nan

    x_centered = x - np.mean(x)
    var = np.sum(x_centered ** 2)
    if var < 1e-12:
        return 0.0, np.nan

    autocorr = np.correlate(x_centered, x_centered, mode="full")
    autocorr = autocorr[n - 1:] / var

    upper_lag = max_lag or max(2, n // 2)
    if len(autocorr) <= 2:
        return 0.0, np.nan

    eval_lags = autocorr[2 : upper_lag + 1]
    if len(eval_lags) == 0:
        return 0.0, np.nan

    best_idx = int(np.argmax(eval_lags))
    best_acf = float(eval_lags[best_idx])
    best_lag = best_idx + 2
    period_min = float(best_lag * cadence_min)

    return min(1.0, max(0.0, best_acf)), period_min


def analyze_residual_series_rolling(
    residuals: pd.Series,
    is_interpolated: pd.Series,
    window_bins: int = DEFAULT_WINDOW_BINS,
    min_valid: int = MIN_VALID_OBS,
) -> pd.DataFrame:
    """
    Computes rolling trailing-window FFT and ACF periodicity metrics on a residual series.
    Strictly causal: point at index i uses window [i - window_bins + 1 : i + 1].
    """
    n = len(residuals)
    fft_peak = np.full(n, np.nan, dtype=float)
    acf_peak = np.full(n, np.nan, dtype=float)
    dom_period = np.full(n, np.nan, dtype=float)
    period_score = np.full(n, np.nan, dtype=float)
    window_n = np.zeros(n, dtype=int)
    status_col = ["insufficient_history"] * n

    res_arr = residuals.values.astype(float)
    interp_arr = is_interpolated.fillna(False).values.astype(bool)

    for i in range(n):
        # Check if current point is missing or gap
        if np.isnan(res_arr[i]):
            status_col[i] = "missing_gap"
            continue

        # Trailing slice strictly ending at i
        start_idx = max(0, i - window_bins + 1)
        win_res = res_arr[start_idx : i + 1]
        win_interp = interp_arr[start_idx : i + 1]

        # Genuine valid observations (not NaN and not interpolated)
        valid_mask = np.isfinite(win_res) & (~win_interp)
        valid_pts = win_res[valid_mask]
        n_valid = len(valid_pts)
        window_n[i] = n_valid

        if n_valid < min_valid:
            status_col[i] = "insufficient_history"
            continue

        # Check for constant variance
        if np.all(valid_pts == valid_pts[0]):
            fft_peak[i] = 0.0
            acf_peak[i] = 0.0
            period_score[i] = 0.0
            status_col[i] = "zero_variance"
            continue

        # Compute FFT and ACF metrics
        f_ratio, f_period = compute_fft_peak_ratio(valid_pts)
        a_ratio, _ = compute_acf_peak_strength(valid_pts)

        # Gate FFT peak by ACF: genuine periodic signals have both autocorrelation and spectral peak
        effective_fft = f_ratio * min(1.0, max(0.0, a_ratio / 0.25)) if (a_ratio > 0 and np.isfinite(a_ratio)) else 0.0
        p_sc = min(1.0, max(0.0, 0.6 * (a_ratio if np.isfinite(a_ratio) else 0.0) + 0.4 * f_ratio))

        fft_peak[i] = effective_fft
        acf_peak[i] = a_ratio
        dom_period[i] = f_period
        period_score[i] = p_sc
        status_col[i] = "success"

    return pd.DataFrame({
        "fft_peak_strength": fft_peak,
        "acf_peak_strength": acf_peak,
        "dominant_period_min": dom_period,
        "periodicity_score": period_score,
        "window_n": window_n,
        "method": ["fft_acf_rolling"] * n,
        "status": status_col,
    })


def process_device_residuals(
    file_path: Path,
    out_dir: Path,
    source: str = "forecasts",
    window_bins: int = DEFAULT_WINDOW_BINS,
    min_valid: int = MIN_VALID_OBS,
) -> pd.DataFrame:
    """
    Loads residuals for a device, runs rolling periodicity, and saves Parquet output.
    If high-frequency raw samples exist ({dev_id}_raw.parquet), performs multi-scale
    beacon periodicity detection (e.g. 60s, 120s, 300s pulses).
    """
    df = pd.read_parquet(file_path)
    dev_id = df["device_id"].iloc[0] if "device_id" in df.columns else file_path.stem.split("_")[0]

    df["ts"] = pd.to_datetime(df["ts"], utc=True)
    df = df.sort_values("ts").reset_index(drop=True)
    is_interp = df["is_interpolated"] if "is_interpolated" in df.columns else pd.Series(False, index=df.index)

    # Check for raw samples parquet to enable fine-grained beacon detection
    raw_path = out_dir / f"{dev_id}_raw.parquet"
    df_raw = None
    if raw_path.exists():
        try:
            df_raw = pd.read_parquet(raw_path)
            if "ts" in df_raw.columns:
                df_raw["ts"] = pd.to_datetime(df_raw["ts"], utc=True)
                df_raw = df_raw.sort_values("ts").reset_index(drop=True)
        except Exception as e:
            logger.warning(f"Failed to load raw samples from {raw_path}: {e}")

    # Determine residual column based on source
    res_col = "residual" if "residual" in df.columns else ("resid" if "resid" in df.columns else None)
    if res_col is None:
        raise ValueError(f"No residual column found in {file_path}. Expected 'residual' or 'resid'.")

    metrics = df["metric"].unique()
    all_records = []

    for metric in metrics:
        sub = df[df["metric"] == metric].copy().sort_values("ts").reset_index(drop=True)
        logger.info(f"[{dev_id}] Analyzing residual periodicity for '{metric}' ({len(sub)} points)...")

        period_df = analyze_residual_series_rolling(
            residuals=sub[res_col],
            is_interpolated=sub["is_interpolated"] if "is_interpolated" in sub.columns else is_interp,
            window_bins=window_bins,
            min_valid=min_valid,
        )

        has_raw = (df_raw is not None) and (metric in df_raw.columns)
        if has_raw:
            raw_ts = df_raw["ts"].values
            raw_vals = df_raw[metric].values.astype(float)
            t_ends = sub["ts"].values
            t_starts = t_ends - np.timedelta64(3600, "s")
            idx_starts = np.searchsorted(raw_ts, t_starts)
            idx_ends = np.searchsorted(raw_ts, t_ends, side="right")

        for i in range(len(sub)):
            base_p_score = float(period_df["periodicity_score"].iloc[i]) if pd.notna(period_df["periodicity_score"].iloc[i]) else 0.0
            base_fft = float(period_df["fft_peak_strength"].iloc[i]) if pd.notna(period_df["fft_peak_strength"].iloc[i]) else 0.0

            if has_raw:
                i_s = idx_starts[i]
                i_e = idx_ends[i]
                if (i_e - i_s) >= 40:
                    hf_score, _ = detect_beacon_periodicity(raw_vals[i_s:i_e], cadence_s=15.0)
                else:
                    hf_score = 0.0
                final_p_score = max(base_p_score, hf_score)
                if hf_score >= 0.6:
                    base_fft = max(base_fft, hf_score)
            else:
                final_p_score = base_p_score

            all_records.append({
                "device_id": dev_id,
                "ts": sub["ts"].iloc[i],
                "metric": metric,
                "residual": float(sub[res_col].iloc[i]) if pd.notna(sub[res_col].iloc[i]) else np.nan,
                "fft_peak_strength": base_fft,
                "acf_peak_strength": float(period_df["acf_peak_strength"].iloc[i]) if pd.notna(period_df["acf_peak_strength"].iloc[i]) else np.nan,
                "dominant_period_min": float(period_df["dominant_period_min"].iloc[i]) if pd.notna(period_df["dominant_period_min"].iloc[i]) else np.nan,
                "periodicity_score": final_p_score,
                "window_n": int(period_df["window_n"].iloc[i]),
                "source": source,
                "method": str(period_df["method"].iloc[i]),
                "status": str(period_df["status"].iloc[i]),
                "is_interpolated": bool(sub["is_interpolated"].iloc[i]) if "is_interpolated" in sub.columns else False,
            })

    out_df = pd.DataFrame(all_records)
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / f"{dev_id}_periodicity.parquet"
    out_df.to_parquet(out_file, index=False)
    logger.info(f"[{dev_id}] Saved {len(out_df)} periodicity evaluation rows -> {out_file}")

    return out_df



def process_all_devices(
    data_dir: Path,
    out_dir: Path,
    source: str = "forecasts",
    device: Optional[str] = None,
    window_bins: int = DEFAULT_WINDOW_BINS,
    min_valid: int = MIN_VALID_OBS,
) -> Dict[str, object]:
    """
    Discovers device residual files and runs periodicity analysis.
    """
    pattern = f"*{device}*_baseline_forecasts.parquet" if (device and source == "forecasts") else (
        f"*{device}*_decomposition.parquet" if (device and source == "decomposition") else (
            "*_baseline_forecasts.parquet" if source == "forecasts" else "*_decomposition.parquet"
        )
    )

    files = sorted(list(data_dir.glob(pattern)))
    if not files:
        # Fallback to any file with matching device
        files = sorted(list(data_dir.glob(f"*{device}*.parquet"))) if device else []
        files = [f for f in files if not f.name.endswith("_periodicity.parquet")]

    if not files:
        logger.warning(f"No matching residual Parquet files found in '{data_dir}' with pattern '{pattern}'.")
        return {"devices_processed": 0, "total_rows": 0}

    all_dfs = []
    for f in files:
        df_out = process_device_residuals(
            file_path=f,
            out_dir=out_dir,
            source=source,
            window_bins=window_bins,
            min_valid=min_valid,
        )
        all_dfs.append(df_out)

    total_rows = sum(len(d) for d in all_dfs)
    return {
        "devices_processed": len(files),
        "total_periodicity_rows": total_rows,
        "source": source,
        "output_dir": str(out_dir),
    }

def detect_beacon_periodicity(pts: np.ndarray, cadence_s: float = 15.0) -> Tuple[float, float]:
    """
    Detects periodic beaconing in high-frequency series (e.g. 15s cadence).
    Returns (periodicity_score in [0, 1], detected_period_s).
    """
    pts = np.asarray(pts, dtype=float)
    n = len(pts)
    if n < 8:
        return 0.0, float("nan")

    # Detrend using polynomial to eliminate slow 24-hour baseline drifts
    t = np.arange(n)
    poly = np.polyfit(t, pts, deg=2)
    x = pts - np.polyval(poly, t)
    x = x - np.median(x)
    var = np.sum(x ** 2)
    if var < 1e-12:
        return 0.0, float("nan")

    # Autocorrelation over lags corresponding to 30s <= period <= 600s
    autocorr = np.correlate(x, x, mode="full")[n - 1:] / var

    min_lag = max(2, int(round(30.0 / cadence_s)))
    max_lag = min(len(autocorr) - 1, int(round(600.0 / cadence_s)))

    if max_lag <= min_lag:
        return 0.0, float("nan")

    search_region = autocorr[min_lag:max_lag + 1]
    best_idx = np.argmax(search_region)
    best_lag = min_lag + best_idx
    acf_peak = search_region[best_idx]

    # Verify if an earlier fundamental sub-multiple exists
    for div in [2, 3, 4, 5]:
        sub_lag = int(round(best_lag / div))
        if sub_lag >= min_lag:
            sub_window = autocorr[max(min_lag, sub_lag - 1): min(max_lag, sub_lag + 2)]
            if len(sub_window) and np.max(sub_window) >= 0.75 * acf_peak and np.max(sub_window) >= 0.5:
                best_lag = sub_lag
                acf_peak = np.max(sub_window)
                break

    detected_period_s = best_lag * cadence_s

    # FFT spectral verification
    fft_vals = np.fft.rfft(x)
    power = np.abs(fft_vals[1:]) ** 2
    total_power = np.sum(power)
    k_expected = int(round(n / best_lag)) - 1
    if 0 <= k_expected < len(power) and total_power > 1e-12:
        p_fund = power[k_expected]
        k_harm = 2 * (k_expected + 1) - 1
        p_harm = power[k_harm] if k_harm < len(power) else 0.0
        fft_conc = (p_fund + p_harm) / total_power
    else:
        fft_conc = 0.0

    score = min(1.0, max(0.0, 0.6 * acf_peak + 0.4 * min(1.0, fft_conc * 4.0)))
    return float(score), float(detected_period_s)


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Residual Periodicity Analysis (FFT & ACF)")
    parser.add_argument("--data-dir", type=Path, default=Path("data/processed"), help="Processed Parquets directory")
    parser.add_argument("--out-dir", type=Path, default=Path("data/processed"), help="Output directory")
    parser.add_argument("--source", choices=["forecasts", "decomposition"], default="forecasts",
                        help="Residual source: 'forecasts' (SARIMA residuals) or 'decomposition' (STL residuals)")
    parser.add_argument("--device", help="Process specific device only")
    parser.add_argument("--window-bins", type=int, default=DEFAULT_WINDOW_BINS, help="Trailing window size in bins (default 12 for 1h)")
    parser.add_argument("--min-valid", type=int, default=MIN_VALID_OBS, help="Minimum valid observations in window (default 8)")
    args = parser.parse_args(argv)

    summary = process_all_devices(
        data_dir=args.data_dir,
        out_dir=args.out_dir,
        source=args.source,
        device=args.device,
        window_bins=args.window_bins,
        min_valid=args.min_valid,
    )
    print(f"Residual periodicity analysis complete: {summary}")


if __name__ == "__main__":
    main()
