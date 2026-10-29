import numpy as np
import pandas as pd
import pytest
from pathlib import Path

from analysis.periodicity import (
    compute_fft_peak_ratio,
    compute_acf_peak_strength,
    analyze_residual_series_rolling,
    process_device_residuals,
    DEFAULT_WINDOW_BINS,
    MIN_VALID_OBS,
)


def test_synthetic_periodic_signal():
    # Pure periodic beacon: period 3 samples = 15 minutes (at 5-min cadence)
    t = np.arange(12)
    # Sinusoid with period 3
    periodic_res = np.sin(2 * np.pi * t / 3.0)
    
    ratio, dom_period = compute_fft_peak_ratio(periodic_res)
    acf_val, acf_period = compute_acf_peak_strength(periodic_res)

    assert ratio > 0.85, f"Expected high FFT peak ratio for pure periodic signal, got {ratio}"
    assert np.isclose(dom_period, 15.0), f"Expected dominant period of 15 min, got {dom_period}"
    assert acf_val > 0.6, f"Expected strong ACF peak at lag 3, got {acf_val}"
    assert np.isclose(acf_period, 15.0), f"Expected ACF period of 15 min, got {acf_period}"


def test_constant_signal_zero_variance():
    const_res = np.full(12, 5.0)
    ratio, dom_period = compute_fft_peak_ratio(const_res)
    acf_val, acf_period = compute_acf_peak_strength(const_res)

    assert ratio == 0.0
    assert acf_val == 0.0
    assert np.isnan(dom_period)
    assert np.isnan(acf_period)


def test_white_noise_low_periodicity():
    np.random.seed(42)
    noise = np.random.normal(0, 1, 12)
    ratio, _ = compute_fft_peak_ratio(noise)
    # White noise should have power spread across bins (well below 0.7)
    assert ratio < 0.65, f"White noise should not have dominant peak, got {ratio}"


def test_insufficient_history():
    # Only 5 points (less than min_valid=8)
    res = pd.Series([1.0, 2.0, 1.0, 2.0, 1.0])
    interp = pd.Series([False] * 5)

    df_out = analyze_residual_series_rolling(res, interp, window_bins=12, min_valid=8)
    assert (df_out["status"] == "insufficient_history").all()
    assert df_out["fft_peak_strength"].isna().all()
    assert df_out["acf_peak_strength"].isna().all()


def test_no_future_leakage_in_rolling_periodicity():
    # 20 points
    np.random.seed(42)
    res = pd.Series(np.random.normal(0, 1, 20))
    interp = pd.Series([False] * 20)

    df1 = analyze_residual_series_rolling(res.copy(), interp, window_bins=12, min_valid=8)
    fft_11_before = df1["fft_peak_strength"].iloc[11]
    acf_11_before = df1["acf_peak_strength"].iloc[11]

    # Mutate future values at t = 12..19
    res_mutated = res.copy()
    res_mutated.iloc[12:] += 50.0  # huge shock in the future

    df2 = analyze_residual_series_rolling(res_mutated, interp, window_bins=12, min_valid=8)
    fft_11_after = df2["fft_peak_strength"].iloc[11]
    acf_11_after = df2["acf_peak_strength"].iloc[11]

    # Step 11 periodicity MUST be identical
    assert np.isclose(fft_11_before, fft_11_after), "Look-ahead leakage detected in FFT peak!"
    assert np.isclose(acf_11_before, acf_11_after), "Look-ahead leakage detected in ACF peak!"


def test_interpolated_points_excluded_from_window_count():
    # 12 points, but 6 are interpolated (so only 6 valid points < min_valid=8)
    res = pd.Series(np.sin(np.arange(12)))
    interp = pd.Series([False] * 12)
    interp.iloc[2:8] = True  # 6 interpolated

    df_out = analyze_residual_series_rolling(res, interp, window_bins=12, min_valid=8)
    # At index 11, valid count is 12 - 6 = 6 < 8, so must be insufficient_history
    assert df_out["status"].iloc[11] == "insufficient_history"
    assert df_out["window_n"].iloc[11] == 6


def test_periodicity_output_schema_and_deterministic(tmp_path):
    n = 25
    df_forecasts = pd.DataFrame({
        "device_id": "laptop-period-test",
        "ts": pd.date_range("2026-10-15 00:00:00", periods=n, freq="5min", tz="UTC"),
        "metric": ["cpu.percent_total"] * n,
        "actual": np.random.uniform(10, 50, n),
        "forecast": np.random.uniform(10, 50, n),
        "residual": np.random.normal(0, 1, n),
        "z_score": np.random.normal(0, 1, n),
        "method": ["sarima"] * n,
        "is_interpolated": [False] * n,
        "is_valid_eval": [True] * n,
    })

    in_parquet = tmp_path / "laptop-period-test_baseline_forecasts.parquet"
    out_dir = tmp_path / "period_out"
    df_forecasts.to_parquet(in_parquet, index=False)

    out_df = process_device_residuals(
        file_path=in_parquet,
        out_dir=out_dir,
        source="forecasts",
        window_bins=12,
        min_valid=8,
    )

    expected_cols = [
        "device_id", "ts", "metric", "residual", "fft_peak_strength",
        "acf_peak_strength", "dominant_period_min", "window_n",
        "source", "method", "status", "is_interpolated"
    ]
    for col in expected_cols:
        assert col in out_df.columns, f"Missing column {col} in output schema"

    # Determinism check
    out_df_2 = process_device_residuals(
        file_path=in_parquet,
        out_dir=out_dir,
        source="forecasts",
        window_bins=12,
        min_valid=8,
    )
    pd.testing.assert_frame_equal(out_df, out_df_2)
