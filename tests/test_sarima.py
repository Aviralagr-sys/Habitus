import numpy as np
import pandas as pd
import pytest
from pathlib import Path

from analysis.baseline_sarima import (
    compute_standardized_residuals_no_leakage,
    fit_and_forecast_series,
    forecast_device_metrics,
    process_all_devices,
    DAILY_SEASONAL_PERIOD,
    WEEKLY_SEASONAL_PERIOD,
    MIN_OBS_DAILY_SARIMA,
    MIN_OBS_WEEKLY_SARIMA,
    MIN_OBS_BASIC,
)


def test_insufficient_history():
    # Only 10 points (less than min_obs=30)
    series = pd.Series(np.random.normal(10, 1, 10))
    is_interp = pd.Series([False] * 10)

    fcasts, resids, zs, method, note = fit_and_forecast_series(
        series, is_interp, min_obs=30
    )

    assert method == "insufficient_history"
    assert np.isnan(fcasts).all()
    assert np.isnan(resids).all()
    assert np.isnan(zs).all()


def test_no_lookahead_leakage_in_z_score():
    # Residuals array of length 20
    np.random.seed(42)
    resids = np.random.normal(0, 1, 20)
    
    # Calculate z-score at step 10
    z1 = compute_standardized_residuals_no_leakage(resids.copy())
    z_step_10_before = z1[10]

    # Mutate values at future steps (11 through 19)
    resids_mutated_future = resids.copy()
    resids_mutated_future[11:] += 100.0  # huge change in the future

    z2 = compute_standardized_residuals_no_leakage(resids_mutated_future)
    z_step_10_after = z2[10]

    # z[10] MUST BE IDENTICAL because future steps cannot leak into past standardization
    assert np.isclose(z_step_10_before, z_step_10_after), "Look-ahead leakage detected in z-score calculation!"


def test_interpolated_points_excluded_from_training():
    # 50 points, with 5 interpolated points in the middle
    np.random.seed(42)
    vals = np.linspace(10, 60, 50)
    series = pd.Series(vals)
    is_interp = pd.Series([False] * 50)
    is_interp.iloc[20:25] = True  # marked as interpolated

    fcasts, resids, zs, method, note = fit_and_forecast_series(
        series, is_interp, min_obs=30
    )

    # Valid evaluation points must be non-interpolated
    assert method in ["sarima", "holt_winters", "naive", "seasonal_naive"]
    # Interpolated indices should not have valid genuine residuals
    assert np.isnan(resids[20:25]).all(), "Interpolated points must not be evaluated as genuine observations"


def test_seasonal_eligibility_thresholds():
    # 100 points: eligible for basic model, but NOT daily SARIMA (needs 576)
    series_short = pd.Series(np.random.normal(20, 2, 100))
    is_interp_short = pd.Series([False] * 100)

    _, _, _, method_short, _ = fit_and_forecast_series(
        series_short, is_interp_short
    )
    # Since N=100 < 576, daily SARIMA must not run; should fall back to naive/holt-winters
    assert method_short in ["naive", "holt_winters"]
    assert method_short != "sarima", "SARIMA should not run with N < 576 daily cycles"


def test_deterministic_output_and_schema(tmp_path):
    # Create mock parquet file with required metrics
    df = pd.DataFrame({
        "device_id": "laptop-test",
        "ts": pd.date_range("2026-10-15 00:00:00", periods=50, freq="5min", tz="UTC"),
        "cpu.percent_total": np.random.uniform(5, 50, 50),
        "net.bytes_sent_delta": np.random.uniform(1000, 50000, 50),
        "conn.established": np.random.randint(10, 100, 50).astype(float),
        "sys.temp_mean_c": [np.nan] * 50,  # all-NaN metric (unsupported sensor)
        "is_interpolated": [False] * 50,
    })

    in_parquet = tmp_path / "laptop-test.parquet"
    out_dir = tmp_path / "forecast_out"
    df.to_parquet(in_parquet, index=False)

    out_df = forecast_device_metrics(
        parquet_path=in_parquet,
        out_dir=out_dir,
        metrics=["cpu.percent_total", "conn.established", "sys.temp_mean_c"],
    )

    # Verify output schema
    expected_cols = [
        "device_id", "ts", "metric", "actual", "forecast",
        "residual", "z_score", "method", "is_interpolated", "is_valid_eval"
    ]
    for col in expected_cols:
        assert col in out_df.columns, f"Missing column {col} in output schema"

    # All-NaN metric sys.temp_mean_c should have been safely skipped
    assert "sys.temp_mean_c" not in out_df["metric"].unique()

    # Metrics that ran should be cpu.percent_total and conn.established
    assert set(out_df["metric"].unique()) == {"cpu.percent_total", "conn.established"}

    # Repeated runs on same data must produce identical forecasts (deterministic)
    out_df_2 = forecast_device_metrics(
        parquet_path=in_parquet,
        out_dir=out_dir,
        metrics=["cpu.percent_total", "conn.established", "sys.temp_mean_c"],
    )
    pd.testing.assert_frame_equal(out_df, out_df_2)
