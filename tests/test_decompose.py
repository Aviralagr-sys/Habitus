import numpy as np
import pandas as pd
import pytest
from pathlib import Path

from analysis.decompose import (
    decompose_series_rolling,
    decompose_device_metrics,
    DAILY_SEASONAL_PERIOD,
    WEEKLY_SEASONAL_PERIOD,
    MIN_OBS_WEEKLY_MSTL,
)


def test_synthetic_trend_seasonality_decomposition():
    # Construct synthetic series: linear trend + sine seasonal (period=12, length=36)
    np.random.seed(42)
    p = 12
    n = 36  # 3 full cycles
    t = np.arange(n)
    true_trend = 0.5 * t + 10.0
    true_season = 3.0 * np.sin(2 * np.pi * t / p)
    noise = np.random.normal(0, 0.1, n)
    y = pd.Series(true_trend + true_season + noise)
    is_interp = pd.Series([False] * n)

    decomp = decompose_series_rolling(y, is_interp, period=p, window_length=24, stride=1)

    # First W-1 = 23 points are warm-up/insufficient history
    assert (decomp["status"].iloc[:23] == "insufficient_history").all()

    # Points from index 23 onward should have succeeded
    assert (decomp["status"].iloc[23:] == "success").all()
    assert decomp["method"].iloc[23] == "stl"

    # Verify that trend and seasonal were extracted reasonably close to truth at the end
    last_trend = decomp["trend"].iloc[-1]
    last_season = decomp["seasonal"].iloc[-1]
    assert np.isclose(last_trend, true_trend[-1], atol=1.5)
    assert np.isclose(last_season, true_season[-1], atol=1.5)


def test_no_future_leakage_in_trailing_decomposition():
    # Period 10, length 30
    p = 10
    n = 30
    np.random.seed(42)
    t = np.arange(n)
    y = pd.Series(0.2 * t + 5.0 * np.sin(2 * np.pi * t / p))
    is_interp = pd.Series([False] * n)

    decomp1 = decompose_series_rolling(y.copy(), is_interp, period=p, window_length=20, stride=1)
    trend_at_20_before = decomp1["trend"].iloc[20]
    season_at_20_before = decomp1["seasonal"].iloc[20]

    # Mutate future values from index 21 to 29
    y_mutated = y.copy()
    y_mutated.iloc[21:] += 500.0  # huge shock in the future

    decomp2 = decompose_series_rolling(y_mutated, is_interp, period=p, window_length=20, stride=1)
    trend_at_20_after = decomp2["trend"].iloc[20]
    season_at_20_after = decomp2["seasonal"].iloc[20]

    # Trailing decomposition at index 20 MUST be identical
    assert np.isclose(trend_at_20_before, trend_at_20_after), "Look-ahead leakage detected in trend!"
    assert np.isclose(season_at_20_before, season_at_20_after), "Look-ahead leakage detected in seasonal!"


def test_insufficient_history_short_segment():
    # Only 15 points with period 10 (needs at least 2*10 = 20)
    p = 10
    y = pd.Series(np.random.normal(5, 1, 15))
    is_interp = pd.Series([False] * 15)

    decomp = decompose_series_rolling(y, is_interp, period=p)

    # Segment is too short for STL -> status gap_segment_too_short
    assert (decomp["status"] == "gap_segment_too_short").all()
    assert decomp["trend"].isna().all()
    assert decomp["seasonal"].isna().all()
    assert decomp["resid"].isna().all()


def test_long_gaps_not_bridged():
    # 25 points, gap of 5 NaNs, then 25 points (period=10)
    p = 10
    seg1 = np.random.normal(10, 1, 25)
    gap = [np.nan] * 5
    seg2 = np.random.normal(20, 1, 25)
    y = pd.Series(list(seg1) + gap + list(seg2))
    is_interp = pd.Series([False] * len(y))

    decomp = decompose_series_rolling(y, is_interp, period=p, window_length=20)

    # Gap rows must be flagged as missing_gap
    assert (decomp["status"].iloc[25:30] == "missing_gap").all()
    assert decomp["trend"].iloc[25:30].isna().all()

    # The points in seg2 after warm-up should succeed independently
    # Indices 30 to 48 (19 points) are warm-up of seg2
    # Index 49 has 20 trailing points in seg2, so should succeed
    assert decomp["status"].iloc[49] == "success"


def test_all_nan_series():
    # 20 NaN values
    y = pd.Series([np.nan] * 20)
    is_interp = pd.Series([False] * 20)

    decomp = decompose_series_rolling(y, is_interp, period=10)
    assert (decomp["status"] == "all_missing").all()
    assert decomp["trend"].isna().all()


def test_weekly_eligibility_threshold():
    # 1000 points with allow_weekly=True
    # Since 1000 < 4032, MSTL should NOT run; it should stay with single-period STL
    assert 1000 < MIN_OBS_WEEKLY_MSTL
    p = 12
    y = pd.Series(np.random.normal(10, 1, 30))
    is_interp = pd.Series([False] * 30)

    decomp = decompose_series_rolling(y, is_interp, period=p, window_length=24, allow_weekly=True)
    # The method for successful points must be 'stl', not 'mstl'
    assert "mstl" not in decomp["method"].unique()


def test_output_schema_and_deterministic_file(tmp_path):
    p = 10
    n = 30
    df = pd.DataFrame({
        "device_id": "laptop-decomp-test",
        "ts": pd.date_range("2026-10-15 00:00:00", periods=n, freq="5min", tz="UTC"),
        "cpu.percent_total": np.random.uniform(10, 40, n),
        "conn.established": np.random.uniform(5, 50, n),
        "sys.temp_mean_c": [np.nan] * n,  # unsupported sensor
        "is_interpolated": [False] * n,
    })

    in_parquet = tmp_path / "laptop-decomp-test.parquet"
    out_dir = tmp_path / "decomp_out"
    df.to_parquet(in_parquet, index=False)

    out_df = decompose_device_metrics(
        parquet_path=in_parquet,
        out_dir=out_dir,
        metrics=["cpu.percent_total", "sys.temp_mean_c"],
        period=p,
    )

    expected_cols = [
        "device_id", "ts", "metric", "actual", "trend",
        "seasonal", "resid", "method", "status", "is_interpolated"
    ]
    for col in expected_cols:
        assert col in out_df.columns, f"Missing column {col} in output schema"

    # All-NaN metric should be skipped
    assert "sys.temp_mean_c" not in out_df["metric"].unique()
    assert "cpu.percent_total" in out_df["metric"].unique()

    # Deterministic check
    out_df_2 = decompose_device_metrics(
        parquet_path=in_parquet,
        out_dir=out_dir,
        metrics=["cpu.percent_total", "sys.temp_mean_c"],
        period=p,
    )
    pd.testing.assert_frame_equal(out_df, out_df_2)
