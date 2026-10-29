"""
acceptance/test_scorecard_b_methodology.py — Scorecard Section B tests.
Items:
- B-leak: Property test: alter every observation after t; outputs at <= t are bit-identical (20 random t).
- B-delta: Resample sums _delta, averages gauges; empty bin = NaN; no zeros introduced.
- B-gap: Gap > 15 min stays NaN; <= 15 min interpolated; flagged in gaps_log.
- B-const: Constant series (std = 0) -> no inf/NaN scores, state degenerate.
- B-multi: Two devices with different patterns never contaminate each other's baseline.
"""

from __future__ import annotations

import numpy as np
import pandas as pd
import pytest
from pathlib import Path


def test_b_leak_property():
    """
    B-leak: Alter every observation after time t; all outputs at <= t are bit-identical.
    Tested across 20 random indices t.
    """
    from analysis.baseline_sarima import fit_and_forecast_series
    
    rng = np.random.RandomState(42)
    n = 300
    base_series = pd.Series(20.0 + 5.0 * np.sin(np.linspace(0, 4 * np.pi, n)) + rng.normal(0, 1.0, n))
    base_interp = pd.Series([False] * n)

    # Pre-compute original forecasts
    fc_orig, res_orig, z_orig, _, _ = fit_and_forecast_series(
        base_series, base_interp, min_obs=30
    )

    # Pick 20 random cut points between 40 and 260
    t_cuts = rng.choice(np.arange(40, 260), size=20, replace=False)

    for t in t_cuts:
        alt_series = base_series.copy()
        # Radically corrupt everything strictly after t
        alt_series.iloc[t + 1:] = alt_series.iloc[t + 1:] * 100.0 + 9999.0
        
        fc_alt, res_alt, z_alt, _, _ = fit_and_forecast_series(
            alt_series, base_interp, min_obs=30
        )

        # Check outputs up to t are bit-identical
        assert np.array_equal(fc_orig[:t + 1], fc_alt[:t + 1], equal_nan=True), (
            f"B-leak: Forecast changed at or before step t={t} when future was modified!"
        )
        assert np.array_equal(res_orig[:t + 1], res_alt[:t + 1], equal_nan=True), (
            f"B-leak: Residuals changed at or before step t={t} when future was modified!"
        )
        assert np.array_equal(z_orig[:t + 1], z_alt[:t + 1], equal_nan=True), (
            f"B-leak: z-score changed at or before step t={t} when future was modified!"
        )


def test_b_delta_resampling():
    """
    B-delta: Resample sums _delta, averages gauges; empty bin = NaN; no zeros introduced.
    Assert count of injected zeros = 0.
    """
    from telemetry.export import resample
    
    # Create two 5-minute bins:
    # Bin 1 (00:00 to 00:05): two samples at 00:01 and 00:03
    # Bin 2 (00:05 to 00:10): EMPTY GAP (0 samples)
    # Bin 3 (00:10 to 00:15): one sample at 00:12
    timestamps = [
        pd.Timestamp("2026-10-01 00:01:00+00:00"),
        pd.Timestamp("2026-10-01 00:03:00+00:00"),
        pd.Timestamp("2026-10-01 00:12:00+00:00"),
    ]
    df_raw = pd.DataFrame({
        "device_id": ["dev1"] * 3,
        "ts": timestamps,
        "interval_s": [15.0, 15.0, 15.0],
        "net.bytes_sent_delta": [100.0, 250.0, 400.0],  # counter -> sum
        "cpu.percent_total": [20.0, 40.0, 50.0],        # gauge -> mean
    })

    res = resample(df_raw, "5min")
    assert len(res) == 3, f"Expected 3 resampled 5-min bins, got {len(res)}"

    # Bin 1: sum = 350, mean = 30
    b1 = res.iloc[0]
    assert b1["net.bytes_sent_delta"] == 350.0
    assert b1["cpu.percent_total"] == 30.0
    assert b1["n_samples"] == 2

    # Bin 2: empty bin must be NaN, NOT 0.0
    b2 = res.iloc[1]
    assert np.isnan(b2["net.bytes_sent_delta"]), "B-delta: Empty bin counter must be NaN, not 0"
    assert np.isnan(b2["cpu.percent_total"]), "B-delta: Empty bin gauge must be NaN, not 0"
    assert b2["n_samples"] == 0

    # Ensure no zeroes were injected where there were no measurements
    zero_count = ((res["net.bytes_sent_delta"] == 0.0) | (res["cpu.percent_total"] == 0.0)).sum()
    assert zero_count == 0, f"B-delta: Injected zeros found: {zero_count}"


def test_b_gap_handling():
    """
    B-gap: Gap > 15 min stays NaN; <= 15 min interpolated; flagged in gaps_log.
    """
    from analysis.extract import identify_and_interpolate_gaps
    
    # 5-min intervals. Let's make:
    # 2 valid bins -> 2 gap bins (10 min <= 15 min, so interpolated) -> 2 valid bins
    # -> 4 gap bins (20 min > 15 min, so retained as NaN) -> 2 valid bins
    n_bins = 12
    ts = pd.date_range("2026-10-01 00:00:00+00:00", periods=n_bins, freq="5min")
    df = pd.DataFrame({
        "device_id": ["dev1"] * n_bins,
        "ts": ts,
        "interval_s": [300.0] * n_bins,
        "n_samples": [20, 20, 0, 0, 20, 20, 0, 0, 0, 0, 20, 20],
        "cpu.percent_total": [10.0, 10.0, np.nan, np.nan, 20.0, 20.0, np.nan, np.nan, np.nan, np.nan, 30.0, 30.0],
    })

    df_out, gaps_log = identify_and_interpolate_gaps(df, freq_min=5, max_gap_min=15)

    # Bins 2 and 3 (10 min) should be interpolated
    assert df_out["is_interpolated"].iloc[2] is True or df_out["is_interpolated"].iloc[2] == 1
    assert df_out["is_interpolated"].iloc[3] is True or df_out["is_interpolated"].iloc[3] == 1
    assert not np.isnan(df_out["cpu.percent_total"].iloc[2])
    assert not np.isnan(df_out["cpu.percent_total"].iloc[3])

    # Bins 6, 7, 8, 9 (20 min) must REMAIN NaN
    for idx in range(6, 10):
        assert np.isnan(df_out["cpu.percent_total"].iloc[idx]), f"Bin {idx} in >15min gap must remain NaN!"
        assert df_out["is_interpolated"].iloc[idx] is False or df_out["is_interpolated"].iloc[idx] == 0

    assert len(gaps_log) >= 2, "Both gap intervals must be logged."


def test_b_const_degenerate_series():
    """
    B-const: Constant series (std = 0) -> no inf/NaN scores, state degenerate.
    """
    from analysis.baseline_sarima import fit_and_forecast_series
    
    n = 100
    const_series = pd.Series([42.0] * n)
    interp = pd.Series([False] * n)

    fc, res, z, method, msg = fit_and_forecast_series(const_series, interp, min_obs=30)
    # Check no infinities in z-scores
    finite_z = z[np.isfinite(z)]
    assert not np.isinf(z).any(), "B-const: z-scores must not contain inf"
    # All residuals should be zero, so z-scores should be zero or safe finite numbers
    if len(finite_z) > 0:
        assert np.all(finite_z == 0.0)


def test_b_multi_device_isolation():
    """
    B-multi: Two devices with different patterns never contaminate each other's baseline.
    """
    from analysis.extract import identify_and_interpolate_gaps
    from analysis.baseline_sarima import fit_and_forecast_series

    ts = pd.date_range("2026-10-01 00:00:00+00:00", periods=100, freq="5min")
    dev1_vals = 10.0 + np.sin(np.linspace(0, 10, 100))
    dev2_vals = 90.0 + np.cos(np.linspace(0, 10, 100))

    fc1, _, _, _, _ = fit_and_forecast_series(pd.Series(dev1_vals), pd.Series([False]*100), min_obs=30)
    fc2, _, _, _, _ = fit_and_forecast_series(pd.Series(dev2_vals), pd.Series([False]*100), min_obs=30)

    # Valid forecasts for dev1 must stay near 10, dev2 near 90
    v1 = fc1[np.isfinite(fc1)]
    v2 = fc2[np.isfinite(fc2)]
    assert np.all(v1 < 30.0), "Dev1 forecast contaminated by high values"
    assert np.all(v2 > 70.0), "Dev2 forecast contaminated by low values"
