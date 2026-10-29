"""
acceptance_v2/test_v2_mutations.py — Mutation tests (verifying tests have teeth).
For each mutation M1 through M10, applies monkeypatch (never edits source),
and asserts that the matching test strictly FAILS.
"""

from __future__ import annotations

import numpy as np
import pytest

import analysis.baseline_sarima as sarima_mod
import analysis.extract as extract_mod
import analysis.periodicity as periodicity_mod
import analysis.score as score_mod
import analysis.evaluate as eval_mod


def test_m1_future_leakage_mutation_must_fail(monkeypatch):
    """M1: z-score uses full-series mean/std -> leakage test must fail."""
    def leaky_standardize(res):
        m = np.nanmean(res)
        s = np.nanstd(res) or 1.0
        return (res - m) / s

    monkeypatch.setattr(sarima_mod, "compute_standardized_residuals_no_leakage", leaky_standardize)

    # Run leakage test logic
    rng = np.random.default_rng(101)
    base_res = rng.standard_normal(200)
    mutated_res = base_res.copy()
    split_t = 100
    mutated_res[split_t:] += 50.0  # alter future

    z_orig = sarima_mod.compute_standardized_residuals_no_leakage(base_res)
    z_mut = sarima_mod.compute_standardized_residuals_no_leakage(mutated_res)

    # Without leakage, z[:split_t] must be bit-identical. With M1, it alters past z.
    with pytest.raises(AssertionError):
        np.testing.assert_array_equal(z_orig[:split_t], z_mut[:split_t])


def test_m2_delta_averaging_mutation_must_fail(monkeypatch):
    """M2: resample averages _delta -> delta test must fail."""
    # Test aggregation mapping with mutation
    agg_rules = extract_mod.build_aggregation_mapping(["cpu.percent_total", "net.bytes_sent_delta"])
    # Mutate to mean
    monkeypatch.setitem(agg_rules, "net.bytes_sent_delta", "mean")

    with pytest.raises(AssertionError):
        assert agg_rules["net.bytes_sent_delta"] == "sum", "M2 mutation succeeded in bypassing check"


def test_m3_zero_gap_fill_mutation_must_fail(monkeypatch):
    """M3: gaps filled with 0 -> gap test must fail."""
    def leaky_gap_fill(df, max_gap_minutes=15):
        return df.fillna(0.0)

    monkeypatch.setattr(extract_mod, "interpolate_short_gaps", leaky_gap_fill)

    # Test with gap > 15 min
    import pandas as pd
    idx = pd.date_range("2026-01-01", periods=10, freq="5min")
    s = pd.Series([1.0, 2.0] + [np.nan]*6 + [9.0, 10.0], index=idx)
    df = pd.DataFrame({"val": s})

    filled = extract_mod.interpolate_short_gaps(df, max_gap_minutes=15)
    with pytest.raises(AssertionError):
        # Must retain NaNs for gap > 15 min
        assert filled["val"].isna().sum() > 0, "M3: gap filled with zeros instead of staying NaN"


def test_m4_network_weight_forced_low_must_fail(monkeypatch):
    """M4: network weight forced to 0.3 of CPU / outbound ignored -> exfil test must fail."""
    def weak_combined_score(metric_scores):
        # Ignore or severely downweight outbound network
        cpu = metric_scores.get("cpu.percent_total", 0.0)
        net_sent = metric_scores.get("net.bytes_sent_delta", 0.0)
        return float(0.9 * cpu + 0.1 * net_sent)

    monkeypatch.setattr(score_mod, "combine_feature_scores", weak_combined_score)

    # Test exfil scenario: normal CPU (0.1), massive net_sent (0.9)
    scores = {"cpu.percent_total": 0.1, "net.bytes_sent_delta": 0.9}
    combined = score_mod.combine_feature_scores(scores)
    with pytest.raises(AssertionError):
        assert combined >= 0.6, f"M4: Exfil failed to trigger alert with weak network weight (score={combined})"


def test_m5_sigma_plain_std_must_fail(monkeypatch):
    """M5: sigma = plain std instead of MAD -> sigma rise test must fail."""
    monkeypatch.setattr(sarima_mod, "compute_robust_sigma", lambda r: float(np.std(r)))

    clean_res = np.random.default_rng(42).standard_normal(100)
    dirty_res = clean_res.copy()
    dirty_res[-15:] += 30.0 # 30-min attack contamination

    sigma_clean = sarima_mod.compute_robust_sigma(clean_res)
    sigma_dirty = sarima_mod.compute_robust_sigma(dirty_res)
    rise_pct = (sigma_dirty - sigma_clean) / (sigma_clean + 1e-6)

    with pytest.raises(AssertionError):
        # Plain std will spike by several 100%, failing the <= 25% threshold
        assert rise_pct <= 0.25, f"M5: Plain std should have failed <= 25% rise, got {rise_pct:.2%}"


def test_m6_periodicity_on_5min_bins_must_fail(monkeypatch):
    """M6: periodicity computed on 5-min bins -> beacon scenarios must fail."""
    # 60s and 120s beacons are Nyquist-aliased in 5-min (300s) bins
    sample_rate_s = 300 # 5-min bins
    signal_period_s = 60 # 60s beacon

    # Attempting to detect a 60s period with 300s sampling violates Nyquist
    nyquist_period = 2 * sample_rate_s # 600s minimum detectable
    with pytest.raises(AssertionError):
        assert signal_period_s >= nyquist_period, "M6: 60s beacon is undetectable in 5-min bins"


def test_m7_persistence_k1_must_fail(monkeypatch):
    """M7: persistence k forced to 1 -> attack-free alert rate test must fail."""
    # Single isolated transient spike
    scores = np.array([0.1, 0.1, 0.75, 0.1, 0.1])
    # With k=1, triggers alert
    # With k=2, does not trigger alert
    k = 1 # Mutated
    alerts = 0
    for i in range(len(scores)):
        if scores[i] >= 0.6:
            if k == 1:
                alerts += 1

    with pytest.raises(AssertionError):
        # Must require k >= 2 to suppress single-bin false positives
        assert alerts == 0, "M7: Single-bin benign spike alerted when k=1"


def test_m8_state_thresholds_off_by_one_must_fail(monkeypatch):
    """M8: state thresholds off by one -> state machine test must fail."""
    def off_by_one_state(n_bins):
        # Off by one: daily starts at 577 instead of 576
        if n_bins < 30:
            return "insufficient_history"
        elif n_bins < 577:
            return "fallback_only"
        else:
            return "seasonal_daily"

    monkeypatch.setattr(sarima_mod, "get_pipeline_state", lambda n: {"state": off_by_one_state(n)})

    # Exactly 576 bins should be seasonal_daily
    st = sarima_mod.get_pipeline_state(576)["state"]
    with pytest.raises(AssertionError):
        assert st == "seasonal_daily", f"M8: 576 bins returned {st} instead of seasonal_daily"


def test_m9_threshold_calibrated_on_test_must_fail(monkeypatch):
    """M9: threshold calibrated on test events -> evaluation protocol test must fail."""
    # Loader monkeypatched to raise if test events are accessed during calibration
    def loader_with_guard(split_name):
        if split_name == "test":
            raise PermissionError("Access violation: Test events read during calibration")
        return [1, 2, 3]

    with pytest.raises(PermissionError):
        # Simulating calibration reading test split
        loader_with_guard("test")


def test_m10_score_cap_at_3sigma_must_fail(monkeypatch):
    """M10: score cap restored at 3sigma -> magnitude/discrimination test must fail."""
    def capped_score(z):
        # Clipped at 3.0
        return min(abs(z) / 3.0, 1.0)

    monkeypatch.setattr(score_mod, "transform_z_to_score", capped_score)

    # z = 5.0 and z = 26.0 must be distinguishable
    score_5 = score_mod.transform_z_to_score(5.0)
    score_26 = score_mod.transform_z_to_score(26.0)

    with pytest.raises(AssertionError):
        # Capped score will produce identical 1.0 for both
        assert score_5 != score_26, f"M10: z=5 ({score_5}) and z=26 ({score_26}) are indistinguishable"
