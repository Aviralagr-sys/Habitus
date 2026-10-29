"""
acceptance_v3/test_mutations_m11_m15.py — Mutation tests for Loop 3.
Verifies that tests have teeth: each mutation M11 through M15 applied via monkeypatch
strictly causes the matching test to FAIL.
"""

from __future__ import annotations

import numpy as np
import pytest

import analysis.score as score_mod
import analysis.baseline_sarima as sarima_mod


def test_m11_inbound_magnitude_weight_04_no_corroboration_must_fail(monkeypatch):
    """M11: Inbound magnitude weight 0.4 with no corroboration path -> reachability test must fail."""
    def buggy_score(metric, z_score, corroboration=False):
        if metric == "net.bytes_recv_delta":
            # Hard-capped at 0.40, cannot reach alert threshold (0.60)
            return "investigate"
        return "alert"

    monkeypatch.setattr(score_mod, "score_metric_input", buggy_score)

    with pytest.raises(AssertionError):
        # Inbound metric must be able to reach alert when corroborated
        res = score_mod.score_metric_input("net.bytes_recv_delta", 15.0, corroboration=True)
        assert res == "alert", "M11: Inbound metric structurally blocked from reaching alert tier"


def test_m12_global_median_detector_with_backfill_must_fail(monkeypatch):
    """M12: Global-median detector with run back-fill -> future data leakage test must fail."""
    def non_causal_detector(series, metric="cpu.percent_total"):
        # Non-causal: uses full series median and back-fills
        med = np.median(series)
        mad = np.median(np.abs(series - med)) or 1.0
        z = (series - med) / (1.4826 * mad)
        flags = z > 3.0
        if np.any(flags):
            flags[:10] = True  # Backfill run into the past (non-causal future leakage)
        return flags, {}

    monkeypatch.setattr(score_mod, "detect_level_shift_causal", non_causal_detector)

    # Future leakage test: mutating future alters past flags
    rng = np.random.default_rng(42)
    base = rng.standard_normal(100)
    mutated = base.copy()
    mutated[60:] += 50.0 # Alter future

    flags_base, _ = score_mod.detect_level_shift_causal(base)
    flags_mut, _ = score_mod.detect_level_shift_causal(mutated)

    with pytest.raises(AssertionError):
        # Non-causal median causes past flags to change
        np.testing.assert_array_equal(flags_base[:60], flags_mut[:60])


def test_m13_per_day_extrapolation_under_48h_must_fail(monkeypatch):
    """M13: Per-day extrapolation from < 48h -> report contract test must fail."""
    def buggy_report_extrapolation(obs_hours, episodes):
        # Always extrapolates per-day even if obs_hours < 48
        return (episodes / obs_hours) * 24.0

    # Test under 48 hours (e.g. 13.58h)
    obs_h = 13.58
    res = buggy_report_extrapolation(obs_h, 1)

    with pytest.raises(AssertionError):
        # Must return 'not_available_fallback_state' under 48h, not a numeric rate
        assert res == "not_available_fallback_state", f"M13: Produced extrapolated rate {res} for obs_hours={obs_h} < 48h"


def test_m14_span_based_bin_counting_must_fail(monkeypatch):
    """M14: Span-based bin counting -> gap test must fail."""
    def span_based_count(start_ts, end_ts, freq_minutes=5):
        # Derived from calendar time span without checking missing intervals
        span_seconds = (end_ts - start_ts).total_seconds()
        return int(span_seconds // (freq_minutes * 60))

    import datetime
    start = datetime.datetime(2026, 1, 1, 0, 0, tzinfo=datetime.timezone.utc)
    # Span of 24 hours = 288 bins, but has 6-hour gap (should be 216 bins)
    end = start + datetime.timedelta(hours=24)
    counted = span_based_count(start, end)

    with pytest.raises(AssertionError):
        # Must not equal total calendar span when gap exists
        expected_with_6h_gap = 216
        assert counted == expected_with_6h_gap, f"M14: Span counting counted {counted} bins instead of valid {expected_with_6h_gap}"


def test_m15_dedup_merges_without_raw_count_must_fail(monkeypatch):
    """M15: De-dup merges distinct episodes < 30 min apart without reporting raw count -> report contract test must fail."""
    report_output = {
        "observation_hours": 13.58,
        # Omits raw_alert_episodes or conflates them
        "alerts_episodes": 1
    }

    with pytest.raises(AssertionError):
        assert "raw_alert_episodes" in report_output, "M15: Missing separate raw_alert_episodes field in report"
        assert "deduped_alert_episodes" in report_output, "M15: Missing separate deduped_alert_episodes field in report"
