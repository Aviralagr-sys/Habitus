"""
acceptance_v2/test_v3_v4_v5_scoring_magnitude_shifts.py — Unit-free scoring, smooth magnitude, and level-shift tests.
Verifies V3 (unit-free, direction-aware), V4 (smooth transform, hysteresis k>=2), and V5 (level-shift across 5 metrics).
"""

from __future__ import annotations

import numpy as np
import pytest

from analysis.score import (
    compute_robust_z_unit_free,
    transform_z_to_score,
    combine_feature_scores,
    detect_level_shift_unit_free,
)


def test_v3_direction_aware_and_unit_free():
    """
    V3: No hard-coded cross-metric weights (0.7/0.3).
    Inbound and outbound network are separate.
    Robust z uses relative scale floor: max(1.4826*MAD, 0.05*|median|, eps).
    No absolute unit-specific constants.
    """
    # 1. Test relative scale floor with small absolute values
    series_small = np.array([0.01, 0.01, 0.01, 0.01, 0.01])
    z_small = compute_robust_z_unit_free(series_small)
    assert not np.isnan(z_small).any(), "Small series produced NaN"
    assert not np.isinf(z_small).any(), "Small series produced Inf"

    # 2. Test separation of inbound vs outbound
    # Inbound surge with normal outbound
    scores_inbound = {"net.bytes_recv_delta": 0.85, "net.bytes_sent_delta": 0.05, "cpu.percent_total": 0.10}
    combined_in = combine_feature_scores(scores_inbound)

    # Outbound surge with normal inbound (exfiltration)
    scores_outbound = {"net.bytes_sent_delta": 0.85, "net.bytes_recv_delta": 0.05, "cpu.percent_total": 0.10}
    combined_out = combine_feature_scores(scores_outbound)

    # Outbound must trigger alert just as readily as inbound (symmetric/fair)
    assert combined_out >= 0.6, f"Outbound exfil combined score must be >= 0.6, got {combined_out}"
    assert abs(combined_in - combined_out) < 0.15, "Inbound and outbound treated with excessive asymmetry"


def test_v4_smooth_bounded_magnitude_transform():
    """
    V4: Smooth bounded transform (e.g. 1 - exp(-|z|/c) or tanh).
    No 3-sigma cap: z=5 and z=26 must be strictly distinguishable.
    """
    z_5 = 5.0
    z_10 = 10.0
    z_26 = 26.0

    score_5 = transform_z_to_score(z_5)
    score_10 = transform_z_to_score(z_10)
    score_26 = transform_z_to_score(z_26)

    # Monotonically increasing
    assert 0.0 <= score_5 < score_10 < score_26 <= 1.0, f"Scores must be strictly monotonic: {score_5}, {score_10}, {score_26}"

    # z=5 and z=26 must be clearly distinguishable (difference > 0.01)
    assert (score_26 - score_5) > 0.01, f"z=5 ({score_5}) and z=26 ({score_26}) are not sufficiently distinguishable"


def test_v5_level_shift_detector_unit_free_and_adjudication_2():
    """
    V5: Level shift detector works across all 5 key metrics.
    No hard-coded absolute point constants.
    Adjudication 2: flags during sustained shift >= 80%; flags end <= 10 min (2 bins) after shift ends.
    """
    key_metrics = [
        "cpu.percent_total",
        "net.bytes_sent_delta",
        "net.bytes_recv_delta",
        "conn.established",
        "diskio.write_bytes_delta"
    ]

    rng = np.random.default_rng(42)
    n_points = 100 # 5-min bins
    shift_start = 40
    shift_len = 6 # 30 minutes = 6 bins
    shift_end = shift_start + shift_len

    for metric in key_metrics:
        # Generate baseline with metric-specific scale
        scale = 50.0 if "bytes" in metric else (15.0 if "cpu" in metric else 5.0)
        baseline = rng.normal(loc=scale * 2.0, scale=scale * 0.2, size=n_points)

        # Inject 4-sigma sustained level shift for 30 minutes
        series_with_shift = baseline.copy()
        series_with_shift[shift_start:shift_end] += scale * 1.5

        flags = detect_level_shift_unit_free(series_with_shift, metric_name=metric)

        # 1. During shift (bins 40 to 46): >= 80% flagged
        during_flags = flags[shift_start:shift_end]
        flagged_fraction = np.mean(during_flags)
        assert flagged_fraction >= 0.80, f"[{metric}] Flagged during shift was {flagged_fraction:.2%}, expected >= 80%"

        # 2. Adjudication 2: After shift ends, flags may persist for at most 10 min (2 bins).
        # Bins 46 and 47 may flag. Bin 48 and beyond MUST NOT flag.
        post_shift_allowed_end = shift_end + 2
        after_flags = flags[post_shift_allowed_end:post_shift_allowed_end + 20]
        assert np.sum(after_flags) == 0, f"[{metric}] Flags persisted beyond 10 min post-shift: {np.sum(after_flags)} flags found"
