"""
acceptance_v3/test_w2_causal_level_shift.py — Causal level-shift detector tests.
Verifies W2:
  - Trailing-window causal detector (no future data, no backfilling).
  - 30-min shift: first flag <= 10 min, >= 80% flagged, flags end <= 10 min after shift.
  - 20-min shift: >= 50% flagged.
  - Evaluated on cpu.percent_total, net.bytes_sent_delta, net.bytes_recv_delta, conn.established, diskio.write_bytes_delta.
  - Future-data property test (20 random split points).
"""

from __future__ import annotations

import numpy as np
import pytest

from analysis.score import detect_level_shift_causal


TEST_METRICS = [
    "cpu.percent_total",
    "net.bytes_sent_delta",
    "net.bytes_recv_delta",
    "conn.established",
    "diskio.write_bytes_delta",
]


def test_w2_causal_level_shift_30min_and_20min_shifts():
    """
    Evaluates causal level-shift detector against 30-min and 20-min sustained shifts.
    """
    rng = np.random.default_rng(101)
    n_bins = 200

    for metric in TEST_METRICS:
        # Base series: baseline mean ~20.0, heavy-tailed noise
        base = 20.0 + rng.standard_t(df=3, size=n_bins) * 2.0
        
        # 1. Test 30-min sustained shift (6 bins: 5-min bins * 6 = 30 min) at index 50..56
        series_30 = base.copy()
        s30_start = 50
        s30_len = 6 # 30 min
        s30_end = s30_start + s30_len
        series_30[s30_start:s30_end] += 35.0

        flags_30, info_30 = detect_level_shift_causal(series_30, metric=metric)

        # First flag must be <= 10 min (<= 2 bins after start)
        first_flag_idx = None
        for i in range(s30_start, s30_end):
            if flags_30[i]:
                first_flag_idx = i
                break
        assert first_flag_idx is not None, f"[{metric}] 30-min shift never flagged"
        time_to_first = (first_flag_idx - s30_start) * 5 # minutes
        assert time_to_first <= 10, f"[{metric}] Time to first flag too slow: {time_to_first} min > 10 min"

        # During shift: >= 80% flagged
        flagged_during = np.mean(flags_30[s30_start:s30_end])
        assert flagged_during >= 0.80, f"[{metric}] Flagged during 30-min shift was {flagged_during:.2%}, expected >= 80%"

        # Flags must end <= 10 min (2 bins) after shift ends (indices >= s30_end + 2)
        post_shift_flags = np.sum(flags_30[s30_end + 2:s30_end + 8])
        assert post_shift_flags == 0, f"[{metric}] Flags persisted > 10 min post-shift: {post_shift_flags} flags"

        # 2. Test 20-min sustained shift (4 bins) at index 100..104
        series_20 = base.copy()
        s20_start = 100
        s20_len = 4 # 20 min
        s20_end = s20_start + s20_len
        series_20[s20_start:s20_end] += 35.0

        flags_20, info_20 = detect_level_shift_causal(series_20, metric=metric)
        flagged_during_20 = np.mean(flags_20[s20_start:s20_end])
        assert flagged_during_20 >= 0.50, f"[{metric}] Flagged during 20-min shift was {flagged_during_20:.2%}, expected >= 50%"


def test_w2_no_future_leakage_property_test():
    """
    Property test: Altering any data after step t cannot change level-shift flags <= t.
    Tested on 20 random split points.
    """
    rng = np.random.default_rng(202)
    series_len = 150
    base = 25.0 + rng.standard_t(df=3, size=series_len) * 3.0

    flags_orig, _ = detect_level_shift_causal(base, metric="cpu.percent_total")

    # Sample 20 random split points between 30 and 130
    split_points = rng.choice(np.arange(30, 130), size=20, replace=False)

    for t in split_points:
        mutated = base.copy()
        # Heavily mutate future data after t
        mutated[t:] = mutated[t:] * 3.0 + 50.0 + rng.standard_normal(series_len - t) * 10.0

        flags_mut, _ = detect_level_shift_causal(mutated, metric="cpu.percent_total")

        # Flags up to t must be strictly bit-identical
        np.testing.assert_array_equal(
            flags_orig[:t],
            flags_mut[:t],
            err_msg=f"Future leakage detected: causal flags before split point t={t} differed after mutating future!"
        )
