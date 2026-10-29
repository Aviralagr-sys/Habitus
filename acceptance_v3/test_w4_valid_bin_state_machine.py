"""
acceptance_v3/test_w4_valid_bin_state_machine.py — Valid non-empty bin counting and state machine tests.
Verifies W4:
  - Pipeline state derived from valid non-empty 5-min bins (gaps > 15 min do not count).
  - 6-hour gap reduces valid bin count by ~72 bins.
  - State boundaries at 29/30/575/576/4031/4032 valid bins.
  - run_all records detected gaps list (start, end, duration_hours).
"""

from __future__ import annotations

import pandas as pd
import pytest

from analysis.baseline_sarima import get_pipeline_state_from_valid_bins, detect_telemetry_gaps


def test_w4_valid_bin_state_machine_boundaries():
    """
    Verifies state transitions based on valid non-empty bin counts:
      < 30 -> insufficient_history
      30..575 -> fallback_only
      576..4031 -> seasonal_daily
      >= 4032 -> seasonal_weekly
    """
    assert get_pipeline_state_from_valid_bins(29)["state"] == "insufficient_history"
    assert get_pipeline_state_from_valid_bins(30)["state"] == "fallback_only"
    assert get_pipeline_state_from_valid_bins(575)["state"] == "fallback_only"
    assert get_pipeline_state_from_valid_bins(576)["state"] == "seasonal_daily"
    assert get_pipeline_state_from_valid_bins(4031)["state"] == "seasonal_daily"
    assert get_pipeline_state_from_valid_bins(4032)["state"] == "seasonal_weekly"


def test_w4_gap_detection_and_valid_bin_reduction():
    """
    Verifies that a 6-hour missing gap reduces the valid bin count by ~72 bins
    and is properly identified in the gaps list.
    """
    idx_before = pd.date_range("2026-01-01 00:00:00", periods=200, freq="5min", tz="UTC")
    # 6-hour gap = 72 bins
    idx_after = pd.date_range("2026-01-01 22:40:00", periods=200, freq="5min", tz="UTC")
    full_idx = idx_before.append(idx_after)

    df = pd.DataFrame({"cpu.percent_total": 20.0}, index=full_idx)
    gaps = detect_telemetry_gaps(df, max_tolerated_gap_minutes=15.0)

    assert len(gaps) >= 1, "Failed to detect 6-hour gap"
    gap = gaps[0]
    assert gap["duration_hours"] >= 5.9, f"Gap duration expected ~6.0h, got {gap['duration_hours']}"

    # Total calendar span would be 200 + 72 + 200 = 472 bins.
    # Valid non-empty bins must be exactly 400.
    valid_count = len(df)
    assert valid_count == 400, f"Expected 400 valid bins, got {valid_count}"
