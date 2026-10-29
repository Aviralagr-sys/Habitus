"""
acceptance/test_scorecard_e_evaluation.py — Scorecard Section E tests.
Items:
- E1: Events split into calibration and test by event (deterministic, seeded, stratified by label); split file saved and hashed.
- E2: Threshold chosen on calibration only; test events never read during calibration (enforced by test).
- E3: Reported on test only: recall on attack events, false-positive rate on legit events, counts, Wilson 95% intervals.
- E4: If legit < 10 or attack < 10 test events -> output is insufficient_labelled_events with counts, no rates. With 0 events -> no_labelled_events.
- E5: Single-device vs cross-device comparison only if >= 2 devices have data; otherwise not_evaluable_single_device.
"""

from __future__ import annotations

import json
from pathlib import Path
import numpy as np
import pandas as pd
import pytest


def test_e1_event_stratified_split(tmp_path: Path):
    """
    E1: Events split into calibration and test by event (deterministic, seeded, stratified by label);
    split file saved and hashed.
    """
    from analysis.evaluate import split_events_calibration_test

    # Generate synthetic labelled events
    events = []
    for i in range(20):
        label = "attack" if i % 2 == 0 else "legit"
        events.append({
            "id": i + 1,
            "device_id": "dev1",
            "name": f"event_{i+1}",
            "label": label,
            "start_ts": f"2026-10-01 0{i%9}:00:00+00:00",
            "end_ts": f"2026-10-01 0{i%9}:30:00+00:00",
            "notes": ""
        })
    df_events = pd.DataFrame(events)

    split_out = tmp_path / "events_split.json"
    res1 = split_events_calibration_test(df_events, split_path=split_out, seed=42)
    res2 = split_events_calibration_test(df_events, split_path=split_out, seed=42)

    assert res1["split_sha256"] == res2["split_sha256"], "E1: Split must be deterministic and hashable"
    assert len(res1["calibration_ids"]) > 0
    assert len(res1["test_ids"]) > 0

    # Stratification check: ratio of attack/legit in calibration should match test
    cal_labels = df_events[df_events["id"].isin(res1["calibration_ids"])]["label"].value_counts()
    test_labels = df_events[df_events["id"].isin(res1["test_ids"])]["label"].value_counts()
    assert abs(cal_labels.get("attack", 0) - cal_labels.get("legit", 0)) <= 1
    assert abs(test_labels.get("attack", 0) - test_labels.get("legit", 0)) <= 1


def test_e2_calibration_isolation():
    """
    E2: Threshold chosen on calibration only; test events never read during calibration
    (enforced by a test that monkeypatches the loader to error if test event IDs are accessed).
    """
    from analysis.evaluate import calibrate_threshold

    # Synthetic scores and calibration events
    cal_event_ids = [1, 2, 3, 4]
    test_event_ids = [5, 6, 7, 8]

    def guarded_event_fetcher(event_id: int):
        if event_id in test_event_ids:
            raise RuntimeError(f"LEAKAGE: Test event {event_id} was accessed during calibration!")
        return {"id": event_id, "label": "attack" if event_id % 2 == 1 else "legit"}

    # Run calibration with guarded fetcher
    optimal_tau = calibrate_threshold(cal_event_ids, event_fetcher=guarded_event_fetcher)
    assert 0.0 < optimal_tau < 1.0, f"Calibrated threshold {optimal_tau} out of bounds"


def test_e3_wilson_intervals_and_test_reporting():
    """
    E3: Reported on test only: recall on attack events, false-positive rate on legit events,
    counts, Wilson 95% intervals.
    """
    from analysis.evaluate import compute_wilson_score_interval, evaluate_test_set

    # Test Wilson interval formula directly
    ci_low, ci_high = compute_wilson_score_interval(successes=9, total=10, confidence=0.95)
    assert 0.5 < ci_low < 0.9, f"Wilson lower bound {ci_low} out of expected range"
    assert 0.9 < ci_high <= 1.0, f"Wilson upper bound {ci_high} out of expected range"

    # Evaluate test set with adequate counts
    test_results = evaluate_test_set(n_attack=15, n_attack_detected=13, n_legit=20, n_legit_flagged=2)
    assert "recall" in test_results
    assert "recall_wilson_ci" in test_results
    assert "fpr" in test_results
    assert "fpr_wilson_ci" in test_results
    assert test_results["attack_count"] == 15
    assert test_results["legit_count"] == 20


def test_e4_insufficient_labelled_events_honesty():
    """
    E4: If legit < 10 or attack < 10 test events -> output is insufficient_labelled_events
    with the counts, NO rates. With 0 events -> no_labelled_events.
    """
    from analysis.evaluate import format_evaluation_summary

    # Case 1: 0 events
    res_zero = format_evaluation_summary(n_attack=0, n_legit=0)
    assert res_zero["status"] == "no_labelled_events"
    assert "recall" not in res_zero or res_zero["recall"] is None

    # Case 2: insufficient events (< 10)
    res_small = format_evaluation_summary(n_attack=3, n_legit=5)
    assert res_small["status"] == "insufficient_labelled_events"
    assert res_small["attack_count"] == 3
    assert res_small["legit_count"] == 5
    assert "recall" not in res_small or res_small["recall"] is None
    assert "fpr" not in res_small or res_small["fpr"] is None


def test_e5_cross_device_single_device_block():
    """
    E5: Single-device vs cross-device comparison only if >= 2 devices have data in test window;
    otherwise reports not_evaluable_single_device.
    """
    from analysis.cross_device import evaluate_fleet_corroboration

    single_device_fleet = ["laptop-aviral"]
    res = evaluate_fleet_corroboration(devices=single_device_fleet)
    assert res["status"] == "not_evaluable_single_device"
    assert "cross_device_gain" not in res or res["cross_device_gain"] is None
