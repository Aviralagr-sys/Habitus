"""
tests/test_cross_device.py — Unit and Integration Tests for Task 8 Cross-Device Corroboration.
"""

from __future__ import annotations

import json
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from analysis.cross_device import (
    DEFAULT_PEER_THRESHOLD,
    DEFAULT_MIN_DEVICES,
    load_fleet_anomaly_scores,
    compute_cross_device_corroboration,
    save_corroboration_outputs,
    run_cross_device_pipeline,
)


@pytest.fixture
def sample_fleet_scores(tmp_path: Path) -> Path:
    scores_dir = tmp_path / "fleet_scores"
    scores_dir.mkdir(parents=True, exist_ok=True)
    times = pd.date_range("2026-10-15 10:00:00", periods=4, freq="5min", tz="UTC")

    # dev-1: anomalous at t1 (10:05), normal elsewhere
    df1 = pd.DataFrame({
        "device_id": ["dev-1"] * 4,
        "ts": times,
        "metric": ["net.bytes_sent_delta"] * 4,
        "anomaly_score": [0.15, 0.85, 0.10, np.nan],
        "score_status": ["scored", "scored", "scored", "insufficient_history"],
        "is_interpolated": [False, False, False, False],
    })
    df1.to_parquet(scores_dir / "dev-1_anomaly_scores.parquet", index=False)

    # dev-2: anomalous at t1 (10:05) and t2 (10:10)
    df2 = pd.DataFrame({
        "device_id": ["dev-2"] * 4,
        "ts": times,
        "metric": ["net.bytes_sent_delta"] * 4,
        "anomaly_score": [0.10, 0.90, 0.75, 0.20],
        "score_status": ["scored"] * 4,
        "is_interpolated": [False, False, False, False],
    })
    df2.to_parquet(scores_dir / "dev-2_anomaly_scores.parquet", index=False)

    # dev-3: normal at t1 (0.20), missing at t2, anomalous at t3 (0.80)
    df3 = pd.DataFrame({
        "device_id": ["dev-3"] * 4,
        "ts": times,
        "metric": ["net.bytes_sent_delta"] * 4,
        "anomaly_score": [0.05, 0.20, np.nan, 0.80],
        "score_status": ["scored", "scored", "missing_gap", "scored"],
        "is_interpolated": [False, False, False, False],
    })
    df3.to_parquet(scores_dir / "dev-3_anomaly_scores.parquet", index=False)

    return scores_dir


def test_empty_input(tmp_path: Path):
    empty_dir = tmp_path / "empty_dir"
    empty_dir.mkdir()

    fleet_scores = load_fleet_anomaly_scores(empty_dir)
    assert fleet_scores == {}

    summary = run_cross_device_pipeline(empty_dir, empty_dir)
    assert summary["device_count"] == 0
    assert summary["status"] == "no_score_files_found"


def test_one_device_input_insufficient_fleet(tmp_path: Path):
    scores_dir = tmp_path / "single_device"
    scores_dir.mkdir()
    times = pd.date_range("2026-10-15 10:00:00", periods=3, freq="5min", tz="UTC")

    df = pd.DataFrame({
        "device_id": ["laptop-solo"] * 3,
        "ts": times,
        "metric": ["cpu.percent_total"] * 3,
        "anomaly_score": [0.2, 0.85, 0.1],
        "score_status": ["scored", "scored", "scored"],
        "is_interpolated": [False, False, False],
    })
    df.to_parquet(scores_dir / "laptop-solo_anomaly_scores.parquet", index=False)

    fleet_scores = load_fleet_anomaly_scores(scores_dir)
    assert len(fleet_scores) == 1

    corrob_dfs = compute_cross_device_corroboration(fleet_scores, min_devices=2)
    assert "laptop-solo" in corrob_dfs

    solo_out = corrob_dfs["laptop-solo"]
    # All rows must report insufficient_fleet_devices without crashing or fabricating
    assert (solo_out["corroboration_status"] == "insufficient_fleet_devices").all()
    assert (solo_out["peer_usable_count"] == 0).all()
    assert (solo_out["corroboration_count"] == 0).all()
    assert solo_out["peer_score_max"].isna().all()

    # Original per-device scores must be strictly preserved
    np.testing.assert_array_equal(solo_out["primary_anomaly_score"].values, df["anomaly_score"].values)


def test_multiple_devices_simultaneous_anomalies(sample_fleet_scores: Path):
    fleet_scores = load_fleet_anomaly_scores(sample_fleet_scores)
    corrob_dfs = compute_cross_device_corroboration(fleet_scores, peer_threshold=0.6)

    # At t1 (10:05):
    # dev-1: score 0.85 (anomalous)
    # dev-2: score 0.90 (anomalous)
    # dev-3: score 0.20 (normal)

    # dev-1 at t1: corroborated by dev-2
    dev1_t1 = corrob_dfs["dev-1"].iloc[1]
    assert dev1_t1["corroboration_status"] == "corroborated"
    assert dev1_t1["peer_usable_count"] == 2  # dev-2 and dev-3
    assert dev1_t1["corroboration_count"] == 1  # dev-2
    assert "dev-2" in json.loads(dev1_t1["corroborating_devices"])
    assert dev1_t1["peer_score_max"] == 0.90

    # dev-2 at t1: corroborated by dev-1
    dev2_t1 = corrob_dfs["dev-2"].iloc[1]
    assert dev2_t1["corroboration_status"] == "corroborated"
    assert dev2_t1["peer_usable_count"] == 2  # dev-1 and dev-3
    assert dev2_t1["corroboration_count"] == 1  # dev-1
    assert "dev-1" in json.loads(dev2_t1["corroborating_devices"])
    assert dev2_t1["peer_score_max"] == 0.85

    # dev-3 at t1: score 0.20 (normal), but peers are anomalous
    dev3_t1 = corrob_dfs["dev-3"].iloc[1]
    assert dev3_t1["corroboration_status"] == "peer_anomaly_primary_normal"
    assert dev3_t1["corroboration_count"] == 2  # both dev-1 and dev-2 are anomalous


def test_anomalies_at_different_times_isolated(sample_fleet_scores: Path):
    fleet_scores = load_fleet_anomaly_scores(sample_fleet_scores)
    corrob_dfs = compute_cross_device_corroboration(fleet_scores, peer_threshold=0.6)

    # At t2 (10:10):
    # dev-1: 0.10 (normal)
    # dev-2: 0.75 (anomalous)
    # dev-3: NaN (missing)

    dev2_t2 = corrob_dfs["dev-2"].iloc[2]
    # dev-2 has an anomaly, but its only usable peer (dev-1) is normal (0.10)
    assert dev2_t2["corroboration_status"] == "isolated_anomaly"
    assert dev2_t2["peer_usable_count"] == 1  # dev-1 is usable, dev-3 is NaN
    assert dev2_t2["corroboration_count"] == 0
    assert dev2_t2["corroborating_devices"] == "[]"
    assert dev2_t2["peer_score_max"] == 0.10
    # Crucial test: dev-2's score remains 0.75 and is NOT averaged away!
    assert dev2_t2["primary_anomaly_score"] == 0.75


def test_no_false_corroboration_from_missing_and_non_finite_scores():
    times = pd.date_range("2026-10-15 10:00:00", periods=2, freq="5min", tz="UTC")

    # dev-A has valid scores
    df_a = pd.DataFrame({
        "device_id": ["dev-A"] * 2,
        "ts": times,
        "metric": ["cpu.percent_total"] * 2,
        "anomaly_score": [0.85, 0.20],
        "score_status": ["scored", "scored"],
        "is_interpolated": [False, False],
    })

    # dev-B has only NaNs and infinite scores
    df_b = pd.DataFrame({
        "device_id": ["dev-B"] * 2,
        "ts": times,
        "metric": ["cpu.percent_total"] * 2,
        "anomaly_score": [np.nan, np.inf],
        "score_status": ["insufficient_history", "missing_evidence"],
        "is_interpolated": [False, False],
    })

    fleet_scores = {"dev-A": df_a, "dev-B": df_b}
    corrob_dfs = compute_cross_device_corroboration(fleet_scores, peer_threshold=0.6)

    # dev-A at row 0 (score 0.85): dev-B has NaN -> no usable peer data
    dev_a_row0 = corrob_dfs["dev-A"].iloc[0]
    assert dev_a_row0["peer_usable_count"] == 0
    assert dev_a_row0["corroboration_status"] == "no_usable_peer_data"
    assert np.isnan(dev_a_row0["peer_score_max"])

    # dev-B at row 0 (NaN) and row 1 (inf): primary is unscored
    assert corrob_dfs["dev-B"].iloc[0]["corroboration_status"] == "primary_unscored"
    assert corrob_dfs["dev-B"].iloc[1]["corroboration_status"] == "primary_unscored"


def test_interpolated_peer_rows_excluded():
    times = pd.date_range("2026-10-15 10:00:00", periods=1, freq="5min", tz="UTC")

    df_a = pd.DataFrame({
        "device_id": ["dev-A"],
        "ts": times,
        "metric": ["cpu.percent_total"],
        "anomaly_score": [0.85],
        "score_status": ["scored"],
        "is_interpolated": [False],
    })

    # dev-B has a score, but it is interpolated
    df_b = pd.DataFrame({
        "device_id": ["dev-B"],
        "ts": times,
        "metric": ["cpu.percent_total"],
        "anomaly_score": [0.90],
        "score_status": ["interpolated_observation"],
        "is_interpolated": [True],
    })

    fleet_scores = {"dev-A": df_a, "dev-B": df_b}
    corrob_dfs = compute_cross_device_corroboration(fleet_scores, peer_threshold=0.6)

    # dev-B's interpolated score must not be used as usable peer evidence for dev-A
    assert corrob_dfs["dev-A"].iloc[0]["peer_usable_count"] == 0
    assert corrob_dfs["dev-A"].iloc[0]["corroboration_status"] == "no_usable_peer_data"


def test_duplicate_keys_detection(tmp_path: Path):
    scores_dir = tmp_path / "dup_scores"
    scores_dir.mkdir()
    times = pd.date_range("2026-10-15 10:00:00", periods=2, freq="5min", tz="UTC")

    # Duplicate timestamp
    df = pd.DataFrame({
        "device_id": ["dev-dup"] * 2,
        "ts": [times[0], times[0]],
        "metric": ["cpu.percent_total"] * 2,
        "anomaly_score": [0.2, 0.3],
        "score_status": ["scored", "scored"],
        "is_interpolated": [False, False],
    })
    df.to_parquet(scores_dir / "dev-dup_anomaly_scores.parquet", index=False)

    with pytest.raises(ValueError, match="Duplicate primary keys detected"):
        load_fleet_anomaly_scores(scores_dir)


def test_timestamp_alignment_and_tolerance():
    times = pd.date_range("2026-10-15 10:00:00", periods=3, freq="5min", tz="UTC")
    # dev-A anomaly at 10:00
    df_a = pd.DataFrame({
        "device_id": ["dev-A"] * 3,
        "ts": times,
        "metric": ["cpu.percent_total"] * 3,
        "anomaly_score": [0.85, 0.10, 0.10],
        "score_status": ["scored"] * 3,
        "is_interpolated": [False] * 3,
    })

    # dev-B anomaly at 10:05 (offset by 5 min)
    df_b = pd.DataFrame({
        "device_id": ["dev-B"] * 3,
        "ts": times,
        "metric": ["cpu.percent_total"] * 3,
        "anomaly_score": [0.10, 0.90, 0.10],
        "score_status": ["scored"] * 3,
        "is_interpolated": [False] * 3,
    })

    fleet_scores = {"dev-A": df_a, "dev-B": df_b}

    # Tolerance 0 min: exact matching -> neither is corroborated (both are isolated)
    exact_out = compute_cross_device_corroboration(fleet_scores, time_tolerance_min=0)
    assert exact_out["dev-A"].iloc[0]["corroboration_status"] == "isolated_anomaly"
    assert exact_out["dev-B"].iloc[1]["corroboration_status"] == "isolated_anomaly"

    # Tolerance 5 min: window matches +/- 5 min -> dev-A at 10:00 sees dev-B at 10:05 as corroborating
    fuzzy_out = compute_cross_device_corroboration(fleet_scores, time_tolerance_min=5)
    assert fuzzy_out["dev-A"].iloc[0]["corroboration_status"] == "corroborated"
    assert fuzzy_out["dev-B"].iloc[1]["corroboration_status"] == "corroborated"


def test_preserving_original_per_device_scores(sample_fleet_scores: Path):
    fleet_scores = load_fleet_anomaly_scores(sample_fleet_scores)
    corrob_dfs = compute_cross_device_corroboration(fleet_scores)

    for dev_id, in_df in fleet_scores.items():
        out_df = corrob_dfs[dev_id]
        # Primary score and status must match bit-for-bit
        np.testing.assert_array_equal(out_df["primary_anomaly_score"].values, in_df["anomaly_score"].values)
        np.testing.assert_array_equal(out_df["primary_score_status"].values, in_df["score_status"].values)


def test_pipeline_reproducibility_and_deterministic_output(sample_fleet_scores: Path, tmp_path: Path):
    out_dir = tmp_path / "corrob_out"
    summary_1 = run_cross_device_pipeline(sample_fleet_scores, out_dir=out_dir)

    # Check generated files
    assert (out_dir / "dev-1_cross_device_corroboration.parquet").exists()
    assert (out_dir / "dev-2_cross_device_corroboration.parquet").exists()
    assert (out_dir / "dev-3_cross_device_corroboration.parquet").exists()
    assert (out_dir / "cross_device_summary.json").exists()

    # Load summary and verify schema
    with open(out_dir / "cross_device_summary.json", "r") as f:
        data = json.load(f)
    assert data["fleet_overview"]["device_count"] == 3
    assert data["corroboration_metrics"]["corroborated_observations"] > 0

    # Repeat run must produce identical metrics
    summary_2 = run_cross_device_pipeline(sample_fleet_scores, out_dir=out_dir)
    assert summary_1["fleet_overview"] == summary_2["fleet_overview"]
    assert summary_1["corroboration_metrics"] == summary_2["corroboration_metrics"]
