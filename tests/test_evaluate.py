"""
tests/test_evaluate.py — Unit and Integration Tests for Task 7 Evaluation.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import numpy as np
import pandas as pd
import pytest

from analysis.evaluate import (
    DEFAULT_THRESHOLD,
    DEFAULT_MIN_EVAL_EVENTS,
    load_events_from_db,
    load_all_anomaly_scores,
    match_score_rows,
    evaluate_single_event,
    evaluate_all_events,
    compute_aggregate_metrics,
    run_evaluation,
)


@pytest.fixture
def temp_db(tmp_path: Path) -> Path:
    db_file = tmp_path / "test_telemetry.db"
    conn = sqlite3.connect(db_file)
    conn.execute("""
        CREATE TABLE events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT,
            name TEXT,
            label TEXT,
            start_ts TEXT,
            end_ts TEXT,
            notes TEXT
        )
    """)
    conn.commit()
    conn.close()
    return db_file


@pytest.fixture
def sample_scores(tmp_path: Path) -> Path:
    scores_dir = tmp_path / "scores"
    scores_dir.mkdir(parents=True, exist_ok=True)
    times = pd.date_range("2026-10-15 10:00:00", periods=6, freq="5min", tz="UTC")

    # dev-1 scores
    df1 = pd.DataFrame({
        "device_id": ["dev-1"] * 6,
        "ts": times,
        "metric": ["cpu.percent_total"] * 6,
        "anomaly_score": [0.1, 0.2, 0.85, 0.9, 0.15, np.nan],
        "score_status": ["scored", "scored", "scored", "scored", "scored", "insufficient_history"],
        "is_interpolated": [False, False, False, False, False, False],
    })
    df1.to_parquet(scores_dir / "dev-1_anomaly_scores.parquet", index=False)

    # dev-2 scores
    df2 = pd.DataFrame({
        "device_id": ["dev-2"] * 6,
        "ts": times,
        "metric": ["cpu.percent_total"] * 6,
        "anomaly_score": [0.05, 0.1, 0.15, 0.2, 0.25, 0.3],
        "score_status": ["scored"] * 6,
        "is_interpolated": [False] * 6,
    })
    df2.to_parquet(scores_dir / "dev-2_anomaly_scores.parquet", index=False)

    return scores_dir


def test_empty_event_table_and_empty_scores_dir(temp_db: Path, tmp_path: Path):
    empty_scores = tmp_path / "empty_scores"
    empty_scores.mkdir()

    events_df = load_events_from_db(temp_db)
    assert events_df.empty

    scores_df = load_all_anomaly_scores(empty_scores)
    assert scores_df.empty

    eval_df = evaluate_all_events(events_df, scores_df)
    assert eval_df.empty

    summary = compute_aggregate_metrics(eval_df, scores_df, events_df)
    assert summary["event_counts"]["total_events"] == 0
    assert summary["observation_coverage"]["total_score_rows"] == 0
    assert summary["event_level_metrics"]["attack_recall"] is None


def test_inclusive_exclusive_boundary_behavior():
    times = pd.date_range("2026-10-15 10:00:00", periods=3, freq="5min", tz="UTC")
    # times: 10:00, 10:05, 10:10
    scores_df = pd.DataFrame({
        "device_id": ["dev-1"] * 3,
        "ts": times,
        "metric": ["cpu.percent_total"] * 3,
        "anomaly_score": [0.2, 0.5, 0.8],
        "score_status": ["scored"] * 3,
        "is_interpolated": [False] * 3,
    })

    start_ts = times[0]  # 10:00
    end_ts = times[2]    # 10:10

    # Inclusive: should include 10:00, 10:05, 10:10 -> 3 rows
    matched_inc = match_score_rows(scores_df, "dev-1", start_ts, end_ts, inclusive=True)
    assert len(matched_inc) == 3

    # Exclusive: should only include 10:05 -> 1 row
    matched_exc = match_score_rows(scores_df, "dev-1", start_ts, end_ts, inclusive=False)
    assert len(matched_exc) == 1
    assert matched_exc["ts"].iloc[0] == times[1]


def test_device_specific_and_global_events(sample_scores: Path):
    scores_df = load_all_anomaly_scores(sample_scores)
    t0 = pd.Timestamp("2026-10-15 10:05:00", tz="UTC")
    t1 = pd.Timestamp("2026-10-15 10:15:00", tz="UTC")

    # Specific event on dev-1
    ev_specific = pd.Series({
        "id": 1, "device_id": "dev-1", "name": "miner_test", "label": "attack",
        "start_ts": t0, "end_ts": t1,
    })
    res_spec = evaluate_single_event(ev_specific, scores_df, threshold=0.6)
    assert res_spec["can_evaluate"] is True
    assert res_spec["num_observations"] == 3  # 10:05, 10:10, 10:15 on dev-1
    assert res_spec["max_anomaly_score"] == 0.9
    assert res_spec["detected"] is True

    # Global event '*' covering both dev-1 and dev-2
    ev_global = pd.Series({
        "id": 2, "device_id": "*", "name": "global_scan", "label": "attack",
        "start_ts": t0, "end_ts": t1,
    })
    res_glob = evaluate_single_event(ev_global, scores_df, threshold=0.6)
    assert res_glob["can_evaluate"] is True
    # 3 timestamps x 2 devices = 6 observations
    assert res_glob["num_observations"] == 6
    assert res_glob["max_anomaly_score"] == 0.9


def test_overlapping_events_and_deduplication(temp_db: Path, sample_scores: Path):
    scores_df = load_all_anomaly_scores(sample_scores)

    # Insert two overlapping events into temp_db
    conn = sqlite3.connect(temp_db)
    conn.execute("""
        INSERT INTO events (device_id, name, label, start_ts, end_ts, notes)
        VALUES 
        ('dev-1', 'event_A', 'attack', '2026-10-15 10:05:00+00:00', '2026-10-15 10:15:00+00:00', 'test A'),
        ('dev-1', 'event_B', 'attack', '2026-10-15 10:10:00+00:00', '2026-10-15 10:20:00+00:00', 'test B')
    """)
    conn.commit()
    conn.close()

    events_df = load_events_from_db(temp_db)
    eval_df = evaluate_all_events(events_df, scores_df, threshold=0.6)

    # Each event evaluates its own window independently
    assert len(eval_df) == 2
    assert eval_df.loc[0, "event_name"] == "event_A"
    assert eval_df.loc[1, "event_name"] == "event_B"

    # In observation coverage, overlapping rows (10:10 and 10:15) must not be double counted!
    summary = compute_aggregate_metrics(eval_df, scores_df, events_df)
    # dev-1 timestamps: 10:05, 10:10, 10:15, 10:20 -> exactly 4 distinct timestamps
    assert summary["observation_coverage"]["labelled_score_rows"] == 4


def test_attack_and_legitimate_detection_and_threshold():
    times = pd.date_range("2026-10-15 10:00:00", periods=2, freq="5min", tz="UTC")
    scores_df = pd.DataFrame({
        "device_id": ["dev-1"] * 2,
        "ts": times,
        "metric": ["cpu.percent_total"] * 2,
        "anomaly_score": [0.45, 0.75],
        "score_status": ["scored"] * 2,
        "is_interpolated": [False] * 2,
    })

    # Event 1: Legit window (max score 0.45 at 10:00)
    ev_legit = pd.Series({
        "id": 1, "device_id": "dev-1", "name": "web_browse", "label": "legit",
        "start_ts": times[0], "end_ts": times[0],
    })
    res_legit = evaluate_single_event(ev_legit, scores_df, threshold=0.6)
    assert res_legit["can_evaluate"] is True
    assert res_legit["max_anomaly_score"] == 0.45
    assert res_legit["detected"] is False  # Correct: not a false positive at threshold 0.6

    # Event 2: Attack window (max score 0.75 at 10:05)
    ev_attack = pd.Series({
        "id": 2, "device_id": "dev-1", "name": "beacon", "label": "attack",
        "start_ts": times[1], "end_ts": times[1],
    })
    res_attack = evaluate_single_event(ev_attack, scores_df, threshold=0.6)
    assert res_attack["can_evaluate"] is True
    assert res_attack["max_anomaly_score"] == 0.75
    assert res_attack["detected"] is True  # Correct: detected at threshold 0.6

    # If threshold is raised to 0.8, attack is no longer detected
    res_attack_high = evaluate_single_event(ev_attack, scores_df, threshold=0.8)
    assert res_attack_high["detected"] is False


def test_events_with_no_score_rows():
    times = pd.date_range("2026-10-15 10:00:00", periods=2, freq="5min", tz="UTC")
    scores_df = pd.DataFrame({
        "device_id": ["dev-1"] * 2,
        "ts": times,
        "metric": ["cpu.percent_total"] * 2,
        "anomaly_score": [0.3, 0.4],
        "score_status": ["scored"] * 2,
        "is_interpolated": [False] * 2,
    })

    # Event in a different time range
    ev = pd.Series({
        "id": 1, "device_id": "dev-1", "name": "future_event", "label": "attack",
        "start_ts": pd.Timestamp("2026-10-16 12:00:00", tz="UTC"),
        "end_ts": pd.Timestamp("2026-10-16 12:30:00", tz="UTC"),
    })
    res = evaluate_single_event(ev, scores_df)
    assert res["can_evaluate"] is False
    assert res["num_observations"] == 0
    assert res["usable_observations"] == 0
    assert np.isnan(res["max_anomaly_score"])
    assert res["reason"] == "no_score_rows"
    assert res["detected"] is None


def test_rows_with_only_nan_and_infinite_scores():
    times = pd.date_range("2026-10-15 10:00:00", periods=3, freq="5min", tz="UTC")
    scores_df = pd.DataFrame({
        "device_id": ["dev-1"] * 3,
        "ts": times,
        "metric": ["cpu.percent_total"] * 3,
        "anomaly_score": [np.nan, np.inf, -np.inf],
        "score_status": ["insufficient_history", "insufficient_history", "missing_evidence"],
        "is_interpolated": [False, False, False],
    })

    ev = pd.Series({
        "id": 1, "device_id": "dev-1", "name": "early_attack", "label": "attack",
        "start_ts": times[0], "end_ts": times[2],
    })
    res = evaluate_single_event(ev, scores_df)
    assert res["can_evaluate"] is False
    assert res["num_observations"] == 3
    assert res["usable_observations"] == 0
    assert np.isnan(res["max_anomaly_score"])
    # Reason reflects missing evidence / insufficient history
    assert "insufficient_history" in res["reason"]
    assert res["detected"] is None, "Missing or infinite scores must never be treated as zero or normal!"


def test_interpolated_rows_not_used_for_evaluation():
    times = pd.date_range("2026-10-15 10:00:00", periods=2, freq="5min", tz="UTC")
    scores_df = pd.DataFrame({
        "device_id": ["dev-1"] * 2,
        "ts": times,
        "metric": ["cpu.percent_total"] * 2,
        "anomaly_score": [0.8, 0.9],
        "score_status": ["interpolated_observation", "interpolated_observation"],
        "is_interpolated": [True, True],
    })

    ev = pd.Series({
        "id": 1, "device_id": "dev-1", "name": "gap_attack", "label": "attack",
        "start_ts": times[0], "end_ts": times[1],
    })
    res = evaluate_single_event(ev, scores_df)
    assert res["can_evaluate"] is False
    assert res["usable_observations"] == 0
    assert res["reason"] == "interpolated_observation"


def test_insufficient_labelled_event_counts():
    # Only 2 attack events, below default min_eval_events=5
    eval_df = pd.DataFrame({
        "event_id": [1, 2],
        "event_name": ["attack_1", "attack_2"],
        "label": ["attack", "attack"],
        "device_id": ["dev-1", "dev-1"],
        "start_ts": ["2026-10-15 10:00:00+00:00", "2026-10-15 11:00:00+00:00"],
        "end_ts": ["2026-10-15 10:30:00+00:00", "2026-10-15 11:30:00+00:00"],
        "num_observations": [6, 6],
        "usable_observations": [6, 6],
        "max_anomaly_score": [0.8, 0.9],
        "can_evaluate": [True, True],
        "reason": ["evaluated", "evaluated"],
        "detected": [True, True],
        "threshold": [0.6, 0.6],
    })
    scores_df = pd.DataFrame()
    events_df = eval_df.copy()

    # With min_eval_events=5: metrics must report insufficient events
    summary_5 = compute_aggregate_metrics(eval_df, scores_df, events_df, min_eval_events=5)
    assert summary_5["event_level_metrics"]["attack_recall"] is None
    assert "insufficient_evaluated_attack_events" in summary_5["event_level_metrics"]["attack_recall_status"]

    # With min_eval_events=2: metrics are computed
    summary_2 = compute_aggregate_metrics(eval_df, scores_df, events_df, min_eval_events=2)
    assert summary_2["event_level_metrics"]["attack_recall"] == 1.0
    assert summary_2["event_level_metrics"]["attack_recall_status"] == "computed"


def test_invalid_events_handling():
    scores_df = pd.DataFrame()

    # start_ts after end_ts
    ev_inverted = pd.Series({
        "id": 1, "device_id": "dev-1", "name": "bad_time", "label": "attack",
        "start_ts": pd.Timestamp("2026-10-15 12:00:00", tz="UTC"),
        "end_ts": pd.Timestamp("2026-10-15 11:00:00", tz="UTC"),
    })
    res_inv = evaluate_single_event(ev_inverted, scores_df)
    assert res_inv["can_evaluate"] is False
    assert res_inv["reason"] == "invalid_interval_start_after_end"

    # invalid label
    ev_bad_label = pd.Series({
        "id": 2, "device_id": "dev-1", "name": "bad_lbl", "label": "random_label",
        "start_ts": pd.Timestamp("2026-10-15 10:00:00", tz="UTC"),
        "end_ts": pd.Timestamp("2026-10-15 11:00:00", tz="UTC"),
    })
    res_lbl = evaluate_single_event(ev_bad_label, scores_df)
    assert res_lbl["can_evaluate"] is False
    assert "invalid_label" in res_lbl["reason"]


def test_evaluation_runner_reproducible_outputs_and_schema(temp_db: Path, sample_scores: Path, tmp_path: Path):
    # Insert 2 events in temp_db
    conn = sqlite3.connect(temp_db)
    conn.execute("""
        INSERT INTO events (device_id, name, label, start_ts, end_ts, notes)
        VALUES 
        ('dev-1', 'attack_run', 'attack', '2026-10-15 10:05:00+00:00', '2026-10-15 10:15:00+00:00', 'beaconing'),
        ('dev-2', 'legit_run', 'legit', '2026-10-15 10:05:00+00:00', '2026-10-15 10:15:00+00:00', 'idle browse')
    """)
    conn.commit()
    conn.close()

    out_dir = tmp_path / "eval_out"
    summary = run_evaluation(
        db_path=temp_db,
        scores_dir=sample_scores,
        out_dir=out_dir,
        threshold=0.6,
        min_eval_events=1,
    )

    # Check generated files
    csv_file = out_dir / "evaluation_events.csv"
    json_file = out_dir / "evaluation_summary.json"
    assert csv_file.exists()
    assert json_file.exists()

    # Check CSV contents
    df_eval = pd.read_csv(csv_file)
    assert len(df_eval) == 2
    assert "max_anomaly_score" in df_eval.columns
    assert "can_evaluate" in df_eval.columns
    assert "detected" in df_eval.columns

    # Check JSON contents
    with open(json_file, "r") as f:
        loaded_summary = json.load(f)
    assert loaded_summary["metadata"]["threshold"] == 0.6
    assert loaded_summary["event_counts"]["total_events"] == 2
    assert loaded_summary["event_level_metrics"]["attack_recall"] == 1.0
    assert loaded_summary["event_level_metrics"]["legit_false_positive_rate"] == 0.0

    # Test determinism: second run should produce identical summary
    summary_2 = run_evaluation(
        db_path=temp_db,
        scores_dir=sample_scores,
        out_dir=out_dir,
        threshold=0.6,
        min_eval_events=1,
    )
    assert summary["event_counts"] == summary_2["event_counts"]
    assert summary["event_level_metrics"] == summary_2["event_level_metrics"]


def test_coverage_deduplication_with_duplicate_dataframe_index_and_global_events():
    times = pd.date_range("2026-10-15 10:00:00", periods=4, freq="5min", tz="UTC")
    df_dev1 = pd.DataFrame({
        "device_id": ["dev-1"] * 4,
        "ts": times,
        "metric": ["cpu.percent_total"] * 4,
        "anomaly_score": [0.1, 0.2, 0.3, 0.4],
        "score_status": ["scored"] * 4,
        "is_interpolated": [False] * 4,
    })
    df_dev2 = pd.DataFrame({
        "device_id": ["dev-2"] * 4,
        "ts": times,
        "metric": ["cpu.percent_total"] * 4,
        "anomaly_score": [0.5, 0.6, 0.7, 0.8],
        "score_status": ["scored"] * 4,
        "is_interpolated": [False] * 4,
    })
    # Concat keeping duplicate indices (0, 1, 2, 3, 0, 1, 2, 3) to test index safety
    scores_with_dup_index = pd.concat([df_dev1, df_dev2], axis=0)
    assert not scores_with_dup_index.index.is_unique

    # Global event covering first 2 timestamps across all devices
    events_df = pd.DataFrame([{
        "id": 1, "device_id": "*", "name": "fleet_scan", "label": "attack",
        "start_ts": times[0], "end_ts": times[1], "notes": ""
    }])
    eval_df = evaluate_all_events(events_df, scores_with_dup_index)

    summary = compute_aggregate_metrics(eval_df, scores_with_dup_index, events_df)
    # Total scores: 8 rows (4 per device).
    # Labelled: 2 timestamps x 2 devices = exactly 4 unique observations.
    assert summary["observation_coverage"]["total_score_rows"] == 8
    assert summary["observation_coverage"]["labelled_score_rows"] == 4
    assert summary["observation_coverage"]["unlabelled_score_rows"] == 4
    assert summary["observation_coverage"]["usable_labelled_score_rows"] == 4


def test_evaluation_cli_min_events_and_args(tmp_path: Path):
    from analysis.evaluate import main
    # Create empty db
    db_file = tmp_path / "empty.db"
    conn = sqlite3.connect(db_file)
    conn.execute("CREATE TABLE events (id INTEGER PRIMARY KEY, device_id TEXT, name TEXT, label TEXT, start_ts TEXT, end_ts TEXT, notes TEXT)")
    conn.commit()
    conn.close()

    out_dir = tmp_path / "cli_out"
    # Run CLI with default args
    main(["--db", str(db_file), "--scores-dir", str(tmp_path), "--out-dir", str(out_dir), "--min-eval-events", "10"])
    
    summary_path = out_dir / "evaluation_summary.json"
    assert summary_path.exists()
    with open(summary_path, "r") as f:
        data = json.load(f)
    assert data["metadata"]["min_eval_events_required"] == 10

