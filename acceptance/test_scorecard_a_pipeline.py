"""
acceptance/test_scorecard_a_pipeline.py — Scorecard Section A tests.
Items:
- A1: run_all exists, runs from DB read-only, writes run_manifest.json; stale detection test passes.
- A2: State machine boundaries tested at 29/30/575/576/4031/4032 bins.
- A3: Determinism: re-running run_all twice on identical input gives identical outputs.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path
import numpy as np
import pandas as pd
import pytest


def test_a1_run_all_and_stale_detection(tmp_path: Path):
    """
    A1:
    1. analysis.run_all module exists and exposes a runner function (run_pipeline or main).
    2. run_manifest.json contains required keys: built_at, db_max_ts, n_samples, stages.
    3. Stale detection: if db_max_ts is > 1 hour newer than built_at (e.g. 2 hours),
       the status logic marks it as stale.
    """
    import importlib
    try:
        run_all_mod = importlib.import_module("analysis.run_all")
    except ImportError:
        pytest.fail("A1: Module analysis.run_all does not exist.")

    assert hasattr(run_all_mod, "run_pipeline"), "A1: analysis.run_all must expose run_pipeline()"
    assert hasattr(run_all_mod, "check_manifest_staleness"), "A1: analysis.run_all must expose check_manifest_staleness()"

    # Test staleness function directly
    now = datetime.now(timezone.utc)
    stale_manifest = {
        "built_at": (now - timedelta(hours=3)).isoformat(),
        "db_max_ts": (now - timedelta(hours=3)).isoformat(),
        "n_samples": 1000,
        "stages": {"extract": "success"}
    }
    current_db_max_ts = now.isoformat()
    is_stale, reason = run_all_mod.check_manifest_staleness(stale_manifest, current_db_max_ts)
    assert is_stale is True, f"A1: Expected manifest to be flagged stale when db is 3h ahead, got {is_stale}"
    assert "stale" in reason.lower()

    # Fresh manifest test
    fresh_manifest = {
        "built_at": (now - timedelta(minutes=10)).isoformat(),
        "db_max_ts": (now - timedelta(minutes=10)).isoformat(),
        "n_samples": 1000,
        "stages": {"extract": "success"}
    }
    is_stale_fresh, _ = run_all_mod.check_manifest_staleness(fresh_manifest, current_db_max_ts)
    assert is_stale_fresh is False, "A1: Manifest within 10 min must not be flagged stale."


def test_a2_state_machine_boundaries():
    """
    A2: State machine boundaries tested at 29/30/575/576/4031/4032 bins:
    - < 30 -> insufficient_history
    - 30 to 575 -> fallback_only
    - 576 to 4031 -> seasonal_daily
    - >= 4032 -> seasonal_weekly
    Must return state, bin_count, and hours_until_next_state.
    """
    import importlib
    try:
        sarima_mod = importlib.import_module("analysis.baseline_sarima")
    except ImportError:
        pytest.fail("A2: analysis.baseline_sarima does not exist.")

    assert hasattr(sarima_mod, "get_pipeline_state"), "A2: baseline_sarima must expose get_pipeline_state(n_bins)"

    cases = [
        (29, "insufficient_history", (30 - 29) * 5 / 60.0),
        (30, "fallback_only", (576 - 30) * 5 / 60.0),
        (575, "fallback_only", (576 - 575) * 5 / 60.0),
        (576, "seasonal_daily", (4032 - 576) * 5 / 60.0),
        (4031, "seasonal_daily", (4032 - 4031) * 5 / 60.0),
        (4032, "seasonal_weekly", 0.0),
        (5000, "seasonal_weekly", 0.0),
    ]

    for n_bins, expected_state, expected_hours in cases:
        state_info = sarima_mod.get_pipeline_state(n_bins)
        assert state_info["state"] == expected_state, f"For n={n_bins}, expected state {expected_state}, got {state_info['state']}"
        assert state_info["bin_count"] == n_bins, f"For n={n_bins}, expected bin_count {n_bins}, got {state_info['bin_count']}"
        assert np.isclose(state_info["hours_until_next_state"], expected_hours, atol=0.1), (
            f"For n={n_bins}, expected {expected_hours}h until next, got {state_info['hours_until_next_state']}"
        )


def test_a3_deterministic_reproducibility(tmp_path: Path):
    """
    A3: Re-running run_all twice on identical input gives identical outputs (deterministic, seeds fixed).
    """
    import importlib
    try:
        run_all_mod = importlib.import_module("analysis.run_all")
    except ImportError:
        pytest.fail("A3: Module analysis.run_all does not exist.")

    # Create synthetic temp DB with fixed seed data
    from acceptance.conftest import SCHEMA_SQL, generate_synthetic_series
    db_path = tmp_path / "temp_repro.db"
    with sqlite3.connect(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
        df_synth = generate_synthetic_series(n_days=0.5, cadence_s=15.0, seed=123)
        for _, row in df_synth.iterrows():
            metrics = {k: row[k] for k in df_synth.columns if k not in ("ts", "device_id", "interval_s")}
            conn.execute(
                "INSERT INTO samples (device_id, ts, interval_s, metrics) VALUES (?, ?, ?, ?)",
                (row["device_id"], row["ts"], row["interval_s"], json.dumps(metrics))
            )

    out1 = tmp_path / "run1"
    out2 = tmp_path / "run2"
    out1.mkdir()
    out2.mkdir()

    run_all_mod.run_pipeline(db_path=db_path, out_dir=out1, seed=42)
    run_all_mod.run_pipeline(db_path=db_path, out_dir=out2, seed=42)

    # Compare generated parquet files
    files1 = sorted([p.name for p in out1.glob("*.parquet")])
    files2 = sorted([p.name for p in out2.glob("*.parquet")])
    assert files1 == files2 and len(files1) > 0, "A3: Both runs must produce identical files."

    for fname in files1:
        df1 = pd.read_parquet(out1 / fname)
        df2 = pd.read_parquet(out2 / fname)
        pd.testing.assert_frame_equal(df1, df2, check_exact=True)
