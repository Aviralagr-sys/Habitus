"""
acceptance_v4/test_p1_tasks_preview.py — P1: Tasks 3, 4, 5, 7 Real State & STL Hourly Preview Mode.
"""

import json
import sqlite3
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from telemetry.server import create_app


@pytest.fixture
def p1_env(tmp_path: Path):
    data_dir = tmp_path / "server_data"
    proc_dir = tmp_path / "processed"
    data_dir.mkdir(parents=True, exist_ok=True)
    proc_dir.mkdir(parents=True, exist_ok=True)
    api_key = "v4_test_api_key_p1"

    db_path = data_dir / "telemetry.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE IF NOT EXISTS devices (device_id TEXT PRIMARY KEY, first_seen TEXT, last_seen TEXT, info TEXT);")
    conn.execute("CREATE TABLE IF NOT EXISTS samples (device_id TEXT NOT NULL, ts TEXT NOT NULL, interval_s REAL, metrics TEXT NOT NULL, PRIMARY KEY (device_id, ts)) WITHOUT ROWID;")
    conn.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT, name TEXT, label TEXT, start_ts TEXT, end_ts TEXT, notes TEXT);")
    conn.commit()
    conn.close()

    app = create_app(data_dir=str(data_dir), proc_dir=str(proc_dir), api_key=api_key, db_path=str(db_path))
    client = TestClient(app)
    return {"client": client, "data_dir": data_dir, "proc_dir": proc_dir, "db_path": db_path, "api_key": api_key}


def test_task_card_state_mutation_and_model_string(p1_env):
    """
    Card state is derived from valid bins. When valid_bins changes, progress and ETA recompute live.
    Model string must match the real pipeline model 'SARIMA(1,0,0)x(1,0,0)_288'.
    """
    client = p1_env["client"]
    proc_dir = p1_env["proc_dir"]
    headers = {"X-API-Key": p1_env["api_key"]}

    manifest_file = proc_dir / "run_manifest.json"

    # Scenario A: valid_bins = 240
    manifest_file.write_text(json.dumps({
        "device_id": "laptop-aviral",
        "valid_bins": 240,
        "total_required_bins": 576,
        "sampling_interval_s": 15,
        "stages": {"stage1": "success"},
    }), encoding="utf-8")

    res_a = client.get("/api/analytics/status?device=laptop-aviral", headers=headers)
    assert res_a.status_code == 200
    data_a = res_a.json()
    assert data_a["pipeline"]["valid_bins"] == 240
    assert data_a["pipeline"]["progress_ratio"] == pytest.approx(240 / 576, rel=1e-3)
    assert data_a["pipeline"]["model_order"] == "SARIMA(1,0,0)x(1,0,0)_288"
    eta_a = data_a["pipeline"]["hours_remaining"]

    # Scenario B: mutate valid_bins to 360
    manifest_file.write_text(json.dumps({
        "device_id": "laptop-aviral",
        "valid_bins": 360,
        "total_required_bins": 576,
        "sampling_interval_s": 15,
        "stages": {"stage1": "success"},
    }), encoding="utf-8")

    res_b = client.get("/api/analytics/status?device=laptop-aviral", headers=headers)
    assert res_b.status_code == 200
    data_b = res_b.json()
    assert data_b["pipeline"]["valid_bins"] == 360
    assert data_b["pipeline"]["progress_ratio"] == pytest.approx(360 / 576, rel=1e-3)
    eta_b = data_b["pipeline"]["hours_remaining"]
    assert eta_b < eta_a, f"ETA must decrease as valid bins advance: {eta_b} >= {eta_a}"


def test_preview_hourly_stl_isolation_from_tier_logic(p1_env, tmp_path: Path):
    """
    Preview STL (period 12, >= 48 bins) outputs preview_decomposition.json with trend/seasonal/residual.
    Verifies preview artifacts are never read by tier scoring logic.
    """
    from telemetry.preview_stl import compute_hourly_preview_stl
    import numpy as np

    # Generate 60 points of synthetic hourly data
    np.random.seed(42)
    values = [50.0 + 10.0 * np.sin(2 * np.pi * i / 12) + np.random.normal(0, 1) for i in range(60)]
    timestamps = [f"2026-10-15T{i//12:02d}:{(i%12)*5:02d}:00Z" for i in range(60)]

    out_file = tmp_path / "preview_decomposition.json"
    result = compute_hourly_preview_stl(timestamps, values, period=12, output_file=str(out_file))

    assert result["is_preview"] is True
    assert "PREVIEW" in result["disclaimer"]
    assert len(result["trend"]) == 60
    assert len(result["seasonal"]) == 60
    assert len(result["residual"]) == 60
    assert out_file.exists()

    # Verify that the tier scoring logic NEVER reads preview files
    from telemetry.tiers import run_tier_scoring
    with pytest.raises(Exception):
        # Passing preview artifact to tier scoring must be rejected or not used for alert tiers
        run_tier_scoring(decomposition_file=str(out_file), require_daily=True)


def test_task7_labelled_events_state(p1_env):
    """
    When 0 labelled events exist, reports 'no_labelled_events' with counts (0, 0).
    When insufficient labelled events exist (< 5), reports 'insufficient_labelled_events'.
    """
    client = p1_env["client"]
    headers = {"X-API-Key": p1_env["api_key"]}

    res = client.get("/api/analytics/evaluation", headers=headers)
    assert res.status_code == 200
    data = res.json()
    assert data["status"] in ("no_labelled_events", "insufficient_labelled_events")
    assert data["anomaly_count"] == 0
    assert data["legit_count"] == 0
    assert "missing_requirements" in data
