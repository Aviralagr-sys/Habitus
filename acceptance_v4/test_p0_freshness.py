"""
acceptance_v4/test_p0_freshness.py — P0: Freshness, Staleness Reporting & Pipeline Concurrency Lock.
"""

import json
import sqlite3
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from telemetry.server import create_app


@pytest.fixture
def p0_env(tmp_path: Path):
    data_dir = tmp_path / "server_data"
    proc_dir = tmp_path / "processed"
    data_dir.mkdir(parents=True, exist_ok=True)
    proc_dir.mkdir(parents=True, exist_ok=True)
    api_key = "v4_test_api_key_p0"

    db_path = data_dir / "telemetry.db"
    conn = sqlite3.connect(db_path)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            device_id TEXT PRIMARY KEY,
            first_seen TEXT, last_seen TEXT, info TEXT
        );
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS samples (
            device_id TEXT NOT NULL,
            ts TEXT NOT NULL,
            interval_s REAL,
            metrics TEXT NOT NULL,
            PRIMARY KEY (device_id, ts)
        ) WITHOUT ROWID;
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT, name TEXT, label TEXT, start_ts TEXT, end_ts TEXT, notes TEXT
        );
    """)
    conn.commit()
    conn.close()

    app = create_app(data_dir=str(data_dir), proc_dir=str(proc_dir), api_key=api_key, db_path=str(db_path))
    client = TestClient(app)
    return {"client": client, "data_dir": data_dir, "proc_dir": proc_dir, "db_path": db_path, "api_key": api_key}


def test_artifact_staleness_reporting(p0_env):
    """
    Touch an artifact to be 2 hours old; the API must report status 'stale' and age_seconds >= 7200.
    When touched to be 5 minutes old, status must be 'available' (age <= 1800s / 30m).
    """
    client = p0_env["client"]
    proc_dir = p0_env["proc_dir"]
    headers = {"X-API-Key": p0_env["api_key"]}

    # Create dummy artifact with generated_at 2 hours ago
    t_2h_ago = datetime.now(timezone.utc) - timedelta(hours=2)
    t_2h_str = t_2h_ago.isoformat()
    artifact = {
        "device_id": "laptop-aviral",
        "generated_at": t_2h_str,
        "stages": {"stage1": "success", "stage2": "success"},
    }
    manifest_path = proc_dir / "run_manifest.json"
    manifest_path.write_text(json.dumps(artifact), encoding="utf-8")

    res = client.get("/api/analytics/status?device=laptop-aviral", headers=headers)
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["status"] == "stale", f"Expected 'stale', got {data.get('status')}"
    assert data["age_seconds"] >= 7100, f"Expected >= 7100, got {data.get('age_seconds')}"

    # Now touch artifact to be fresh (3 minutes ago)
    t_fresh = datetime.now(timezone.utc) - timedelta(minutes=3)
    artifact["generated_at"] = t_fresh.isoformat()
    manifest_path.write_text(json.dumps(artifact), encoding="utf-8")

    res2 = client.get("/api/analytics/status?device=laptop-aviral", headers=headers)
    assert res2.status_code == 200
    data2 = res2.json()
    assert data2["status"] == "available", f"Expected 'available', got {data2.get('status')}"
    assert data2["age_seconds"] < 1800, f"Expected < 1800, got {data2.get('age_seconds')}"


def test_pipeline_lock_prevents_overlapping_runs(tmp_path: Path):
    """
    Verifies that pipeline execution acquires an exclusive lock preventing concurrent executions.
    """
    from telemetry.pipeline_runner import PipelineLock, PipelineLockError

    lock_file = tmp_path / "pipeline.lock"
    lock1 = PipelineLock(lock_file)
    lock2 = PipelineLock(lock_file)

    assert lock1.acquire() is True
    # Second acquisition must fail or raise
    with pytest.raises(PipelineLockError):
        lock2.acquire(timeout=0.1)

    lock1.release()
    assert lock2.acquire() is True
    lock2.release()


def test_failed_run_logged_and_preserves_previous_artifacts(p0_env, tmp_path: Path):
    """
    A failed pipeline run logs an error event to the events table and does NOT wipe or delete existing artifacts.
    """
    proc_dir = p0_env["proc_dir"]
    db_path = p0_env["db_path"]

    # Pre-existing valid artifact
    prior_artifact = proc_dir / "scores.parquet"
    prior_artifact.write_text("prior_valid_binary_data")

    from telemetry.pipeline_runner import run_pipeline_for_all_devices

    # Force a failure by passing a non-existent invalid database path
    invalid_db = tmp_path / "non_existent.db"
    res = run_pipeline_for_all_devices(db_path=str(invalid_db), proc_dir=str(proc_dir), live_db_for_events=str(db_path))
    assert res["success"] is False

    # 1. Existing valid artifact must still exist
    assert prior_artifact.exists(), "Previous artifact was deleted by failed run!"
    assert prior_artifact.read_text() == "prior_valid_binary_data"

    # 2. Failed run must be logged in events table
    conn = sqlite3.connect(str(db_path))
    cur = conn.cursor()
    cur.execute("SELECT name, label, notes FROM events WHERE label='pipeline_run'")
    rows = cur.fetchall()
    conn.close()
    assert len(rows) >= 1, "Failed pipeline run was not logged to events table"
    assert "error" in rows[-1][2].lower() or "fail" in rows[-1][2].lower()
