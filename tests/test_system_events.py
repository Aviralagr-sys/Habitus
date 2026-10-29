"""
tests/test_system_events.py — Verification of system events segregation.

Requirements:
- System events (agent_start, etc.) must not appear as activities or ground-truth labels.
- They have their own kind (source: 'system', label: 'system').
- They are excluded from the Events & Labels registry (GET /api/events).
- They are excluded from Task 7 evaluation counts (analysis/evaluate.py).
- They are visible in operational logs (GET /api/logs/system).
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from telemetry.server import create_app
from analysis.evaluate import load_events_from_db


@pytest.fixture
def system_event_env(tmp_path: Path):
    db_path = tmp_path / "telemetry.db"
    key = "sys_test_secret_key"
    app = create_app(data_dir=tmp_path, api_key=key)
    client = TestClient(app)
    headers = {"X-API-Key": key}

    # Initialize tables
    with sqlite3.connect(db_path) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL,
                name TEXT NOT NULL,
                label TEXT NOT NULL,
                start_ts TEXT NOT NULL,
                end_ts TEXT NOT NULL,
                notes TEXT
            )
        """)

    return {
        "db_path": db_path,
        "key": key,
        "client": client,
        "headers": headers,
    }


def test_system_events_excluded_from_registry_and_task7(system_event_env):
    client = system_event_env["client"]
    headers = system_event_env["headers"]
    db_path = system_event_env["db_path"]

    now = datetime.now(timezone.utc)
    t0 = now.isoformat()
    t1 = (now + timedelta(seconds=10)).isoformat()

    # 1. Post a legitimate manual user activity
    r_act = client.post(
        "/api/events",
        json={
            "device_id": "test-dev",
            "name": "kernel_compile_job",
            "label": "legit",
            "start_ts": t0,
            "end_ts": t1,
            "source": "manual_activity",
            "notes": "Compiling custom kernel",
            "allow_overlap": True,
        },
        headers=headers,
    )
    assert r_act.status_code == 200, r_act.text

    # 2. Post an operational system event (agent_start) with kind/source 'system'
    r_sys = client.post(
        "/api/events",
        json={
            "device_id": "test-dev",
            "name": "agent_start",
            "label": "system",
            "start_ts": t0,
            "end_ts": t1,
            "source": "system",
            "category": "system",
            "notes": json.dumps({"pid": 9999, "interval_s": 15.0}),
            "allow_overlap": True,
        },
        headers=headers,
    )
    assert r_sys.status_code == 200, r_sys.text

    # 3. Verify GET /api/events (Events Registry) excludes system event
    r_get = client.get("/api/events?device=test-dev", headers=headers)
    assert r_get.status_code == 200
    events = r_get.json()
    names = [ev["name"] for ev in events]
    assert "kernel_compile_job" in names
    assert "agent_start" not in names, "agent_start must NOT appear in the Events & Labels registry"

    # 4. Verify GET /api/logs/system DOES include the system event
    r_logs = client.get("/api/logs/system?device=test-dev", headers=headers)
    assert r_logs.status_code == 200
    log_items = r_logs.json().get("events", [])
    log_names = [item["name"] for item in log_items]
    assert "agent_start" in log_names

    # 5. Verify Task 7 load_events_from_db excludes system events from evaluation counts
    df_eval = load_events_from_db(db_path)
    assert len(df_eval) == 1
    assert df_eval.iloc[0]["name"] == "kernel_compile_job"
    assert "agent_start" not in df_eval["name"].values
