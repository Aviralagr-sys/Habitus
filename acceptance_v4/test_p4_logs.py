"""
acceptance_v4/test_p4_logs.py — P4: Logs Page (Samples Explorer, System Event Log & Service Log Tail).
"""

import json
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from telemetry.server import create_app


@pytest.fixture
def p4_env(tmp_path: Path):
    data_dir = tmp_path / "server_data"
    proc_dir = tmp_path / "processed"
    data_dir.mkdir(parents=True, exist_ok=True)
    proc_dir.mkdir(parents=True, exist_ok=True)
    api_key = "v4_test_api_key_p4"

    db_path = data_dir / "telemetry.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE IF NOT EXISTS devices (device_id TEXT PRIMARY KEY, first_seen TEXT, last_seen TEXT, info TEXT);")
    conn.execute("CREATE TABLE IF NOT EXISTS samples (device_id TEXT NOT NULL, ts TEXT NOT NULL, interval_s REAL, metrics TEXT NOT NULL, PRIMARY KEY (device_id, ts)) WITHOUT ROWID;")
    conn.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT, name TEXT, label TEXT, start_ts TEXT, end_ts TEXT, notes TEXT);")

    # Insert 50 test samples
    now = datetime.now(timezone.utc)
    for i in range(50):
        t_str = (now - timedelta(minutes=50 - i)).isoformat()
        metrics = json.dumps({"cpu.percent_total": float(i), "mem.used_percent": 45.0})
        conn.execute("INSERT INTO samples VALUES ('laptop-aviral', ?, 15.0, ?)", (t_str, metrics))

    # Insert 3 system events
    conn.execute("INSERT INTO events(device_id, name, label, start_ts, end_ts, notes) VALUES ('laptop-aviral', 'agent_started', 'system_event', ?, ?, '{\"pid\": 1234}')", (now.isoformat(), now.isoformat()))
    conn.execute("INSERT INTO events(device_id, name, label, start_ts, end_ts, notes) VALUES ('laptop-aviral', 'sleep_resume_gap', 'system_event', ?, ?, '{\"duration_seconds\": 340.5}')", (now.isoformat(), now.isoformat()))

    conn.commit()
    conn.close()

    # Create dummy service log file containing sensitive strings that MUST be redacted
    agent_log = data_dir / "agent.log"
    agent_log.write_text(f"2026-10-16 12:00:00 INFO Starting agent with key {api_key} and device laptop-aviral\n2026-10-16 12:01:00 INFO Flush success 4 samples\n", encoding="utf-8")

    app = create_app(data_dir=str(data_dir), proc_dir=str(proc_dir), api_key=api_key, db_path=str(db_path))
    client = TestClient(app)
    return {"client": client, "data_dir": data_dir, "proc_dir": proc_dir, "db_path": db_path, "api_key": api_key}


def test_samples_explorer_pagination_and_sql_parity(p4_env):
    """
    Query /api/logs/samples with limit=10, offset=20.
    Verify row count matches direct SQL count and pagination offset/limit boundaries.
    """
    client = p4_env["client"]
    headers = {"X-API-Key": p4_env["api_key"]}

    res = client.get("/api/logs/samples?device=laptop-aviral&limit=10&offset=20", headers=headers)
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["total"] == 50
    assert len(data["items"]) == 10
    assert data["offset"] == 20
    assert data["limit"] == 10

    # CSV format export
    res_csv = client.get("/api/logs/samples?device=laptop-aviral&format=csv", headers=headers)
    assert res_csv.status_code == 200
    assert "text/csv" in res_csv.headers["content-type"]
    assert "cpu.percent_total" in res_csv.text


def test_system_events_log(p4_env):
    """
    Query /api/logs/system returns system event entries (agent_started, sleep_resume_gap).
    """
    client = p4_env["client"]
    headers = {"X-API-Key": p4_env["api_key"]}

    res = client.get("/api/logs/system?device=laptop-aviral", headers=headers)
    assert res.status_code == 200
    events = res.json()["events"]
    names = [e["name"] for e in events]
    assert "agent_started" in names
    assert "sleep_resume_gap" in names


def test_service_logs_tail_and_secret_redaction(p4_env):
    """
    Query /api/logs/service returns last N lines of agent.log with secrets redacted.
    """
    client = p4_env["client"]
    api_key = p4_env["api_key"]
    headers = {"X-API-Key": api_key}

    res = client.get("/api/logs/service?service=agent&lines=50", headers=headers)
    assert res.status_code == 200
    content = res.json()["content"]
    assert "Starting agent" in content
    # SECRET REDACTION: The actual plaintext API key MUST NEVER be leaked in log output
    assert api_key not in content, "SECURITY VIOLATION: Plaintext API key was exposed in service log API!"
