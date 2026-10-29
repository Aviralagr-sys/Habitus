"""
acceptance_v4/test_p2_events_validation.py — P2: Events & Labels Server Validation, Activity Journal & Attribution.
"""

import json
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from telemetry.server import create_app


@pytest.fixture
def p2_env(tmp_path: Path):
    data_dir = tmp_path / "server_data"
    proc_dir = tmp_path / "processed"
    data_dir.mkdir(parents=True, exist_ok=True)
    proc_dir.mkdir(parents=True, exist_ok=True)
    api_key = "v4_test_api_key_p2"

    db_path = data_dir / "telemetry.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE IF NOT EXISTS devices (device_id TEXT PRIMARY KEY, first_seen TEXT, last_seen TEXT, info TEXT);")
    conn.execute("CREATE TABLE IF NOT EXISTS samples (device_id TEXT NOT NULL, ts TEXT NOT NULL, interval_s REAL, metrics TEXT NOT NULL, PRIMARY KEY (device_id, ts)) WITHOUT ROWID;")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT, name TEXT, label TEXT, start_ts TEXT, end_ts TEXT, notes TEXT
        );
    """)

    # Populate sample range: 24 hours ago up to now
    now = datetime.now(timezone.utc)
    t_start = (now - timedelta(days=2)).isoformat()
    t_now = now.isoformat()
    conn.execute("INSERT OR REPLACE INTO devices VALUES ('laptop-aviral', ?, ?, '{}')", (t_start, t_now))
    conn.execute("INSERT OR REPLACE INTO samples VALUES ('laptop-aviral', ?, 15, '{}')", (t_start,))
    conn.execute("INSERT OR REPLACE INTO samples VALUES ('laptop-aviral', ?, 15, '{}')", (t_now,))
    conn.commit()
    conn.close()

    app = create_app(data_dir=str(data_dir), proc_dir=str(proc_dir), api_key=api_key, db_path=str(db_path))
    client = TestClient(app)
    return {
        "client": client,
        "data_dir": data_dir,
        "proc_dir": proc_dir,
        "db_path": db_path,
        "api_key": api_key,
        "t_start": t_start,
        "t_now": t_now,
    }


def test_junk_entry_creation_rejected_by_validation(p2_env):
    """
    Creating a junk entry like dfdfbz with year 0026 must be rejected.
    """
    client = p2_env["client"]
    headers = {"X-API-Key": p2_env["api_key"]}

    junk = {
        "device_id": "laptop-aviral",
        "name": "dfdfbz",
        "label": "attack",
        "start_ts": "0026-02-15T13:29:32.000Z",
        "end_ts": "2026-02-15T14:03:00.000Z",
        "notes": "",
        "source": "simulated",
    }
    res = client.post("/api/events", json=junk, headers=headers)
    assert res.status_code in (400, 422), f"Junk entry must be rejected, got {res.status_code}"


def test_server_validation_rules(p2_env):
    """
    Test individual server validation constraints:
    - name 3..80 chars
    - window inside [first sample ts, now]
    - end > start
    - max 24 h
    - label in {attack, legit}
    - source required in {simulated, manual_activity, real_incident}
    - reject overlaps unless allow_overlap=True
    """
    client = p2_env["client"]
    headers = {"X-API-Key": p2_env["api_key"]}
    now = datetime.now(timezone.utc)
    t1 = (now - timedelta(hours=4)).isoformat()
    t2 = (now - timedelta(hours=3)).isoformat()

    valid_payload = {
        "device_id": "laptop-aviral",
        "name": "Valid Test Incident",
        "label": "attack",
        "start_ts": t1,
        "end_ts": t2,
        "notes": "Validation test",
        "source": "simulated",
    }

    # 1. Valid payload succeeds
    res = client.post("/api/events", json=valid_payload, headers=headers)
    assert res.status_code == 200, res.text

    # 2. Name too short (< 3)
    p_short = dict(valid_payload, name="ab")
    assert client.post("/api/events", json=p_short, headers=headers).status_code in (400, 422)

    # 3. Name too long (> 80)
    p_long = dict(valid_payload, name="x" * 81)
    assert client.post("/api/events", json=p_long, headers=headers).status_code in (400, 422)

    # 4. End <= Start
    p_inv = dict(valid_payload, start_ts=t2, end_ts=t1)
    assert client.post("/api/events", json=p_inv, headers=headers).status_code in (400, 422)

    # 5. Duration > 24 hours
    t_old = (now - timedelta(hours=30)).isoformat()
    p_dur = dict(valid_payload, start_ts=t_old, end_ts=t2)
    assert client.post("/api/events", json=p_dur, headers=headers).status_code in (400, 422)

    # 6. Invalid classification label
    p_badlabel = dict(valid_payload, label="malicious_unknown")
    assert client.post("/api/events", json=p_badlabel, headers=headers).status_code in (400, 422)

    # 7. Invalid or missing source
    p_nosrc = dict(valid_payload)
    del p_nosrc["source"]
    assert client.post("/api/events", json=p_nosrc, headers=headers).status_code in (400, 422)

    # 8. Overlap rejection on same device
    t_overlap_start = (now - timedelta(hours=3, minutes=30)).isoformat()
    t_overlap_end = (now - timedelta(hours=2, minutes=30)).isoformat()
    p_overlap = dict(valid_payload, name="Overlap Incident", start_ts=t_overlap_start, end_ts=t_overlap_end)
    res_overlap = client.post("/api/events", json=p_overlap, headers=headers)
    assert res_overlap.status_code in (400, 409, 422)

    # 9. Overlap allowed with allow_overlap=True
    p_allowed = dict(p_overlap, allow_overlap=True)
    res_allowed = client.post("/api/events", json=p_allowed, headers=headers)
    assert res_allowed.status_code == 200, res_allowed.text


def test_activity_journal_logging(p2_env):
    """
    Activity journal entry: category (e.g. compile/build, ML training, etc.), saved as legit and manual_activity.
    """
    client = p2_env["client"]
    headers = {"X-API-Key": p2_env["api_key"]}
    now = datetime.now(timezone.utc)

    activity_payload = {
        "device_id": "laptop-aviral",
        "name": "Cargo Build & Test Run",
        "category": "compile/build",
        "label": "legit",
        "start_ts": (now - timedelta(minutes=45)).isoformat(),
        "end_ts": (now - timedelta(minutes=15)).isoformat(),
        "notes": "Compiling release binary",
        "source": "manual_activity",
    }
    res = client.post("/api/events", json=activity_payload, headers=headers)
    assert res.status_code == 200
    created = res.json()
    assert created["label"] == "legit"
    assert created["source"] == "manual_activity"


def test_why_flagged_attribution_and_verdicts():
    """
    Tests attribution breakdown: top 5 metrics sum to anomaly score, and verdict generation logic.
    """
    from telemetry.attribution import explain_flagged_episode

    episode = {
        "start_ts": "2026-10-16T10:00:00Z",
        "end_ts": "2026-10-16T10:30:00Z",
        "device_id": "laptop-aviral",
        "score": 0.85,
        "metrics": {
            "cpu.percent_total": 0.50,
            "proc.running": 0.20,
            "diskio.write_bytes_delta": 0.10,
            "net.bytes_sent_delta": 0.04,
            "mem.used_percent": 0.01,
            "other.metric": 0.00,
        },
    }

    # Scenario A: overlaps with logged activity
    activities = [
        {"name": "Local LLM Evaluation", "label": "legit", "start_ts": "2026-10-16T09:50:00Z", "end_ts": "2026-10-16T10:40:00Z", "source": "manual_activity"}
    ]
    expl_a = explain_flagged_episode(episode, activities)
    assert "explained by logged activity Local LLM Evaluation" in expl_a["verdict"]
    assert sum(c["contribution"] for c in expl_a["top_metrics"]) == pytest.approx(0.85, abs=1e-4)

    # Scenario B: no overlap -> unexplained
    expl_b = explain_flagged_episode(episode, [])
    assert expl_b["verdict"] == "unexplained: investigate"
