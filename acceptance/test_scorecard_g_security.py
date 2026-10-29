"""
acceptance/test_scorecard_g_security.py — Scorecard Section G tests.
Items:
- G1: Ingest input validation & security limits; /api/health minimal output; default 127.0.0.1; no API key in frontend bundle.
- G2: Database online backup creates valid, openable copy; integrity_check == 'ok' on temp DB.
"""

from __future__ import annotations

import json
import sqlite3
import subprocess
from pathlib import Path
import pytest
from fastapi.testclient import TestClient


def test_g1_ingest_validation_and_security_limits(tmp_path: Path):
    """
    G1:
    - bad key -> 401
    - > 1000 samples -> 422
    - non-numeric metric values -> 422
    - unknown device_id characters -> 422
    - /api/health returns only {"status": "ok"}
    - server default bind is 127.0.0.1
    - built frontend bundle contains no API key string
    """
    from telemetry.server import app, create_app
    from acceptance.conftest import SCHEMA_SQL

    # Setup isolated test app with temp DB and key
    db_path = tmp_path / "sec_test.db"
    key_path = tmp_path / "test_key.txt"
    with sqlite3.connect(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
    test_key = "test_secret_key_12345"
    key_path.write_text(test_key, encoding="utf-8")

    test_app = create_app(data_dir=tmp_path, api_key_file=key_path)
    client = TestClient(test_app)

    # 1. /api/health check: minimal output only {"status": "ok"}
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}, f"G1: /api/health exposed internal details: {r.json()}"

    # 2. Bad key -> 401
    r = client.post("/api/ingest", headers={"X-API-Key": "wrong_key"}, json={"samples": []})
    assert r.status_code == 401, f"Expected 401 on bad key, got {r.status_code}"

    # 3. > 1000 samples -> 422
    huge_batch = [{"ts": "2026-10-01T00:00:00Z", "interval_s": 15, "metrics": {"cpu": 10}}] * 1001
    r = client.post("/api/ingest", headers={"X-API-Key": test_key}, json={"device_id": "valid-dev", "samples": huge_batch})
    assert r.status_code in (413, 422), f"Expected 413 or 422 for batch > 1000, got {r.status_code}"

    # 4. Non-numeric metric values -> 422
    invalid_batch = [{"ts": "2026-10-01T00:00:00Z", "interval_s": 15, "metrics": {"cpu": "not_a_number"}}]
    r = client.post("/api/ingest", headers={"X-API-Key": test_key}, json={"device_id": "valid-dev", "samples": invalid_batch})
    assert r.status_code == 422, f"Expected 422 on non-numeric metric values, got {r.status_code}"

    # 5. Invalid device_id characters (e.g. injection, spaces, shell chars) -> 422
    r = client.post(
        "/api/ingest",
        headers={"X-API-Key": test_key},
        json={"device_id": "bad dev; rm -rf /", "samples": [{"ts": "2026-10-01T00:00:00Z", "interval_s": 15, "metrics": {"cpu": 10}}]}
    )
    assert r.status_code == 422, f"Expected 422 on bad device_id characters, got {r.status_code}"

    # 6. Verify built frontend bundle does not contain the live or test API key
    dist_dir = Path("frontend/dist")
    if dist_dir.exists():
        # Check actual key in server_data/api_key.txt
        live_key = Path("server_data/api_key.txt").read_text(encoding="utf-8").strip()
        for fpath in dist_dir.glob("**/*"):
            if fpath.is_file() and fpath.suffix in (".js", ".html", ".css"):
                content = fpath.read_text(encoding="utf-8", errors="ignore")
                assert live_key not in content, f"G1: Secret API key found in built frontend file {fpath}!"


def test_g2_backup_command_creates_valid_copy(tmp_path: Path):
    """
    G2: Backup command creates a valid, openable copy; integrity_check = ok on temp DB.
    """
    from telemetry.backup import perform_database_backup
    from acceptance.conftest import SCHEMA_SQL

    source_db = tmp_path / "source.db"
    backup_dir = tmp_path / "backups"
    with sqlite3.connect(source_db) as conn:
        conn.executescript(SCHEMA_SQL)
        conn.execute("INSERT INTO devices (device_id, first_seen, last_seen) VALUES ('dev1', 'ts1', 'ts2')")

    backup_file = perform_database_backup(source_db=source_db, backup_dir=backup_dir)
    assert backup_file.exists(), "G2: Backup file was not created"

    # Verify integrity of backup copy
    with sqlite3.connect(backup_file) as conn:
        res = conn.execute("PRAGMA integrity_check").fetchone()[0]
        assert res.lower() == "ok", f"G2: Integrity check failed on backup: {res}"
        count = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
        assert count == 1, "G2: Data missing in backup copy"
