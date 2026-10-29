"""
acceptance_v4/test_p5_peers_namespaces.py — P5: Per-User Peers, Per-Device Keys, Namespace Isolation & Fleet Corroboration.
"""

import hashlib
import json
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from telemetry.server import create_app


@pytest.fixture
def p5_env(tmp_path: Path):
    data_dir = tmp_path / "server_data"
    proc_dir = tmp_path / "processed"
    data_dir.mkdir(parents=True, exist_ok=True)
    proc_dir.mkdir(parents=True, exist_ok=True)
    master_key = "v4_master_admin_key_p5"

    db_path = data_dir / "telemetry.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE IF NOT EXISTS devices (device_id TEXT PRIMARY KEY, first_seen TEXT, last_seen TEXT, info TEXT);")
    conn.execute("CREATE TABLE IF NOT EXISTS samples (device_id TEXT NOT NULL, ts TEXT NOT NULL, interval_s REAL, metrics TEXT NOT NULL, PRIMARY KEY (device_id, ts)) WITHOUT ROWID;")
    conn.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT, name TEXT, label TEXT, start_ts TEXT, end_ts TEXT, notes TEXT);")
    conn.commit()
    conn.close()

    app = create_app(data_dir=str(data_dir), proc_dir=str(proc_dir), api_key=master_key, db_path=str(db_path))
    client = TestClient(app)
    return {"client": client, "data_dir": data_dir, "proc_dir": proc_dir, "db_path": db_path, "master_key": master_key}


def test_peer_creation_and_key_hash_storage(p5_env):
    """
    POST /api/admin/peers creates a per-device key, returns it ONCE, and stores only key_hash in table peers.
    """
    client = p5_env["client"]
    master_key = p5_env["master_key"]
    db_path = p5_env["db_path"]

    # Request without master key returns 401/403
    res_unauth = client.post("/api/admin/peers", json={"username": "alice", "device_id": "laptop-alice"})
    assert res_unauth.status_code in (401, 403)

    # Request with master key succeeds
    res = client.post("/api/admin/peers", json={"username": "alice", "device_id": "laptop-alice"}, headers={"X-API-Key": master_key})
    assert res.status_code == 200, res.text
    body = res.json()
    assert "device_key" in body
    device_key = body["device_key"]
    assert len(device_key) >= 16

    # Verify table peers has key_hash stored, NOT plaintext key
    peers_db = Path(db_path).parent / "peers.db" if (Path(db_path).parent / "peers.db").exists() else db_path
    conn = sqlite3.connect(str(peers_db))
    c = conn.cursor()
    c.execute("SELECT username, device_id, key_hash FROM peers WHERE device_id='laptop-alice'")
    row = c.fetchone()
    conn.close()

    assert row is not None, "Peer entry not found in peers table"
    stored_username, stored_device_id, stored_hash = row
    assert stored_username == "alice"
    assert stored_device_id == "laptop-alice"
    expected_hash = hashlib.sha256(device_key.encode("utf-8")).hexdigest()
    assert stored_hash == expected_hash, "Plaintext key or incorrect hash was stored!"


def test_per_device_key_isolation_and_master_key_fallback(p5_env):
    """
    A per-device key is valid ONLY for its own device_id.
    Attempting to ingest samples for another device returns 403 Forbidden.
    Master key can ingest for any device.
    """
    client = p5_env["client"]
    master_key = p5_env["master_key"]

    # Create peer for alice
    res = client.post("/api/admin/peers", json={"username": "alice", "device_id": "laptop-alice"}, headers={"X-API-Key": master_key})
    alice_key = res.json()["device_key"]

    now_iso = datetime.now(timezone.utc).isoformat()
    sample_payload = [{"ts": now_iso, "interval_s": 15.0, "metrics": {"cpu.percent_total": 22.0}}]

    # 1. Ingest for laptop-alice with alice's key succeeds (200)
    res_alice = client.post("/api/telemetry?device=laptop-alice", json=sample_payload, headers={"X-API-Key": alice_key})
    assert res_alice.status_code == 200, res_alice.text

    # 2. Ingest for laptop-bob with alice's key fails (403 Forbidden)
    res_mismatch = client.post("/api/telemetry?device=laptop-bob", json=sample_payload, headers={"X-API-Key": alice_key})
    assert res_mismatch.status_code == 403, f"Expected 403 Forbidden on device mismatch, got {res_mismatch.status_code}"

    # 3. Ingest for laptop-bob with master key succeeds (200)
    res_master = client.post("/api/telemetry?device=laptop-bob", json=sample_payload, headers={"X-API-Key": master_key})
    assert res_master.status_code == 200, res_master.text


def test_fleet_corroboration_flips_on_at_two_devices(p5_env, tmp_path: Path):
    """
    Pipeline multi-device loop:
    - 1 device: corroboration is inactive (insufficient fleet history).
    - 2 devices with overlapping valid bins: corroboration automatically activates.
    - Writes per-device partitions to data/devices/<username>/<device_id>/.
    """
    from telemetry.fleet_corroboration import evaluate_fleet_corroboration

    # 1 device
    fleet_1 = {"laptop-alice": {"valid_bins": 240, "username": "alice"}}
    eval_1 = evaluate_fleet_corroboration(fleet_1, partition_base_dir=str(tmp_path / "devices"))
    assert eval_1["corroboration_active"] is False
    assert eval_1["reason"] == "single_device_only"

    # 2 devices with overlapping valid bins
    fleet_2 = {
        "laptop-alice": {"valid_bins": 240, "username": "alice"},
        "laptop-bob": {"valid_bins": 240, "username": "bob"},
    }
    eval_2 = evaluate_fleet_corroboration(fleet_2, partition_base_dir=str(tmp_path / "devices"))
    assert eval_2["corroboration_active"] is True
    assert eval_2["participating_devices_count"] == 2
