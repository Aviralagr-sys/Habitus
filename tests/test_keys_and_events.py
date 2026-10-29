"""Per-device keys (tools/rotate_keys.py) and what such a key may do."""
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import rotate_keys  # noqa: E402
from telemetry.server import _load_or_create_key, create_app  # noqa: E402


def _event(dev, **kw):
    t1 = datetime.now(timezone.utc) - timedelta(seconds=5)
    return {"device_id": dev, "name": "agent_start", "label": "system", "source": "system", "category": "system",
            "start_ts": (t1 - timedelta(seconds=1)).isoformat(), "end_ts": t1.isoformat(), "allow_overlap": True, **kw}


def test_rotation_gives_a_new_admin_key_and_a_device_key_that_only_sends(tmp_path):
    (tmp_path / "api_key.txt").write_text("old-leaked-key")
    rotate_keys.rotate(tmp_path, "laptop-a")
    admin = (tmp_path / "api_key.txt").read_text()
    dev = (tmp_path / "device_key.txt").read_text()
    assert admin != "old-leaked-key" and len(admin) >= 40 and dev.startswith("peer_")

    c = TestClient(create_app(tmp_path, _load_or_create_key(tmp_path, None)))   # how the server starts: key from the file
    assert c.get("/api/devices", headers={"x-api-key": "old-leaked-key"}).status_code == 401
    assert c.get("/api/devices", headers={"x-api-key": admin}).status_code == 200
    assert c.get("/api/devices", headers={"x-api-key": dev}).status_code == 401           # can't read
    s = {"device_id": "laptop-a", "samples": [{"ts": datetime.now(timezone.utc).isoformat(), "interval_s": 15, "metrics": {"cpu.percent_total": 5.0}}]}
    assert c.post("/api/ingest", json=s, headers={"x-api-key": dev}).status_code == 200    # can send its own data
    assert c.post("/api/ingest", json={**s, "device_id": "other"}, headers={"x-api-key": dev}).status_code == 403


def test_a_device_key_can_log_only_its_own_system_events(tmp_path):
    rotate_keys.rotate(tmp_path, "laptop-a")
    dev = (tmp_path / "device_key.txt").read_text()
    admin = (tmp_path / "api_key.txt").read_text()
    c = TestClient(create_app(tmp_path, admin))
    h = {"x-api-key": dev}
    assert c.post("/api/events", json=_event("laptop-a"), headers=h).status_code == 200
    assert c.post("/api/events", json=_event("other"), headers=h).status_code == 403
    assert c.post("/api/events", json=_event("*"), headers=h).status_code == 403
    assert c.post("/api/events", json=_event("laptop-a", label="attack", source="real_incident"), headers=h).status_code == 403
    assert c.post("/api/events", json=_event("laptop-a", label="attack", source="real_incident"), headers={"x-api-key": admin}).status_code == 200
    assert c.post("/api/events", json=_event("laptop-a"), headers={"x-api-key": "nope"}).status_code == 401
