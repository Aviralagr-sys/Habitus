"""Amendment 9: the server refuses oversized notes and unsafe ids instead of storing them."""
from fastapi.testclient import TestClient

from telemetry.server import create_app

KEY = "unit-test-key"
H = {"x-api-key": KEY}


def event(**kw):
    base = {"device_id": "*", "name": "limit test", "label": "legit", "start_ts": "2026-10-20T10:00:00Z",
            "end_ts": "2026-10-20T11:00:00Z", "source": "manual_activity", "notes": ""}
    base.update(kw)
    return base


def test_long_note_and_bad_device_are_refused(tmp_path):
    c = TestClient(create_app(tmp_path, KEY))
    assert c.post("/api/events", json=event(notes="a" * 2001), headers=H).status_code == 422
    assert c.post("/api/events", json=event(device_id="bad id/../x"), headers=H).status_code == 422
    assert c.post("/api/events", json=event(notes="a" * 2000), headers=H).status_code == 200
    assert c.post("/api/events", json=event(name="all hosts", device_id="*"), headers=H).status_code == 200


def test_peer_names_must_be_safe(tmp_path):
    c = TestClient(create_app(tmp_path, KEY))
    for u, d in [("bad user!", "ok-dev"), ("alice", "dev id/../x"), ("alice", "x" * 65), ("", "dev")]:
        assert c.post("/api/admin/peers", json={"username": u, "device_id": d}, headers=H).status_code == 422, (u, d)
    ok = c.post("/api/admin/peers", json={"username": " alice ", "device_id": "laptop-alice.1"}, headers=H)
    assert ok.status_code == 200 and ok.json()["username"] == "alice"
