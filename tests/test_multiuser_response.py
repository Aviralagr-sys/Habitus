"""
Incidents, responses and evidence through the multi-user gateway: each person's data lives in their own folder, a device key can only
fetch and report its own device's approved tasks, and nothing a person does can reach another person's laptop.
Run: PYTHONPATH=src:. python -m pytest tests/test_multiuser_response.py
"""
from datetime import datetime, timedelta, timezone

from fastapi.testclient import TestClient
import pytest

from telemetry import security
from telemetry.gateway import create_gateway

H = {"X-Requested-With": "chronos"}
ADMIN = {"X-API-Key": "admin-key-for-tests-123"}
DEV = "pc-a"


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def burst():
    t0 = datetime.now(timezone.utc) - timedelta(seconds=80)
    return [dict(start=iso(t0 + timedelta(seconds=10 * i)), secs=10, created=20, modified=100, deleted=0, renamed=120, dirs=12,
                 exts=[{"ext": "locked", "n": 120}], double_ext=120, note_like=0) for i in range(6)]


def snap(**kw):
    s = {"posture": {"defender_realtime": True, "defender_sig_age_days": 1, "firewall": {"domain": True, "private": True, "public": True}, "rdp_enabled": False},
         "persistence": [], "listeners": [], "chains": [], "beacons": [], "defender_events": [], "failed_logons": 0,
         "coverage": {k: True for k in ("posture", "persistence", "listeners", "chains", "beacons", "defender_events", "failed_logons", "files")},
         "files": [], "agent": {"version": "t", "platform": "win32", "is_admin": True}}
    s.update(kw)
    return s


@pytest.fixture()
def world(tmp_path):
    gw = create_gateway(tmp_path / "sd", admin_key="admin-key-for-tests-123")

    def user(email):
        c = TestClient(gw, base_url="http://localhost")
        inv = c.post("/api/admin/invites", json={}, headers=ADMIN).json()["invite"]
        c.post("/api/auth/signup", json={"email": email, "password": "correct horse battery", "invite": inv, "accept_notice": True, "name": "Test User"}, headers=H)
        return c, c.post("/api/auth/device-keys", json={"label": "pc"}, headers=H).json()["key"]

    return user


def agent(c):
    return TestClient(c.app, base_url="http://localhost")        # no cookies: only a device key


def test_incidents_responses_and_evidence_are_per_user_and_device_keys_cannot_decide(world):
    a, ka = world("a@x.io")
    b, kb = world("b@x.io")
    dev_a, dev_b = agent(a), agent(b)
    a.put("/api/security/consent", json={"device_id": DEV, "accepted": True, "version": security.NOTICE_VERSION}, headers=H)
    r = dev_a.post("/api/security/ingest", json={"device_id": DEV, **snap(files=burst())}, headers={"X-API-Key": ka})
    assert r.status_code == 200, r.text

    inc = a.get(f"/api/security/incidents?device_id={DEV}").json()["incidents"]
    assert len(inc) == 1 and inc[0]["severity"] == "critical"
    iid = inc[0]["id"]
    assert b.get(f"/api/security/incidents?device_id={DEV}").json()["incidents"] == []
    assert b.get(f"/api/security/incidents/{iid}?device_id={DEV}").status_code == 404
    assert b.post(f"/api/security/incidents/{iid}/status?device_id={DEV}", json={"status": "resolved"}, headers=H).status_code == 404
    assert a.get(f"/api/security/incidents/{iid}?device_id={DEV}").json()["status"] == "open"

    ev = a.get(f"/api/security/responses?device_id={DEV}").json()["evidence"]
    assert len(ev) == 1
    assert a.get(f"/api/security/evidence/{ev[0]['id']}?device_id={DEV}").json()["intact"] is True
    assert b.get(f"/api/security/evidence/{ev[0]['id']}?device_id={DEV}").status_code == 404
    assert b.get(f"/api/security/responses?device_id={DEV}").json()["evidence"] == []

    # policy: off by default; a device key cannot turn it on or propose anything
    assert a.get(f"/api/security/response/policy?device_id={DEV}").json()["allow_defender_scan"] is False
    assert a.post(f"/api/security/responses?device_id={DEV}", json={"action": "defender_scan"}, headers=H).status_code == 403
    assert dev_a.put(f"/api/security/response/policy?device_id={DEV}", json={"allow_defender_scan": True}, headers={"X-API-Key": ka, **H}).status_code in (401, 403)
    assert a.put(f"/api/security/response/policy?device_id={DEV}", json={"allow_defender_scan": True}, headers=H).json()["allow_defender_scan"] is True
    prop = a.post(f"/api/security/responses?device_id={DEV}", json={"action": "defender_scan", "incident_id": iid}, headers=H)
    assert prop.status_code == 200, prop.text
    rid = prop.json()["id"]
    assert dev_a.post(f"/api/security/responses/{rid}/decision?device_id={DEV}", json={"decision": "approve", "confirm": "defender_scan"},
                      headers={"X-API-Key": ka, **H}).status_code in (401, 403)
    assert b.post(f"/api/security/responses/{rid}/decision?device_id={DEV}", json={"decision": "approve", "confirm": "defender_scan"}, headers=H).status_code == 404

    # not approved: nothing to fetch. Approved: only A's device key gets it, and only once.
    assert dev_a.get(f"/api/security/agent/tasks?device_id={DEV}", headers={"X-API-Key": ka}).json()["tasks"] == []
    assert a.post(f"/api/security/responses/{rid}/decision?device_id={DEV}", json={"decision": "approve", "confirm": "defender_scan"}, headers=H).json()["status"] == "approved"
    assert dev_b.get(f"/api/security/agent/tasks?device_id={DEV}", headers={"X-API-Key": kb}).json()["tasks"] == []       # B's folder has no such task
    t = dev_a.get(f"/api/security/agent/tasks?device_id={DEV}", headers={"X-API-Key": ka}).json()["tasks"]
    assert [x["action"] for x in t] == ["defender_scan"]
    assert dev_a.get(f"/api/security/agent/tasks?device_id={DEV}", headers={"X-API-Key": ka}).json()["tasks"] == []
    assert dev_b.post(f"/api/security/agent/tasks/{rid}/result?device_id={DEV}", json={"ok": True, "outcome": "done", "count": 1}, headers={"X-API-Key": kb}).status_code in (403, 404)
    done = dev_a.post(f"/api/security/agent/tasks/{rid}/result?device_id={DEV}", json={"ok": True, "outcome": "done", "count": 1}, headers={"X-API-Key": ka})
    assert done.status_code == 200 and done.json()["status"] == "completed"
    assert dev_a.post(f"/api/security/agent/tasks/{rid}/result?device_id={DEV}", json={"ok": True, "outcome": "done", "count": 1}, headers={"X-API-Key": ka}).status_code == 409

    det = a.get(f"/api/security/incidents/{iid}?device_id={DEV}").json()
    assert [x["status"] for x in det["responses"]] == ["completed"] and {"response_proposed", "response_approved", "response_completed"} <= {h["event"] for h in det["history"]}
    assert b.get(f"/api/security/responses?device_id={DEV}").json()["responses"] == []


def test_deleting_my_data_removes_my_incidents_and_evidence_but_not_anyone_elses(world):
    a, ka = world("a@x.io")
    b, kb = world("b@x.io")
    for c, k in ((a, ka), (b, kb)):
        c.put("/api/security/consent", json={"device_id": DEV, "accepted": True, "version": security.NOTICE_VERSION}, headers=H)
        assert agent(c).post("/api/security/ingest", json={"device_id": DEV, **snap(files=burst())}, headers={"X-API-Key": k}).status_code == 200
    assert a.request("DELETE", f"/api/security/data?device_id={DEV}", headers=H).status_code == 200
    assert a.get(f"/api/security/incidents?device_id={DEV}&status=all").json()["incidents"] == []
    assert a.get(f"/api/security/responses?device_id={DEV}").json()["evidence"] == []
    assert len(b.get(f"/api/security/incidents?device_id={DEV}").json()["incidents"]) == 1
    assert len(b.get(f"/api/security/responses?device_id={DEV}").json()["evidence"]) == 1


def test_the_agent_routes_need_consent_and_a_device_key(world):
    a, ka = world("a@x.io")
    dev = agent(a)
    assert dev.get(f"/api/security/agent/tasks?device_id={DEV}").status_code in (401, 403)
    assert dev.get(f"/api/security/agent/tasks?device_id={DEV}", headers={"X-API-Key": "wrong"}).status_code in (401, 403)
    assert dev.get(f"/api/security/agent/tasks?device_id={DEV}", headers={"X-API-Key": ka}).json()["tasks"] == []     # no consent: nothing, not an error that leaks state
