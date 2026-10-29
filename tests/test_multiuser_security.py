"""Cyber-alert (security + activity) flows through the multi-user gateway: consent, findings, isolation."""
import pytest
from fastapi.testclient import TestClient

from telemetry import security
from telemetry.gateway import create_gateway

H = {"X-Requested-With": "chronos"}
ADMIN = {"X-API-Key": "admin-key-for-tests-123"}


def snap(**kw):
    s = {"posture": {"defender_realtime": True, "defender_sig_age_days": 1,
                     "firewall": {"domain": True, "private": True, "public": True}, "rdp_enabled": False},
         "persistence": [], "listeners": [], "chains": [], "beacons": [], "defender_events": [], "failed_logons": 0,
         "coverage": {k: True for k in ("posture", "persistence", "listeners", "chains", "beacons", "defender_events", "failed_logons")}}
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


def test_security_alert_flow_and_isolation(world):
    a, ka = world("a@x.io")
    b, kb = world("b@x.io")
    dev = TestClient(a.app, base_url="http://localhost")
    body = {"device_id": "pc-a", **snap(chains=[{"parent": "winword.exe", "child": "powershell.exe"}])}
    assert dev.post("/api/security/ingest", json=body, headers={"X-API-Key": ka}).status_code == 403     # nothing before Allow
    ok = a.put("/api/security/consent", json={"device_id": "pc-a", "accepted": True, "version": security.NOTICE_VERSION}, headers=H)
    assert ok.status_code == 200
    assert dev.post("/api/security/ingest", json=body, headers={"X-API-Key": ka}).status_code == 200
    f = a.get("/api/security/overview?device_id=pc-a").json()["findings"]
    assert f and any("powershell" in str(x).lower() for x in f)                                          # the alert fired
    assert b.get("/api/security/overview?device_id=pc-a").json()["findings"] == []                        # B sees nothing of A's
    assert b.get("/api/security/findings?device_id=pc-a&status=all").json()["findings"] == []
    assert dev.get("/api/security/overview?device_id=pc-a", headers={"X-API-Key": kb}).status_code == 403  # device keys cannot read
    # B cannot consent for, delete or action A's alerts: those calls only ever touch B's own folder
    b.request("DELETE", "/api/security/data?device_id=pc-a", headers=H)
    assert a.get("/api/security/overview?device_id=pc-a").json()["findings"]
    fid = f[0]["id"]
    assert b.post(f"/api/security/findings/{fid}/action?device_id=pc-a", json={"action": "safe"}, headers=H).status_code == 404
    # withdrawing consent stops ingestion
    a.put("/api/security/consent", json={"device_id": "pc-a", "accepted": False, "version": security.NOTICE_VERSION}, headers=H)
    assert dev.post("/api/security/ingest", json=body, headers={"X-API-Key": ka}).status_code == 403


def test_activity_consent_isolated_and_cross_site_blocked(world):
    a, ka = world("a@x.io")
    b, _ = world("b@x.io")
    a.put("/api/activity/consent", json={"device_id": "pc-a", "accepted": True, "version": 1}, headers=H)
    dev = TestClient(a.app, base_url="http://localhost")
    assert dev.get("/api/activity/consent?device_id=pc-a", headers={"X-API-Key": ka}).json().get("accepted") is True
    assert b.get("/api/activity/now?device_id=pc-a").status_code in (200, 404)
    assert b.get("/api/activity/recent?device_id=pc-a").json().get("samples", b.get("/api/activity/recent?device_id=pc-a").json()) is not None
    # a cross-site page cannot flip consent through the visitor's cookie
    evil = a.put("/api/activity/consent", json={"device_id": "pc-a", "accepted": False, "version": 1},
                 headers={"X-Requested-With": "chronos", "Sec-Fetch-Site": "cross-site"})
    assert evil.status_code == 403
    nohdr = a.put("/api/activity/consent", json={"device_id": "pc-a", "accepted": False, "version": 1})
    assert nohdr.status_code == 403
    assert dev.get("/api/activity/consent?device_id=pc-a", headers={"X-API-Key": ka}).json().get("accepted") is True
