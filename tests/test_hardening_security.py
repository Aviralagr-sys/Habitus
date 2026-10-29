"""
Hardening for the security surface: authentication on every route, ownership, hostile text in every field the sampler can send, and
what the server stores and returns. Every test here uses synthetic values only.
Run: PYTHONPATH=src:. python -m pytest tests/test_hardening_security.py
"""
from datetime import datetime, timedelta, timezone
import json
import re
import sqlite3

from fastapi.testclient import TestClient
import pytest

from telemetry import security
from telemetry.server import create_app
from tests.test_security_v2 import H, KEY, at, ev, iso, locker, net, p2, snap

DEV = "dev-a"
HOSTILE = [
    "<script>alert(1)</script>", "\"><img src=x onerror=alert(1)>", "'; DROP TABLE security_findings;--", "x" * 200,
    "../../etc/passwd", "C:\\Windows\\System32\\cmd.exe", "a/b", "name\x00", "name\nnext", "${jndi:ldap://x}", "{{7*7}}", "%s%s%s", "漢字.exe", "",
]


@pytest.fixture
def server(tmp_path):
    c = TestClient(create_app(tmp_path, KEY))
    peer = c.post("/api/admin/peers", json={"username": "u", "device_id": DEV}, headers=H).json()["device_key"]
    c.put("/api/security/consent", json={"device_id": DEV, "accepted": True, "version": security.NOTICE_VERSION}, headers=H)
    return c, {"x-api-key": peer}, tmp_path


def post(c, peer, s):
    return c.post("/api/security/ingest", json=dict(s, device_id=DEV), headers=peer)


# ----------------------------------------------------------------------- every route is authenticated

DEVICE_ROUTES = {("GET", "/api/security/consent"), ("POST", "/api/security/ingest"), ("GET", "/api/security/agent/tasks"), ("POST", "/api/security/agent/tasks/{rid}/result")}


def all_security_routes(app):
    """From the OpenAPI schema, so a route added later by any router is found without anyone remembering to list it."""
    out = []
    for path, methods in app.openapi()["paths"].items():
        if path.startswith("/api/security/"):
            out += [(m.upper(), path) for m in methods if m.upper() in ("GET", "POST", "PUT", "DELETE", "PATCH")]
    return sorted(out)


def test_no_security_route_answers_without_a_key_and_a_device_key_reaches_only_the_four_it_needs(server):
    c, peer, _ = server
    routes = all_security_routes(c.app)
    assert len(routes) >= 30, routes
    for method, path in routes:
        url = re.sub(r"\{[a-z_]+\}", "1", path) + f"?device_id={DEV}"
        no_key = c.request(method, url, json={} if method != "GET" else None)
        assert no_key.status_code in (401, 403), (method, path, no_key.status_code)
        bad = c.request(method, url, headers={"x-api-key": "wrong"}, json={} if method != "GET" else None)
        assert bad.status_code in (401, 403), (method, path, bad.status_code)
        with_device = c.request(method, url, headers=peer, json={} if method != "GET" else None)
        if (method, path) in DEVICE_ROUTES:
            assert with_device.status_code not in (401, 403) or path.endswith("/result"), (method, path, with_device.status_code)
        else:
            assert with_device.status_code in (401, 403), f"a device key must not reach {method} {path} (got {with_device.status_code})"


def test_the_device_key_is_bound_to_its_own_device(server):
    c, peer, _ = server
    other = dict(snap(), device_id="dev-other")
    assert c.post("/api/security/ingest", json=other, headers=peer).status_code in (401, 403)
    assert c.get("/api/security/agent/tasks?device_id=dev-other", headers=peer).status_code in (401, 403)
    assert c.get("/api/security/consent?device_id=dev-other", headers=peer).status_code in (401, 403)
    assert c.post("/api/security/agent/tasks/1/result?device_id=dev-other", json={"ok": True, "outcome": "done", "count": 1}, headers=peer).status_code in (401, 403)


def test_responses_of_one_device_are_invisible_and_unusable_from_another(server):
    c, peer, _ = server
    c.put("/api/security/consent", json={"device_id": "dev-b", "accepted": True, "version": security.NOTICE_VERSION}, headers=H)
    c.put(f"/api/security/response/policy?device_id={DEV}", json={"allow_defender_scan": True}, headers=H)
    rid = c.post(f"/api/security/responses?device_id={DEV}", json={"action": "defender_scan"}, headers=H).json()["id"]
    assert c.post(f"/api/security/responses/{rid}/decision?device_id=dev-b", json={"decision": "approve", "confirm": "defender_scan"}, headers=H).status_code == 404
    assert c.get("/api/security/responses?device_id=dev-b", headers=H).json()["responses"] == []
    assert c.get(f"/api/security/incidents/{rid}?device_id=dev-b", headers=H).status_code == 404


# ----------------------------------------------------------------------- hostile text in every sender-controlled field

@pytest.mark.parametrize("bad", [h for h in HOSTILE])
def test_hostile_program_names_are_refused_in_every_field_that_carries_one(server, bad):
    c, peer, tmp = server
    base = snap(posture2=p2(), net=net())
    variants = [
        dict(listeners=[{"port": 80, "exposed": True, "proc": bad, "loc": "temp", "sig": "unsigned"}]),
        dict(chains=[{"parent": bad, "child": "cmd.exe"}]), dict(chains=[{"parent": "winword.exe", "child": bad}]),
        dict(persistence=[{"kind": "run_key", "name": bad, "exe": "a.exe", "loc": "temp", "sig": "unsigned"}]),
        dict(persistence=[{"kind": "run_key", "name": "ok", "exe": bad, "loc": "temp", "sig": "unsigned"}]),
        dict(beacons=[{"proc": bad, "dest": "93.184.216.34", "port": 80, "n": 5, "interval_s": 60.0, "jitter": 0.1, "loc": "temp", "sig": "unsigned"}]),
        dict(files=[dict(start=iso(at(0)), secs=10, created=1, modified=0, deleted=0, renamed=0, dirs=1, writers=[{"proc": bad, "mb": 1.0, "loc": "temp", "sig": "unsigned"}])]),
        dict(net=net(top=[{"proc": bad, "n": 1, "hosts": 1}])),
        dict(net=net(outbound=[{"proc": bad, "dest": "93.184.216.34", "port": 80, "n": 1, "loc": "temp", "sig": "unsigned"}])),
        dict(defender_events=[{"id": 1116, "age_min": 5, "threat": bad}]),
    ]
    for v in variants:
        r = post(c, peer, dict(base, **v))
        if bad == "":
            continue          # an empty name is rejected by length elsewhere; the point is that nothing hostile is ever stored
        # the one text field that is allowed to carry a name is Defender's threat name, which is length-limited and stripped; programs are not
        if r.status_code == 200:
            stored = json.dumps(store_dump(tmp))
            assert bad not in stored or v.keys() == {"defender_events"}, (list(v)[0], bad)
        else:
            assert r.status_code in (422, 429), (list(v)[0], r.status_code)


def store_dump(tmp):
    out = []
    with sqlite3.connect(tmp / "telemetry_context.db") as cx:
        for (name,) in cx.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall():
            if name.startswith("sqlite_"):
                continue
            out += [list(map(str, r)) for r in cx.execute(f"SELECT * FROM {name}")]
    return out


def test_event_messages_have_no_field_to_carry_text(server):
    c, peer, tmp = server
    msg = "<img src=x onerror=alert(1)> Administrator cleared the log"
    for body in (dict(snap(), events=[{"type": "audit_cleared", "n": 1, "age_min": 1, "message": msg}]),
                 dict(snap(), events=[{"type": msg, "n": 1, "age_min": 1}]),
                 dict(snap(), events=[{"type": "audit_cleared", "n": 1, "age_min": 1, "user": "bob"}]),
                 dict(snap(), eventsrc=[{"id": "security_log", "status": msg}])):
        assert post(c, peer, body).status_code == 422
    assert msg not in json.dumps(store_dump(tmp))


def test_unknown_or_extra_fields_anywhere_in_a_snapshot_are_refused(server):
    c, peer, _ = server
    for extra in ({"command_line": "calc.exe"}, {"hostname": "BOB-PC"}, {"files": [dict(start=iso(at(0)), secs=10, created=1, modified=0, deleted=0, renamed=0, dirs=1, path="C:\\x")]},
                  {"net": net(ssid="HomeWifi")}, {"posture2": p2(os_user="bob")}, {"accounts": {"admins_n": 1, "admins_fp": "0" * 16, "names": ["bob"]}}):
        assert post(c, peer, dict(snap(), **extra)).status_code == 422, extra


def test_free_text_from_the_dashboard_user_is_capped_stripped_and_returned_as_json_only(server):
    c, peer, tmp = server
    r = post(c, peer, snap(files=[dict(start=iso(datetime.now(timezone.utc) - timedelta(seconds=60 - 10 * i)), secs=10, created=20, modified=100, deleted=0, renamed=120, dirs=12,
                                       exts=[{"ext": "locked", "n": 120}], double_ext=120, note_like=0) for i in range(6)], posture2=p2()))
    assert r.status_code == 200, r.text
    iid = c.get(f"/api/security/incidents?device_id={DEV}", headers=H).json()["incidents"][0]["id"]
    note = "<img src=x onerror=alert(1)>\x00\x07 ok"
    out = c.post(f"/api/security/incidents/{iid}/status?device_id={DEV}", json={"status": "investigating", "note": note}, headers=H)
    assert out.status_code == 200
    assert out.headers["content-type"].startswith("application/json") and out.headers.get("x-content-type-options") == "nosniff"
    saved = [h for h in out.json()["history"] if h["event"] == "status:investigating"][0]["note"]
    assert "\x00" not in saved and "\x07" not in saved and saved.endswith("ok")           # control characters stripped; markup is kept as plain text (the page escapes it)
    for too_long in ("x" * 301, "x" * 100000):
        assert c.post(f"/api/security/incidents/{iid}/status?device_id={DEV}", json={"status": "open", "note": too_long}, headers=H).status_code in (413, 422)


def test_sql_metacharacters_in_query_parameters_are_inert(server):
    c, _, _ = server
    for bad in ("x' OR '1'='1", "1; DROP TABLE security_findings", "dev-a' --", "dev-a%00"):
        for route in ("summary", "posture", "ransomware", "events", "network", "processes", "agent-health", "incidents", "responses", "findings"):
            r = c.get(f"/api/security/{route}", params={"device_id": bad}, headers=H)
            assert r.status_code == 422, (route, bad, r.status_code)
    for status in ("all' OR 1=1--", "x", "open;--"):
        assert c.get(f"/api/security/incidents?device_id={DEV}&status={status}", headers=H).status_code == 422
        assert c.get(f"/api/security/findings?device_id={DEV}&status={status}", headers=H).status_code in (200, 422)
    assert c.get("/api/security/incidents/1' OR '1'='1?device_id=dev-a", headers=H).status_code in (404, 422)
    assert c.get("/api/security/evidence/abc?device_id=dev-a", headers=H).status_code == 422


# ----------------------------------------------------------------------- limits

def test_oversized_and_too_frequent_requests_are_refused(server):
    c, peer, _ = server
    assert post(c, peer, snap()).status_code == 200
    assert post(c, peer, snap()).status_code == 429                                    # faster than once per few seconds
    big = dict(snap(), device_id=DEV, files=[dict(start=iso(at(0)), secs=10, created=1, modified=0, deleted=0, renamed=0, dirs=1)] * 5000)
    assert c.post("/api/security/ingest", json=big, headers=peer).status_code in (413, 422)


def test_the_response_queue_and_dispatch_limits_hold_over_http(server):
    c, _, _ = server
    c.put(f"/api/security/response/policy?device_id={DEV}", json={"allow_defender_scan": True}, headers=H)
    codes = [c.post(f"/api/security/responses?device_id={DEV}", json={"action": "defender_scan"}, headers=H).status_code for _ in range(5)]
    assert codes[:3] == [200, 200, 200] and set(codes[3:]) == {429}


def test_the_agent_cannot_report_results_for_actions_it_was_never_given(server):
    c, peer, _ = server
    c.put(f"/api/security/response/policy?device_id={DEV}", json={"allow_defender_scan": True}, headers=H)
    rid = c.post(f"/api/security/responses?device_id={DEV}", json={"action": "defender_scan"}, headers=H).json()["id"]
    r = c.post(f"/api/security/agent/tasks/{rid}/result?device_id={DEV}", json={"ok": True, "outcome": "done", "count": 1}, headers=peer)
    assert r.status_code == 409                                                       # proposed, never approved or handed out
    assert c.get(f"/api/security/responses?device_id={DEV}", headers=H).json()["responses"][0]["status"] == "proposed"


def test_responses_never_accept_commands_paths_or_unknown_actions_over_http(server):
    c, _, _ = server
    c.put(f"/api/security/response/policy?device_id={DEV}", json={"allow_defender_scan": True, "allow_terminate_process": True}, headers=H)
    bad = [{"action": "run_script", "script": "calc"}, {"action": "defender_scan", "command": "calc.exe"}, {"action": "terminate_process", "target": {"proc": "a.exe", "loc": "temp", "sig": "unsigned", "path": "C:\\a.exe"}},
           {"action": "terminate_process", "target": {"proc": "a.exe; calc", "loc": "temp", "sig": "unsigned"}}, {"action": "terminate_process", "target": {"proc": "lsass.exe", "loc": "temp", "sig": "unsigned"}},
           {"action": "terminate_process", "target": {"proc": "tool.exe", "loc": "program_files", "sig": "signed"}}, {"action": "terminate_process"}]
    for b in bad:
        assert c.post(f"/api/security/responses?device_id={DEV}", json=b, headers=H).status_code in (409, 422), b
    assert c.get(f"/api/security/responses?device_id={DEV}", headers=H).json()["responses"] == []


def test_the_vercel_static_site_sends_the_same_security_headers_as_the_gateway():
    import json
    from pathlib import Path
    from telemetry import gateway
    cfg = json.loads((Path(__file__).resolve().parent.parent / "vercel.json").read_text(encoding="utf-8"))
    sent = {h["key"].lower(): h["value"] for rule in cfg["headers"] if rule["source"] == "/(.*)" for h in rule["headers"]}
    assert sent["content-security-policy"] == gateway.CSP.decode()
    for k, v in gateway.SECURITY_HEADERS:
        assert sent[k.decode()] == v.decode(), k
    assert "max-age" in sent["strict-transport-security"]
    assert cfg["rewrites"][0]["source"] == "/api/:path*"          # deploy/set_backend.py and preflight.py rely on this shape
