"""
Read models behind the Security page's views: every view says whether it is looking at nothing, old data, or current data, and a
reading that failed is never turned into a zero or a green tick. Plus the HTTP routes that serve them.
Run: PYTHONPATH=src:. python -m pytest tests/test_security_views.py
"""
from datetime import datetime, timedelta, timezone
import json

from fastapi.testclient import TestClient
import pytest

from telemetry import security, security_store as store, security_views as v
from telemetry.server import create_app
from tests.test_security_v2 import H, KEY, NOW, at, ev, iso, locker, net, p2, snap, win

DEV = "dev-a"


@pytest.fixture
def db(tmp_path):
    p = tmp_path / "telemetry_context.db"
    store.set_consent(p, DEV, True, now=NOW)
    return p


def put(db, s, t=0):
    return store.ingest(db, DEV, s, now=at(t))


def FULL(**kw):
    base = dict(posture2=p2(), net=net(), usb={"devices": []}, accounts={"admins_n": 1, "admins_fp": "0" * 16},
                eventsrc=[{"id": "system_log", "status": "available"}, {"id": "security_log", "status": "needs_admin"}])
    base.update(kw)
    return snap(**base)

ALL = [lambda db, n: v.summary(db, DEV, n), lambda db, n: v.coverage_live(db, DEV, n), lambda db, n: v.posture_view(db, DEV, n),
       lambda db, n: v.ransomware_view(db, DEV, n), lambda db, n: v.events_view(db, DEV, n), lambda db, n: v.network_view(db, DEV, n),
       lambda db, n: v.processes_view(db, DEV, n), lambda db, n: v.agent_view(db, DEV, n)]


# ----------------------------------------------------------------------- the four states

def test_without_consent_every_view_says_off_and_shows_no_score_or_green(tmp_path):
    db = tmp_path / "c.db"
    for f in ALL:
        out = f(db, NOW)
        assert out["state"] == "no_consent" and "off" in out["message"].lower() and out["last_seen"] is None
    s = v.summary(db, DEV, NOW)
    assert s["score"] is None and s["level"] is None
    assert v.posture_view(db, DEV, NOW)["checks"] == []


def test_a_changed_notice_asks_for_a_new_allow_rather_than_pretending_nothing_happened(tmp_path):
    db = tmp_path / "c.db"
    with __import__("sqlite3").connect(db) as cx:      # a consent given under notice version 1
        store.connect(db).close()
    store.set_consent(db, DEV, True, now=NOW)
    with __import__("sqlite3").connect(db) as cx:
        cx.execute("UPDATE security_consent SET version=1")
    out = v.agent_view(db, DEV, NOW)
    assert out["state"] == "no_consent" and "notice changed" in out["message"]


def test_consent_without_a_report_is_no_data_not_all_clear(db):
    for f in ALL:
        out = f(db, at(5))
        assert out["state"] == "no_data" and "Waiting" in out["message"]
    cl = v.coverage_live(db, DEV, at(5))
    assert not any(r["active"] for r in cl["rules"].values())
    assert v.posture_view(db, DEV, at(5))["checks"] == []
    assert v.ransomware_view(db, DEV, at(5))["watcher"]["status"] == "not_watching"


def test_old_data_is_labelled_stale_and_active_coverage_carries_the_warning(db):
    put(db, FULL(), 10)
    late = at(10) + timedelta(seconds=store.STALE_S + 120)
    for f in ALL:
        assert f(db, late)["state"] == "stale"
    out = v.coverage_live(db, DEV, late)
    assert out["rules"]["file_burst"]["active"] is True and "last reported" in out["rules"]["file_burst"]["reason"]
    assert v.ransomware_view(db, DEV, late)["watcher"]["status"] == "stale"
    assert all(c["status"] == "stale" for c in v.agent_view(db, DEV, late)["collectors"] if c["id"] in ("files", "net"))
    fresh = v.agent_view(db, DEV, at(20))
    assert fresh["state"] == "ok" and fresh["agent"]["reporting"] is True


# ----------------------------------------------------------------------- per view

def test_summary_combines_findings_incidents_posture_and_gaps(db):
    s = FULL(files=locker(), events=[ev("audit_cleared")])
    s["coverage"]["failed_logons"] = False
    put(db, s, 70)
    out = v.summary(db, DEV, at(80))
    assert out["state"] == "ok" and out["score"] < 100 and out["incidents"]["open"] == 1 and out["incidents"]["by_severity"].get("critical") == 1
    assert out["ransomware"]["state"] == "ok" and out["posture"]["total"] > 0
    assert [g["id"] for g in out["coverage_gaps"]] == ["failed_logons"] and "administrator" in out["coverage_gaps"][0]["why"]
    json.dumps(out)


def test_posture_view_groups_checks_and_never_reports_an_unreadable_one_as_healthy(db):
    put(db, FULL(posture2=p2(bitlocker=None, tpm_present=None, uac_enabled=False)), 30)
    out = v.posture_view(db, DEV, at(40))
    st = {c["id"]: c["status"] for c in out["checks"]}
    assert st["uac"] == "failed" and st["bitlocker"] in ("unknown", "needs_admin") and st["tpm"] in ("unknown", "needs_admin")
    assert sum(out["counts"].values()) == len(out["checks"]) and out["statuses"] == list(v.posture.STATUSES)
    assert {g["name"] for g in out["groups"]} and all(c["why"] for c in out["checks"])


def test_ransomware_view_shows_counts_the_level_and_how_to_read_it(db):
    put(db, FULL(files=locker()), 70)
    out = v.ransomware_view(db, DEV, at(75))
    assert out["watcher"]["status"] == "watching" and len(out["series"]) == 6 and out["series"][0]["renamed"] == 120
    assert out["current"]["level"] in ("high", "medium") and out["current"]["signals"]
    assert out["findings"][0]["severity"] == "critical" and out["thresholds"]["levels"] and out["limits"]
    assert any("not" in l or "cannot" in l for l in out["limits"])


def test_a_stopped_folder_watcher_is_reported_as_off_never_as_quiet(db):
    s = FULL()
    s["coverage"]["files"] = False
    put(db, s, 30)
    out = v.ransomware_view(db, DEV, at(40))
    assert out["watcher"]["status"] == "watcher_off" and out["series"] == [] and out["current"] is None
    old = FULL()
    old.pop("agent")
    old["coverage"]["files"] = False
    put(db, old, 60)
    assert v.ransomware_view(db, DEV, at(70))["watcher"]["status"] == "not_reporting"


def test_events_view_lists_readable_and_unreadable_sources_and_what_happened(db):
    put(db, FULL(events=[ev("audit_cleared", age=3), ev("service_installed", 2, age=10)]), 30)
    out = v.events_view(db, DEV, at(40))
    assert out["reading"] == "partial" and out["sources_readable"] == 1 and out["sources_total"] == len(v.winevents.LOG_NAMES)
    st = {s["id"]: s["status"] for s in out["sources"]}
    assert st["system_log"] == "available" and st["security_log"] == "needs_admin" and set(st.values()) == {"available", "needs_admin", "not_reported"}   # a log nobody reported on is said so
    assert {e["type"] for e in out["events"]} == {"audit_cleared", "service_installed"} and out["events"][0]["time"].endswith("Z")
    assert out["events"][0]["title"] and out["events"][0]["severity"] and "never read" in out["note"]
    assert out["totals"]["service_installed"] == 2


def test_no_readable_event_log_is_reading_none(db):
    put(db, FULL(eventsrc=[{"id": "system_log", "status": "disabled"}, {"id": "security_log", "status": "needs_admin"}]), 30)
    assert v.events_view(db, DEV, at(40))["reading"] == "none"


def test_network_view_reports_settings_only_when_they_were_read(db):
    put(db, FULL(net=net(proxy="local"), listeners=[{"proc": "svc.exe", "port": 8080, "exposed": True, "loc": "temp", "sig": "unsigned"}]), 30)
    out = v.network_view(db, DEV, at(40))
    assert out["settings_status"] == "ok" and out["settings"]["proxy"] == "local" and out["gateway_fingerprint"] == "a" * 8
    assert out["listeners"][0]["proc"] == "svc.exe" and any("Only this laptop" in l for l in out["limits"])
    s = FULL()
    s["coverage"]["net"] = False
    s["coverage"]["listeners"] = False
    put(db, s, 60)
    out = v.network_view(db, DEV, at(70))
    assert out["settings"] is None and out["settings_status"] == "not_read" and out["connections"] is None and out["listeners"] is None


def test_process_view_lists_only_security_relevant_programs_with_their_flags(db):
    put(db, FULL(listeners=[{"proc": "svc.exe", "port": 9000, "exposed": True, "loc": "temp", "sig": "unsigned"}],
                 chains=[{"parent": "winword.exe", "child": "cmd.exe"}], files=locker()), 70)
    out = v.processes_view(db, DEV, at(75))
    names = {p["proc"]: p for p in out["processes"]}
    assert {"svc.exe", "winword.exe", "cmd.exe"} <= set(names) and "listening" in names["svc.exe"]["seen_as"] and names["svc.exe"]["ports"] == [9000]
    assert "started cmd.exe" in names["winword.exe"]["seen_as"]
    assert names["svc.exe"]["flags"] and names["svc.exe"]["risk"] in security.RANK
    assert out["processes"][0]["risk"] is not None                           # flagged programs come first
    assert "never collected" in out["note"]


def test_agent_view_lists_each_collector_with_an_honest_status(db):
    s = FULL()
    s["coverage"].update(events=False, failed_logons=False, usb=False)
    s["agent"]["is_admin"] = False
    put(db, s, 30)
    out = v.agent_view(db, DEV, at(40))
    st = {c["id"]: c["status"] for c in out["collectors"]}
    assert st["posture"] == "reading" and st["events"] == "needs_admin" and st["failed_logons"] == "needs_admin" and st["usb"] == "not_reading"
    assert out["agent"]["is_admin"] is False and out["agent"]["notice_version"] == out["agent"]["current_notice_version"]
    assert {g["id"] for g in out["gaps"]} == {"events", "failed_logons", "usb"}


def test_an_old_sampler_is_called_out_instead_of_looking_healthy(db):
    old = snap()
    old.pop("agent")
    for k in v.COLLECTORS and ("files", "events", "posture2", "net", "usb", "accounts"):
        old["coverage"][k] = False
    put(db, old, 30)
    st = {c["id"]: c["status"] for c in v.agent_view(db, DEV, at(40))["collectors"]}
    assert st["files"] == st["events"] == st["net"] == "not_reported" and st["posture"] == "reading"


def test_coverage_live_marks_a_rule_inactive_when_its_collector_did_not_read(db):
    s = FULL()
    s["coverage"]["net"] = False
    put(db, s, 30)
    r = v.coverage_live(db, DEV, at(40))["rules"]
    assert r["proxy_changed"]["active"] is False and "did not report" in r["proxy_changed"]["reason"] and r["file_burst"]["active"] is True
    assert set(r) == set(v.RULE_NEEDS)


def test_every_rule_the_server_can_raise_is_in_the_live_coverage_table():
    assert set(security.RULES) <= set(v.RULE_NEEDS) | {"unknown"}, set(security.RULES) - set(v.RULE_NEEDS)


def test_anomalies_view_works_without_a_telemetry_database(db, tmp_path):
    out = v.anomalies_view(db, None, DEV, NOW)
    assert out["baselines"] is None and "not available" in out["note"] and out["events"] == [] and len(out["how"]) >= 3
    out = v.anomalies_view(db, tmp_path / "missing.db", DEV, NOW)
    assert out["baselines"] is None and out["note"]


def test_config_view_is_serialisable_and_mirrors_the_code():
    c = v.config_view()
    json.dumps(c)
    assert c["editable"] is False and c["learning"]["minutes"] == security.LEARN_S // 60
    assert {e["type"] for e in c["events"]} == set(v.winevents.SEVERITY) and c["spikes"] and c["ransomware"]["levels"] and c["incidents"]["lead_rule"]


# ----------------------------------------------------------------------- HTTP

@pytest.fixture
def server(tmp_path):
    c = TestClient(create_app(tmp_path, KEY))
    peer = c.post("/api/admin/peers", json={"username": "u", "device_id": DEV}, headers=H).json()["device_key"]
    c.put("/api/security/consent", json={"device_id": DEV, "accepted": True, "version": security.NOTICE_VERSION}, headers=H)
    return c, {"x-api-key": peer}


VIEW_ROUTES = ["summary", "coverage/live", "posture", "ransomware", "events", "network", "processes", "agent-health", "anomalies", "incidents",
               "responses", "response/policy"]


def test_every_view_route_answers_for_an_admin_and_refuses_anyone_else(server):
    c, peer = server
    for r in VIEW_ROUTES:
        url = f"/api/security/{r}?device_id={DEV}"
        assert c.get(url).status_code in (401, 403), r                                  # no key
        assert c.get(url, headers=peer).status_code in (401, 403), r                    # the sampler's own key is for sending, not reading
        out = c.get(url, headers=H)
        assert out.status_code == 200, (r, out.text)
    assert c.get("/api/security/config", headers=H).status_code == 200


def test_bad_device_ids_are_rejected_before_any_query(server):
    c, _ = server
    for bad in ("../x", "a b", "a;b", "x" * 200, "dev'--"):
        assert c.get("/api/security/posture", params={"device_id": bad}, headers=H).status_code == 422, bad


def test_a_failed_server_never_looks_like_an_all_clear(server):
    c, _ = server
    out = c.get(f"/api/security/posture?device_id={DEV}", headers=H).json()
    assert out["state"] == "no_data" and out["checks"] == [] and out["counts"] == {}
    out = c.get(f"/api/security/summary?device_id={DEV}", headers=H).json()
    assert out["state"] == "no_data"


def fresh_burst():
    t0 = datetime.now(timezone.utc) - timedelta(seconds=80)
    return [dict(start=iso(t0 + timedelta(seconds=10 * i)), secs=10, created=20, modified=100, deleted=0, renamed=120, dirs=12, exts=[{"ext": "locked", "n": 120}],
                 double_ext=120, note_like=2 if i == 2 else 0) for i in range(6)]


def test_incident_routes_drive_status_and_manual_steps(server):
    c, peer = server
    body = dict(snap(files=fresh_burst(), posture2=p2(), eventsrc=[]), device_id=DEV)
    r = c.post("/api/security/ingest", json=body, headers=peer)
    assert r.status_code == 200, r.text
    inc = c.get(f"/api/security/incidents?device_id={DEV}", headers=H).json()
    assert inc["state"] == "ok" and len(inc["incidents"]) == 1
    iid = inc["incidents"][0]["id"]
    d = c.get(f"/api/security/incidents/{iid}?device_id={DEV}", headers=H).json()
    assert d["severity"] == "critical" and d["confidence"] and d["timeline"] and d["manual_steps"] and d["responses"] == []
    assert c.post(f"/api/security/incidents/{iid}/status?device_id={DEV}", json={"status": "investigating"}, headers=peer).status_code in (401, 403)
    assert c.post(f"/api/security/incidents/{iid}/status?device_id={DEV}", json={"status": "investigating"}, headers=H).json()["status"] == "investigating"
    assert c.post(f"/api/security/incidents/{iid}/status?device_id={DEV}", json={"status": "deleted"}, headers=H).status_code == 422
    done = c.post(f"/api/security/incidents/{iid}/manual?device_id={DEV}", json={"step": 0, "done": True}, headers=H).json()
    assert done["manual_steps"][0]["done"] is True
    assert c.post(f"/api/security/incidents/{iid}/manual?device_id={DEV}", json={"step": 99, "done": True}, headers=H).status_code in (409, 422)
    assert c.get(f"/api/security/incidents/99999?device_id={DEV}", headers=H).status_code == 404
    assert c.get(f"/api/security/incidents/{iid}?device_id=dev-other", headers=H).status_code == 404       # an id is only valid for its own device
    ev_id = c.get(f"/api/security/responses?device_id={DEV}", headers=H).json()["evidence"][0]["id"]
    assert c.get(f"/api/security/evidence/{ev_id}?device_id={DEV}", headers=H).json()["intact"] is True
    assert c.get(f"/api/security/evidence/{ev_id}?device_id=dev-other", headers=H).status_code == 404
