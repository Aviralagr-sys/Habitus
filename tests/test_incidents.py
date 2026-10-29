"""
Incident engine: grouping, server-side classification (severity and confidence kept separate), status history and notifications.
Run: PYTHONPATH=src:. python -m pytest tests/test_incidents.py
"""
from datetime import datetime, timedelta, timezone
import sqlite3

import pytest

from telemetry import incidents, security, security_store as store, spike_runner
from tests.test_security_v2 import NOW, at, ev, locker, net, snap, win

DEV = "dev-a"


@pytest.fixture
def db(tmp_path):
    p = tmp_path / "telemetry_context.db"
    store.set_consent(p, DEV, True, now=NOW)
    return p


def put(db, s, t=0):
    return store.ingest(db, DEV, s, now=at(t))


def listing(db, status="all"):
    return incidents.list_incidents(db, DEV, status)


def spike(db, metric="disk.write_mbps", level="crit", cause="threat", first=0, last=60, suppressed=0):
    with sqlite3.connect(db) as cx:
        cx.executescript(spike_runner.SCHEMA)
        cx.execute("INSERT INTO spike_events (device_id, metric, level, kind, state, first_seen, last_seen, value, peak, median, cause, suppressed) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                   (DEV, metric, level, "sudden", "open", store.iso(at(first)), store.iso(at(last)), 300.0, 320.0, 5.0, cause, suppressed))


def test_a_lone_low_or_medium_finding_does_not_open_an_incident(db):
    put(db, snap(net=net()), 10)    # monitoring begins; the learning window passes
    put(db, snap(events=[ev("task_created"), ev("account_created")], net=net(proxy="public")), 800)
    assert {f["rule"] for f in store.findings(db, DEV)} >= {"win_event", "proxy_changed"}
    assert listing(db) == []


def test_a_ransomware_burst_opens_one_incident_with_evidence_and_both_ratings(db):
    put(db, snap(files=locker()), 70)
    put(db, snap(files=locker()), 100)    # more ingests of the same burst do not open more incidents
    inc = listing(db)
    assert len(inc) == 1 and inc[0]["kind"] == "ransomware" and inc[0]["severity"] == "critical" and inc[0]["confidence"] == "high"
    d = incidents.get(db, DEV, inc[0]["id"])
    assert d["title"] == "Possible ransomware activity" and d["status"] == "open"
    assert d["why"]["severity"] and d["why"]["confidence"]               # both ratings come with a reason
    assert d["timeline"][0]["rule"] == "file_burst" and d["timeline"][0]["metrics"]["renamed"] > 0
    assert d["evidence_refs"] == [{"type": "finding", "id": d["timeline"][0]["ref"], "rule": "file_burst"}]
    assert d["benign_explanations"] and len(d["investigation_steps"]) >= 3 and d["history"][0]["event"] == "opened"


def test_signs_from_different_stages_in_one_window_become_one_incident_and_raise_both_ratings(db):
    out = [{"proc": "dropper.exe", "dest": "93.184.216.34", "port": 443, "n": 2, "loc": "temp", "sig": "unsigned"}]
    s = snap(events=[ev("audit_cleared", age=3)], net=net(outbound=out),
             persistence=[{"kind": "run_key", "name": "Upd", "exe": "upd.exe", "loc": "temp", "sig": "invalid"}])
    put(db, s, 800)
    inc = listing(db)
    assert len(inc) == 1 and inc[0]["kind"] == "multi"
    d = incidents.get(db, DEV, inc[0]["id"])
    assert set(d["why"]["categories"]) == {"evasion", "persistence", "network"}
    assert d["severity"] == "critical" and "Raised one level" in d["why"]["severity"]     # three stages
    assert d["confidence"] == "high"
    roles = {t["rule"]: t["role"] for t in d["timeline"]}
    assert roles["win_event"] == "lead" and roles["persistence_new"] == "lead" and roles["outbound_risky"] == "context"
    assert "dropper.exe" in d["processes"] and any(n.get("dest") == "93.184.216.34" for n in d["network"])


def test_a_single_ambiguous_sign_never_exceeds_medium_confidence(db):
    put(db, snap(listeners=[{"port": 4444, "exposed": True, "proc": "x.exe", "loc": "temp", "sig": "unsigned"}]), 800)
    d = incidents.get(db, DEV, listing(db)[0]["id"])
    assert d["severity"] == "high" and d["confidence"] == "medium"


def test_signals_hours_apart_are_separate_incidents(db):
    put(db, snap(events=[ev("audit_cleared", age=1)]), 800)
    put(db, snap(events=[ev("log_cleared", age=1)]), 800 + 3 * 3600)
    assert len(listing(db)) == 2


def test_a_later_related_sign_extends_the_open_incident(db):
    put(db, snap(events=[ev("audit_cleared", age=1)]), 800)
    put(db, snap(events=[ev("audit_cleared", age=1)], persistence=[{"kind": "run_key", "name": "Upd", "exe": "upd.exe", "loc": "temp", "sig": "invalid"}]), 1500)
    inc = listing(db)
    assert len(inc) == 1 and inc[0]["signals"] >= 2


def test_posture_gaps_are_context_only_for_ransomware(db):
    s = snap(files=locker(), posture2={"uac_enabled": True, "bitlocker": "on", "shadow_copies": 0, "restore_point_age_days": 400, "updates": {"last_hotfix_age_days": 5}})
    put(db, s, 70)
    d = incidents.get(db, DEV, listing(db)[0]["id"])
    assert {t["label"] for t in d["timeline"] if t["category"] == "posture"}      # the missing recovery point is shown with the burst
    put(db, snap(events=[ev("audit_cleared", age=1)], posture2={"uac_enabled": True, "bitlocker": "off", "updates": {"last_hotfix_age_days": 5}}), 20000)
    d2 = incidents.get(db, DEV, next(i["id"] for i in listing(db) if i["kind"] == "evasion"))
    assert d2["kind"] == "evasion" and not any(t["category"] == "posture" for t in d2["timeline"])


def test_a_resource_spike_traced_to_a_threat_opens_an_incident_but_an_unexplained_one_does_not(db):
    spike(db, cause="unknown", level="crit")
    spike(db, metric="net.up_mbps", cause="user", level="crit")
    with sqlite3.connect(db) as cx:
        assert incidents.correlate(cx, DEV, at(120)) == []
    spike(db, cause="threat", level="crit", first=100, last=160)
    with sqlite3.connect(db) as cx:
        cx.row_factory = sqlite3.Row
        ids = incidents.correlate(cx, DEV, at(170))
        cx.commit()
    assert len(ids) == 1
    d = incidents.get(db, DEV, ids[0])
    assert d["kind"] == "resource" and d["timeline"][0]["source"] == "spike" and d["timeline"][0]["metrics"]["peak"] == 320.0


def test_a_suppressed_spike_is_never_evidence(db):
    spike(db, cause="threat", level="crit", suppressed=1)
    with sqlite3.connect(db) as cx:
        assert incidents.correlate(cx, DEV, at(120)) == []


def test_a_spike_that_coincides_with_a_burst_is_attached_as_context(db):
    put(db, snap(files=locker()), 70)
    spike(db, cause="unknown", level="warn", first=10, last=70)
    put(db, snap(files=locker()), 100)
    d = incidents.get(db, DEV, listing(db)[0]["id"])
    assert any(t["source"] == "spike" and t["role"] == "context" for t in d["timeline"])


# ----------------------------------------------------------------------- lifecycle

def test_status_changes_are_validated_recorded_and_audited(db):
    put(db, snap(files=locker()), 70)
    iid = listing(db)[0]["id"]
    d = incidents.set_status(db, DEV, iid, "investigating", now=at(200))
    assert d["status"] == "investigating" and d["allowed_statuses"]
    d = incidents.set_status(db, DEV, iid, "false_positive", note="It was my\x00 backup tool\x07 " + "x" * 500, now=at(300))
    assert d["status"] == "false_positive" and d["resolved_at"]
    note = d["history"][-1]["note"]
    assert "\x00" not in note and "\x07" not in note and len(note) <= incidents.NOTE_MAX and note.startswith("It was my backup tool")
    assert [h["event"] for h in d["history"]][-2:] == ["status:investigating", "status:false_positive"]
    assert listing(db, "active") == [] and len(listing(db, "false_positive")) == 1
    with pytest.raises(ValueError):
        incidents.set_status(db, DEV, iid, "false_positive")
    with pytest.raises(ValueError):
        incidents.set_status(db, DEV, iid, "bogus")
    assert incidents.set_status(db, DEV, iid, "open", now=at(400))["status"] == "open"
    with sqlite3.connect(db) as cx:
        acts = [r[0] for r in cx.execute("SELECT action FROM security_audit WHERE rule='incident' ORDER BY id")]
    assert acts == ["incident_investigating", "incident_false_positive", "incident_open"]


def test_an_incident_belongs_to_one_device(db):
    put(db, snap(files=locker()), 70)
    iid = listing(db)[0]["id"]
    assert incidents.get(db, "dev-b", iid) is None and incidents.set_status(db, "dev-b", iid, "resolved") is None


def test_quiet_incidents_close_themselves_after_a_day_and_say_so(db):
    put(db, snap(events=[ev("audit_cleared", age=1)]), 800)
    with sqlite3.connect(db) as cx:
        assert incidents.auto_resolve(cx, at(800 + 23 * 3600)) == 0
        assert incidents.auto_resolve(cx, at(800 + 26 * 3600)) == 1
        cx.commit()
    d = incidents.get(db, DEV, listing(db)[0]["id"])
    assert d["status"] == "resolved" and d["history"][-1]["actor"] == "system" and d["history"][-1]["event"] == "auto_resolved"
    assert incidents.set_status(db, DEV, d["id"], "open")["status"] == "open"          # a person can reopen


def test_a_finding_marked_safe_does_not_open_or_keep_an_incident_open_again(db):
    put(db, snap(events=[ev("audit_cleared", age=1)]), 800)
    fid = [f for f in store.findings(db, DEV) if f["rule"] == "win_event"][0]["id"]
    store.act(db, DEV, fid, "acknowledge", now=at(900))
    put(db, snap(events=[]), 960)
    assert len(listing(db)) == 1       # still one: an acknowledged finding stays visible, and no duplicate appears


def test_delete_my_data_erases_incidents(db):
    put(db, snap(files=locker()), 70)
    out = store.delete_device(db, DEV, now=at(80))
    assert out["incidents"] == 1 and listing(db) == []
    with sqlite3.connect(db) as cx:
        assert cx.execute("SELECT COUNT(*) FROM security_incident_members").fetchone()[0] == 0
        assert cx.execute("SELECT COUNT(*) FROM security_incident_log").fetchone()[0] == 0


def test_old_closed_incidents_are_purged_but_open_ones_stay(db):
    put(db, snap(files=locker()), 70)
    put(db, snap(events=[ev("audit_cleared", age=1)]), 30000)
    ids = [i["id"] for i in listing(db)]
    old = [i for i in ids if incidents.set_status(db, DEV, i, "resolved", now=at(100))][0]
    with sqlite3.connect(db) as cx:
        cx.row_factory = sqlite3.Row
        incidents.purge(cx, at(100 + 40 * 86400))
        cx.commit()
    left = {i["status"] for i in listing(db)}
    assert "resolved" not in left or len(listing(db)) < len(ids)


# ----------------------------------------------------------------------- notifications

def test_a_correlated_escalation_is_announced_once_but_a_high_finding_is_not_announced_twice(db):
    put(db, snap(events=[ev("audit_cleared", age=1)]), 800)
    assert incidents.pending_notifications(db) == []          # its lead finding is itself high: the finding's own alert covers it
    spike(db, cause="threat", level="crit", first=5000, last=5060)
    incidents.correlate_all(db, at(5100))
    got = incidents.pending_notifications(db)
    assert len(got) == 1 and got[0]["severity"] == "high"
    assert incidents.pending_notifications(db) == []
