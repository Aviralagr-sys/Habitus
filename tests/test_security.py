"""
Security monitoring: detectors, storage and lifecycle, consent, ingest hardening, monitor notification, privacy.
Additive (no frozen test or file edited here). Run: PYTHONPATH=src:. python -m pytest tests/test_security.py
"""
from copy import deepcopy
from datetime import datetime, timedelta, timezone
import json
import sqlite3

from fastapi.testclient import TestClient
import pytest

from telemetry import monitor, security, security_store as store
from telemetry.server import create_app

KEY = "unit-test-key"
H = {"x-api-key": KEY}
NOW = datetime(2026, 10, 24, 12, 0, 0, tzinfo=timezone.utc)
CAT = security.load_catalog()
NONE = {"persistence": set(), "listeners": set()}


def snap(**kw):
    s = {"posture": {"defender_realtime": True, "defender_sig_age_days": 1,
                     "firewall": {"domain": True, "private": True, "public": True}, "rdp_enabled": False},
         "persistence": [], "listeners": [], "chains": [], "beacons": [], "defender_events": [], "failed_logons": 0,
         "coverage": {k: True for k in ("posture", "persistence", "listeners", "chains", "beacons", "defender_events", "failed_logons")}}
    s.update(kw)
    return s


def entry(name="Updater", kind="run_key", exe="updater.exe", loc="program_files", sig="signed"):
    return {"kind": kind, "name": name, "exe": exe, "loc": loc, "sig": sig}


def listener(port=8080, proc="server.exe", exposed=True, loc="user_profile", sig="unsigned"):
    return {"port": port, "exposed": exposed, "proc": proc, "loc": loc, "sig": sig}


def beacon(**kw):
    return {"proc": "svc.exe", "dest": "93.184.216.34", "port": 443, "n": 10, "interval_s": 60.0, "jitter": 0.05,
            "loc": "user_profile", "sig": "unsigned", **kw}


def ev(s, learning=False, baseline=None):
    return security.evaluate(s, baseline or deepcopy(NONE), learning, CAT)


def rules(dets):
    return {(d["rule"], d["key"]): d for d in dets}


# ======================================================================= detectors

def test_a_clean_laptop_raises_nothing():
    dets, absorb = ev(snap())
    assert dets == [] and absorb == {"persistence": [], "listeners": []}


def test_unknown_readings_raise_nothing():
    s = snap(posture={"defender_realtime": None, "defender_sig_age_days": None,
                      "firewall": {"domain": None, "private": None, "public": None}, "rdp_enabled": None}, failed_logons=None)
    assert ev(s)[0] == []


@pytest.mark.parametrize("posture,rule,key,sev", [
    ({"defender_realtime": False}, "defender_off", "-", "high"),
    ({"defender_sig_age_days": 9}, "defender_stale", "-", "low"),
    ({"defender_sig_age_days": 20}, "defender_stale", "-", "medium"),
    ({"firewall": {"public": False}}, "firewall_off", "public", "high"),
    ({"firewall": {"private": False}}, "firewall_off", "private", "medium"),
    ({"rdp_enabled": True}, "rdp_enabled", "-", "medium"),
])
def test_posture_rules(posture, rule, key, sev):
    s = snap()
    s["posture"].update(posture)
    r = rules(ev(s)[0])
    assert r[(rule, key)]["severity"] == sev and len(r) == 1


def test_defender_events_use_the_worst_outcome_per_threat():
    s = snap(defender_events=[{"id": 1116, "age_min": 30, "threat": "Trojan:Win32/Bad"},
                              {"id": 1117, "age_min": 29, "threat": "Trojan:Win32/Bad"},
                              {"id": 1119, "age_min": 5, "threat": "Virus:DOS/Other"},
                              {"id": 1117, "age_min": 5, "threat": "HackTool:Win32/Mimikatz.D"}])
    r = rules(ev(s)[0])
    assert r[("defender_detection", "Trojan:Win32/Bad")]["severity"] == "high"
    assert r[("defender_detection", "Virus:DOS/Other")]["severity"] == "critical"
    assert r[("defender_detection", "HackTool:Win32/Mimikatz.D")]["severity"] == "medium"
    assert r[("defender_detection", "Virus:DOS/Other")]["data"]["action"] == "failed"


def test_learning_absorbs_what_is_already_installed_but_still_flags_the_dangerous():
    s = snap(persistence=[entry("OneDrive", loc="user_profile", sig="signed"),
                          entry("Tool", exe="tool.exe", loc="user_profile", sig="unsigned"),
                          entry("Dropper", exe="d.exe", loc="temp", sig="unsigned"),
                          entry("Forged", exe="f.exe", loc="program_files", sig="invalid")])
    dets, absorb = ev(s, learning=True)
    flagged = {d["data"]["name"]: d for d in dets}
    assert set(flagged) == {"Dropper", "Forged"} and all(d["severity"] == "high" and d["data"]["existing"] for d in dets)
    assert set(absorb["persistence"]) == {"run_key:OneDrive:updater.exe", "run_key:Tool:tool.exe"}


def test_new_startup_entries_after_learning_are_rated_by_how_risky_they_look():
    s = snap(persistence=[entry("Signed", exe="a.exe"), entry("Unsigned", exe="b.exe", loc="user_profile", sig="unsigned"),
                          entry("FromTemp", exe="c.exe", loc="temp", sig="unknown"),
                          entry("Run.bat", kind="startup_folder", exe="run.bat", loc="user_profile", sig="unknown"),
                          entry("Task.bat", kind="scheduled_task", exe="task.bat", loc="program_files", sig="unknown"),
                          entry("ViaShell", kind="scheduled_task", exe="powershell.exe", loc="system", sig="microsoft")])
    sev = {d["data"]["name"]: d["severity"] for d in ev(s)[0]}
    assert sev == {"Signed": "low", "Unsigned": "medium", "FromTemp": "high", "Run.bat": "high", "Task.bat": "medium", "ViaShell": "medium"}


def test_known_entries_are_not_flagged_again():
    e = entry("Unsigned", exe="b.exe", loc="user_profile", sig="unsigned")
    assert ev(snap(persistence=[e]), baseline={"persistence": {security.persist_key(e)}, "listeners": set()})[0] == []


def test_listeners_only_matter_when_reachable_from_the_network():
    s = snap(listeners=[listener(exposed=False), listener(port=9000, exposed=True), listener(port=9001, proc="ok.exe", loc="program_files", sig="signed")])
    r = rules(ev(s)[0])
    assert set(r) == {("new_listener", "tcp:9000:server.exe"), ("new_listener", "tcp:9001:ok.exe")}
    assert r[("new_listener", "tcp:9000:server.exe")]["severity"] == "medium"
    assert r[("new_listener", "tcp:9001:ok.exe")]["severity"] == "low"


def test_a_validly_signed_program_in_temp_is_a_step_lower_than_an_unsigned_one():
    hp = entry("SystemOptimizerTemp", exe="SystemOptimizer.exe", loc="temp", sig="signed")
    hp["kind"] = "scheduled_task"
    assert ev(snap(persistence=[hp]), learning=True)[0] == []                     # an existing vendor task is learned as normal
    r = ev(snap(persistence=[hp]))[0][0]
    assert r["severity"] == "medium" and "vendor updater" in security.describe(r["rule"], r["key"], r["severity"], r["data"])["summary"]
    assert ev(snap(persistence=[entry("X", exe="x.exe", loc="temp", sig="unsigned")]), learning=True)[0][0]["severity"] == "high"
    assert ev(snap(persistence=[entry("X", exe="x.exe", loc="temp", sig="unknown")]), learning=True)[0][0]["severity"] == "high"


def test_a_shortcut_cannot_be_forged_so_an_invalid_signature_on_one_is_not_alarming():
    lnk = entry("Send to OneNote", exe="Send to OneNote.lnk", loc="user_profile", sig="invalid")
    lnk["kind"] = "startup_folder"
    dets, _ = ev(snap(persistence=[lnk]), learning=True)
    assert dets == []                                  # learned as normal, not flagged high
    assert ev(snap(persistence=[lnk]))[0][0]["severity"] == "low"
    assert ev(snap(persistence=[entry("Forged", exe="f.exe", loc="program_files", sig="invalid")]))[0][0]["severity"] == "high"


def test_listeners_present_during_learning_become_the_baseline():
    dets, absorb = ev(snap(listeners=[listener()]), learning=True)
    assert dets == [] and absorb["listeners"] == ["tcp:8080:server.exe"]


@pytest.mark.parametrize("parent,child,sev", [
    ("WINWORD.EXE", "powershell.exe", "high"), ("excel.exe", "cmd.exe", "high"), ("AcroRd32.exe", "mshta.exe", "high"),
    ("chrome.exe", "powershell.exe", "medium"), ("wscript.exe", "powershell.exe", "medium"),
])
def test_suspicious_chains(parent, child, sev):
    r = ev(snap(chains=[{"parent": parent, "child": child}]))[0]
    assert len(r) == 1 and r[0]["rule"] == "suspicious_chain" and r[0]["severity"] == sev


@pytest.mark.parametrize("parent,child", [("explorer.exe", "cmd.exe"), ("chrome.exe", "cmd.exe"), ("winword.exe", "chrome.exe"), ("code.exe", "powershell.exe"), ("x", "y")])
def test_ordinary_chains_are_ignored_even_if_a_sender_reports_them(parent, child):
    assert ev(snap(chains=[{"parent": parent, "child": child}]))[0] == []


def test_beacons_are_only_judged_for_unsigned_or_risky_programs():
    assert ev(snap(beacons=[beacon(sig="signed", loc="program_files")]))[0] == []
    assert ev(snap(beacons=[beacon(sig="microsoft", loc="user_profile")]))[0] == []
    assert ev(snap(beacons=[beacon(sig="unknown", loc="user_profile")]))[0] == []
    assert ev(snap(beacons=[beacon()]))[0][0]["severity"] == "medium"
    assert ev(snap(beacons=[beacon(sig="unknown", loc="temp")]))[0][0]["severity"] == "high"


@pytest.mark.parametrize("kw", [{"n": 3}, {"interval_s": 5.0}, {"interval_s": 4000.0}, {"jitter": 0.5}])
def test_the_server_rechecks_the_rhythm_instead_of_trusting_the_sender(kw):
    assert ev(snap(beacons=[beacon(**kw)]))[0] == []


@pytest.mark.parametrize("n,sev", [(9, None), (10, "medium"), (49, "medium"), (50, "high"), (400, "high")])
def test_failed_logon_thresholds(n, sev):
    r = ev(snap(failed_logons=n))[0]
    assert (r[0]["severity"] if r else None) == sev


def test_detect_beacons_finds_a_steady_rhythm_and_ignores_the_rest():
    key = ("svc.exe", "93.184.216.34", 443)
    steady = [1000.0 + i * 60 + (i % 3) for i in range(10)]
    assert security.detect_beacons({key: steady}, now=1700.0)[0]["interval_s"] == pytest.approx(60, abs=2)
    assert security.detect_beacons({key: steady[:4]}, now=1700.0) == []                              # too few
    assert security.detect_beacons({key: [0, 5, 40, 41, 200, 260, 900]}, now=1000.0) == []          # erratic
    assert security.detect_beacons({key: [i * 3000.0 for i in range(8)]}, now=22000.0) == []        # too slow
    assert security.detect_beacons({key: [i * 8.0 for i in range(20)]}, now=160.0) == []             # too fast to measure
    assert security.detect_beacons({key: steady}, now=1000.0 + 90000) == []                          # outside the window


def test_score_and_level():
    assert security.score([]) == {"score": 100, "level": "good"}
    assert security.score(["low"]) == {"score": 97, "level": "good"}
    assert security.score(["low"] * 4)["level"] == "attention"
    assert security.score(["medium"])["level"] == "attention"
    assert security.score(["high"]) == {"score": 75, "level": "at_risk"}
    assert security.score(["critical", "critical", "critical"])["score"] == 0


def test_the_checklist_says_what_could_not_be_read():
    s = snap(failed_logons=None)
    s["posture"]["defender_realtime"] = None
    s["coverage"]["persistence"] = False
    rows = {r["id"]: r for r in security.posture_checks(s)}
    assert rows["defender"]["state"] == "unknown" and rows["logons"]["state"] == "unknown" and "administrator" in rows["logons"]["detail"]
    assert rows["persistence"]["state"] == "unknown" and rows["firewall"]["state"] == "ok" and rows["rdp"]["state"] == "ok"
    assert security.posture_checks(None) == []


def test_every_rule_has_wording_and_steps():
    samples = {"defender_detection": {"threat": "Trojan:X", "action": "handled", "age_min": 3}, "defender_off": {}, "defender_stale": {"days": 12},
               "firewall_off": {"profile": "public"}, "rdp_enabled": {}, "new_listener": {"proc": "a.exe", "port": 80, "loc": "temp", "sig": "unsigned"},
               "persistence_new": {"kind": "scheduled_task", "name": "x", "exe": "x.exe", "loc": "temp", "sig": "unsigned", "existing": True},
               "suspicious_chain": {"parent": "winword.exe", "child": "cmd.exe"},
               "beaconing": {"proc": "a.exe", "dest": "1.2.3.4", "port": 443, "n": 9, "interval_s": 60, "loc": "temp", "sig": "unsigned"},
               "failed_logons": {"count": 12},
               # notice v2
               "file_burst": {"score": 9, "confidence": "high", "signals": [{"id": "mass_rename", "points": 2, "n": 300}],
                              "stats": {"changes": 900, "renamed": 300, "created": 300, "deleted": 0, "dirs": 20, "exts": [{"ext": "locked", "n": 300}]}},
               "win_event": {"type": "audit_cleared", "n": 1, "age_min": 2}, "posture_fail": {"id": "bitlocker", "status": "failed", "evidence": "System drive is not encrypted."},
               "proxy_changed": {"kind": "public"}, "gateway_mac_changed": {"gateway": "192.168.1.1"}, "dns_changed": {"added": ["6.6.6.6"], "known_resolver": False},
               "outbound_risky": {"proc": "a.exe", "dest": "1.2.3.4", "port": 443, "n": 1, "loc": "temp", "sig": "unsigned"},
               "usb_new": {"kind": "storage"}, "admins_changed": {"n": 3, "prev_n": 2}}
    assert set(samples) == set(security.RULES)
    for rule, data in samples.items():
        d = security.describe(rule, "k", "high", data)
        assert d["title"] and d["summary"] and len(d["steps"]) >= 1, rule
    assert security.describe("persistence_new", "k", "low", samples["persistence_new"])["mitre"]["id"] == "T1053.005"
    assert security.describe("new_listener", "k", "low", samples["new_listener"])["mitre"] is None
    assert security.describe("suspicious_chain", "k", "high", samples["suspicious_chain"])["mitre"]["url"].endswith("/techniques/T1059/")


def test_names_are_sanitised():
    assert security.clean_name("..\\..\\evil:name\x00.exe") == ".._.._evil_name_.exe"
    assert security.clean_name("") == "unnamed" and len(security.clean_name("a" * 500)) == 64
    assert security.clean_threat("Trojan:Win32/Wacatac.B!ml") == "Trojan:Win32/Wacatac.B!ml"
    assert "\\" not in security.clean_threat("C:\\Users\\bob\\x") and "\x00" not in security.clean_threat("a\x00b")


def test_the_notice_matches_the_real_collection_and_states_its_limits():
    n = security.NOTICE
    assert n["version"] == security.NOTICE_VERSION and n["collects"] and n["never"] and n["stays"] and n["controls"] and n["limits"]
    text = json.dumps(n).lower()
    for must in ("command line", "not antivirus", "administrator", "delete my security data"):
        assert must in text
    # what the code really does must be disclosed: response actions (default off, typed approval), evidence, and every retention period
    from telemetry import response, security_ext
    assert response.POLICY_KEY and "off for every device" in text and "typed approval" in text and "sealed" in text
    assert f"{security.RETENTION_DAYS} days" in text and f"{security_ext.FILE_RETAIN_H} hours" in text and "one year" in text
    assert "is an estimate, so check it before you approve" in text         # the program named for a file burst is machine-wide, so the approval text says so


# ======================================================================= store and lifecycle

@pytest.fixture
def db(tmp_path):
    p = tmp_path / "ctx.db"
    store.set_consent(p, "dev-a", True, now=NOW)
    return p


def at(minutes):
    return NOW + timedelta(minutes=minutes)


def test_consent_default_off_and_audited(tmp_path):
    p = tmp_path / "c.db"
    assert store.get_consent(p, "dev-a")["accepted"] is False
    store.set_consent(p, "dev-a", True, now=NOW)
    assert store.get_consent(p, "dev-a")["accepted"] is True
    store.set_consent(p, "dev-a", False, now=at(1))
    assert store.get_consent(p, "dev-a")["accepted"] is False
    assert [a["action"] for a in store.audit_rows(p, "dev-a")] == ["turn_off", "allow"]


def test_an_older_notice_version_does_not_count(tmp_path):
    p = tmp_path / "c.db"
    store.set_consent(p, "dev-a", True)
    with sqlite3.connect(p) as cx:
        cx.execute("UPDATE security_consent SET version=0")
    c = store.get_consent(p, "dev-a")
    assert c["accepted"] is False and c["needs_update"] is True


def test_a_finding_is_created_counted_and_escalated(db):
    s = snap()
    s["posture"]["firewall"]["private"] = False
    store.ingest(db, "dev-a", s, now=at(20))
    f = store.findings(db, "dev-a")[0]
    assert (f["rule"], f["severity"], f["status"], f["count"]) == ("firewall_off", "medium", "open", 1)
    store.ingest(db, "dev-a", s, now=at(21))
    assert store.findings(db, "dev-a")[0]["count"] == 2
    s2 = snap(failed_logons=5)
    s2["posture"]["firewall"]["private"] = False
    store.ingest(db, "dev-a", s2, now=at(22))   # still one row, never duplicated
    assert len(store.findings(db, "dev-a")) == 1


def test_a_state_finding_resolves_only_when_measured_and_clear(db):
    off = snap()
    off["posture"]["defender_realtime"] = False
    store.ingest(db, "dev-a", off, now=at(20))
    unknown = snap()
    unknown["posture"]["defender_realtime"] = None
    store.ingest(db, "dev-a", unknown, now=at(21))
    assert store.findings(db, "dev-a")[0]["status"] == "open"          # "could not read" must not close a real finding
    store.ingest(db, "dev-a", snap(), now=at(22))
    assert store.findings(db, "dev-a") == [] and store.findings(db, "dev-a", "resolved")[0]["rule"] == "defender_off"
    store.ingest(db, "dev-a", off, now=at(23))                         # comes back: reopened with a fresh count
    f = store.findings(db, "dev-a")[0]
    assert f["status"] == "open" and f["count"] == 1


def test_an_event_finding_stays_until_it_is_reviewed(db):
    s = snap(chains=[{"parent": "winword.exe", "child": "powershell.exe"}])
    store.ingest(db, "dev-a", s, now=at(20))
    store.ingest(db, "dev-a", snap(), now=at(21))                      # the process has exited
    assert [f["rule"] for f in store.findings(db, "dev-a")] == ["suspicious_chain"]
    fid = store.findings(db, "dev-a")[0]["id"]
    assert store.act(db, "dev-a", fid, "acknowledge", now=at(22))["status"] == "acknowledged"
    assert store.findings(db, "dev-a", "open") == [] and len(store.findings(db, "dev-a")) == 1


def test_unreviewed_events_age_out_after_a_week(db):
    store.ingest(db, "dev-a", snap(failed_logons=20), now=at(20))
    store.ingest(db, "dev-a", snap(), now=at(20 + 60 * 24 * 8))
    assert store.findings(db, "dev-a") == [] and store.findings(db, "dev-a", "resolved")[0]["rule"] == "failed_logons"


def test_learning_window_then_alerts(db):
    old = entry("OldTool", exe="old.exe", loc="user_profile", sig="unsigned")
    new = entry("NewTool", exe="new.exe", loc="user_profile", sig="unsigned")
    r = store.ingest(db, "dev-a", snap(persistence=[old]), now=at(0))
    assert r["learning"] is True and store.findings(db, "dev-a") == []
    r = store.ingest(db, "dev-a", snap(persistence=[old, new]), now=at(5))
    assert r["learning"] is True and store.findings(db, "dev-a") == []   # still learning: absorbed
    r = store.ingest(db, "dev-a", snap(persistence=[old, new, entry("Late", exe="late.exe", loc="user_profile", sig="unsigned")]), now=at(11))
    assert r["learning"] is False
    assert [f["key"] for f in store.findings(db, "dev-a")] == ["run_key:Late:late.exe"]


def test_mark_safe_learns_it_and_reopen_forgets_it(db):
    store.ingest(db, "dev-a", snap(), now=at(0))
    bad = entry("Tool", exe="tool.exe", loc="user_profile", sig="unsigned")
    store.ingest(db, "dev-a", snap(persistence=[bad]), now=at(20))
    fid = store.findings(db, "dev-a")[0]["id"]
    assert store.act(db, "dev-a", fid, "safe", now=at(21))["status"] == "safe"
    store.ingest(db, "dev-a", snap(persistence=[bad]), now=at(22))
    assert store.findings(db, "dev-a") == []                            # not raised again
    assert store.act(db, "dev-a", fid, "reopen", now=at(23))["status"] == "open"
    store.ingest(db, "dev-a", snap(persistence=[bad]), now=at(24))
    assert store.findings(db, "dev-a")[0]["count"] >= 1 and store.findings(db, "dev-a")[0]["status"] == "open"
    assert [a["action"] for a in store.audit_rows(db, "dev-a")][:2] == ["reopen", "safe"]


def test_only_some_findings_can_be_marked_safe(db):
    off = snap()
    off["posture"]["defender_realtime"] = False
    store.ingest(db, "dev-a", off, now=at(20))
    fid = store.findings(db, "dev-a")[0]["id"]
    with pytest.raises(ValueError):
        store.act(db, "dev-a", fid, "safe")
    with pytest.raises(ValueError):
        store.act(db, "dev-a", fid, "delete")
    assert store.act(db, "dev-a", fid + 99, "acknowledge") is None
    assert store.act(db, "other-dev", fid, "acknowledge") is None       # another device's finding is not reachable


def test_overview_numbers(db):
    off = snap(chains=[{"parent": "winword.exe", "child": "cmd.exe"}])
    off["posture"]["firewall"]["public"] = False
    store.ingest(db, "dev-a", off, now=at(20))
    o = store.overview(db, "dev-a", now=at(20))
    assert o["monitoring"] and not o["stale"] and o["level"] == "at_risk" and o["score"] == 50
    assert o["counts"]["open"] == 2 and o["counts"]["by_severity"]["high"] == 2
    assert o["findings"][0]["title"] and o["findings"][0]["steps"]
    assert o["learning"]["active"] and o["learning"]["ends_at"] == "2026-10-24T12:30:00Z"      # 10 min after the first snapshot
    assert store.overview(db, "dev-a", now=at(31))["learning"]["active"] is False
    assert any(c["id"] == "firewall" and c["state"] == "bad" for c in o["checks"])
    assert store.overview(db, "dev-a", now=at(25))["stale"] is True    # snapshots stopped: the sampler is not running


def test_overview_before_any_snapshot(db):
    o = store.overview(db, "dev-a", now=NOW)
    assert o["last_seen"] is None and o["stale"] and o["checks"] == [] and o["findings"] == [] and o["watching"] is None


def test_delete_removes_data_but_keeps_the_decision_and_the_audit_trail(db):
    store.ingest(db, "dev-a", snap(failed_logons=60), now=at(20))
    out = store.delete_device(db, "dev-a", now=at(21))
    assert out["findings"] == 1 and out["snapshots"] == 1
    assert store.findings(db, "dev-a", "all") == [] and store.latest_snapshot(db, "dev-a") is None
    assert store.get_consent(db, "dev-a")["accepted"] is True
    assert store.audit_rows(db, "dev-a")[0]["action"] == "delete_data"
    assert store.recent_rows(db, "dev-a")["findings"] == []


def test_notifications_only_for_serious_findings_of_devices_that_allowed_it(db, tmp_path):
    store.ingest(db, "dev-a", snap(failed_logons=12, chains=[{"parent": "winword.exe", "child": "cmd.exe"}]), now=at(20))
    got = store.pending_notifications(db)
    assert [g["rule"] for g in got] == ["suspicious_chain"]            # medium logons stay quiet
    assert store.pending_notifications(db) == []                       # told once
    store.set_consent(db, "dev-a", False)
    store.ingest(db, "dev-a", snap(defender_events=[{"id": 1119, "age_min": 1, "threat": "Virus:X"}]), now=at(30))
    assert store.pending_notifications(db) == []                       # consent withdrawn: silence


def test_escalation_notifies_again(db):
    s = snap()
    s["posture"]["defender_sig_age_days"] = 9
    store.ingest(db, "dev-a", s, now=at(20))
    assert store.pending_notifications(db) == []
    s["posture"]["defender_realtime"] = False
    store.ingest(db, "dev-a", s, now=at(21))
    assert [g["rule"] for g in store.pending_notifications(db)] == ["defender_off"]


def test_resolved_findings_are_purged_after_retention(db):
    store.ingest(db, "dev-a", snap(failed_logons=20), now=at(0))
    store.ingest(db, "dev-a", snap(), now=at(60 * 24 * 8))
    with sqlite3.connect(db) as cx:
        cx.row_factory = sqlite3.Row
        store.purge(cx, now=at(60 * 24 * 8) + timedelta(days=security.RETENTION_DAYS + 1))
        assert cx.execute("SELECT COUNT(*) FROM security_findings").fetchone()[0] == 0


def test_the_monitor_toasts_security_findings(tmp_path):
    ctx = tmp_path / "telemetry_context.db"
    store.set_consent(ctx, "dev-a", True)
    store.ingest(ctx, "dev-a", snap(chains=[{"parent": "excel.exe", "child": "powershell.exe"}]), now=at(20))
    sent = []
    events = monitor._security_alerts(ctx, lambda t, b: sent.append((t, b)))
    assert len(events) == 1 and events[0]["cause"] == "threat" and events[0]["metric"] == "security.suspicious_chain"
    assert sent and sent[0][0].startswith("Security: excel.exe started powershell.exe")
    assert monitor._security_alerts(ctx, lambda t, b: sent.append(1)) == []
    assert monitor._security_alerts(tmp_path / "missing" / "x.db", lambda t, b: None) is not None   # never raises


# ======================================================================= API

@pytest.fixture
def server(tmp_path):
    c = TestClient(create_app(tmp_path, KEY))
    peer = c.post("/api/admin/peers", json={"username": "u", "device_id": "dev-a"}, headers=H).json()["device_key"]
    return c, tmp_path / "telemetry_context.db", {"x-api-key": peer}


def allow(c, device="dev-a"):
    return c.put("/api/security/consent", json={"device_id": device, "accepted": True, "version": security.NOTICE_VERSION}, headers=H)


def payload(device="dev-a", **kw):
    s = snap(**kw)
    s["posture"]["firewall"] = {"domain": True, "private": True, "public": True}
    return {"device_id": device, **s}


def test_the_whole_flow_through_http(server):
    c, db, peer = server
    assert c.get("/api/security/privacy").status_code == 401
    assert c.get("/api/security/privacy", headers=H).json()["title"] == "Security monitoring"
    assert c.post("/api/security/ingest", json=payload(), headers=peer).status_code == 403   # nothing before Allow
    assert allow(c).json()["accepted"] is True
    r = c.post("/api/security/ingest", json=payload(chains=[{"parent": "winword.exe", "child": "powershell.exe"}]), headers=peer)
    assert r.status_code == 200 and r.json()["learning"] is True
    o = c.get("/api/security/overview?device_id=dev-a", headers=H).json()
    assert o["monitoring"] and o["counts"]["open"] == 1 and o["findings"][0]["mitre"]["id"] == "T1059"
    fid = o["findings"][0]["id"]
    assert c.post(f"/api/security/findings/{fid}/action?device_id=dev-a", json={"action": "acknowledge"}, headers=H).json()["status"] == "acknowledged"
    assert c.post(f"/api/security/findings/{fid}/action?device_id=dev-a", json={"action": "nope"}, headers=H).status_code == 422
    assert c.post(f"/api/security/findings/{fid}/action?device_id=dev-a", json={"action": "safe"}, headers=H).status_code == 200
    assert c.post("/api/security/findings/9999/action?device_id=dev-a", json={"action": "safe"}, headers=H).status_code == 404
    assert len(c.get("/api/security/findings?device_id=dev-a&status=all", headers=H).json()["findings"]) == 1
    assert c.get("/api/security/recent?device_id=dev-a", headers=H).json()["snapshot"]["snapshot"]["chains"]
    assert [a["action"] for a in c.get("/api/security/audit?device_id=dev-a", headers=H).json()["entries"]][:2] == ["safe", "acknowledge"]
    assert c.delete("/api/security/data?device_id=dev-a", headers=H).json()["deleted"]["findings"] == 1
    assert c.get("/api/security/overview?device_id=dev-a", headers=H).json()["findings"] == []


def test_a_device_key_cannot_grant_consent_or_read_findings(server):
    c, _, peer = server
    r = c.put("/api/security/consent", json={"device_id": "dev-a", "accepted": True, "version": security.NOTICE_VERSION}, headers=peer)
    assert r.status_code == 401
    assert c.get("/api/security/consent?device_id=dev-a", headers=peer).json()["accepted"] is False   # but it can ask
    for path in ("overview", "findings", "recent", "audit"):
        assert c.get(f"/api/security/{path}?device_id=dev-a", headers=peer).status_code == 401
    assert c.delete("/api/security/data?device_id=dev-a", headers=peer).status_code == 401
    assert c.get("/api/security/consent?device_id=dev-b", headers=peer).status_code == 403   # another device's decision


def test_a_device_key_works_only_for_its_own_device(server):
    c, _, peer = server
    allow(c, "dev-b")
    assert c.post("/api/security/ingest", json=payload("dev-b"), headers=peer).status_code == 403


def test_turning_off_stops_ingest_and_a_stale_notice_cannot_be_accepted(server):
    c, _, peer = server
    assert c.put("/api/security/consent", json={"device_id": "dev-a", "accepted": True, "version": 99}, headers=H).status_code == 409
    allow(c)
    assert c.post("/api/security/ingest", json=payload(), headers=peer).status_code == 200
    c.put("/api/security/consent", json={"device_id": "dev-a", "accepted": False, "version": security.NOTICE_VERSION}, headers=H)
    assert c.post("/api/security/ingest", json=payload(), headers=peer).status_code == 403


def test_snapshots_are_rate_limited(server):
    c, _, peer = server
    allow(c)
    assert c.post("/api/security/ingest", json=payload(), headers=peer).status_code == 200
    assert c.post("/api/security/ingest", json=payload(), headers=peer).status_code == 429


@pytest.mark.parametrize("bad", [
    {"command_line": "powershell -enc AAA"},                                       # unknown field
    {"window_title": "Bank - Chrome"},
    {"persistence": [{"kind": "run_key", "name": "C:\\Users\\bob\\x.exe"}]},       # a path where a name belongs
    {"persistence": [{"kind": "run_key", "name": "ok", "exe": "..\\..\\evil.exe"}]},
    {"persistence": [{"kind": "run_key", "name": "ok", "cmdline": "x"}]},
    {"persistence": [{"kind": "registry", "name": "ok"}]},                         # unknown kind
    {"persistence": [{"kind": "run_key", "name": "ok", "loc": "C:\\secret"}]},
    {"listeners": [{"port": 70000, "exposed": True, "proc": "a.exe"}]},
    {"listeners": [{"port": 0, "exposed": True, "proc": "a.exe"}]},
    {"chains": [{"parent": "a/b", "child": "c.exe"}]},
    {"beacons": [{"proc": "a.exe", "dest": "10.0.0.5", "port": 80, "n": 9, "interval_s": 60, "jitter": 0.1}]},       # private address
    {"beacons": [{"proc": "a.exe", "dest": "evil.example.com", "port": 80, "n": 9, "interval_s": 60, "jitter": 0.1}]},  # a hostname
    {"beacons": [{"proc": "a.exe", "dest": "127.0.0.1", "port": 80, "n": 9, "interval_s": 60, "jitter": 0.1}]},
    {"defender_events": [{"id": 1, "age_min": 3, "threat": "x"}]},
    {"defender_events": [{"id": 1116, "age_min": 3, "threat": "C:\\Users\\bob\\file.exe"}]},
    {"failed_logons": -1}, {"failed_logons": "many"},
    {"persistence": [{"kind": "run_key", "name": "x"}] * 301},
    {"posture": {"firewall": {"guest": True}}},
])
def test_ingest_rejects_anything_outside_the_schema(server, bad):
    c, db, peer = server
    allow(c)
    r = c.post("/api/security/ingest", json={**payload(), **bad}, headers=peer)
    assert r.status_code == 422, bad
    assert "bob" not in r.text and "evil" not in r.text      # errors never echo what was submitted
    assert store.latest_snapshot(db, "dev-a") is None


def test_ingest_rejects_oversize_nan_and_garbage(server):
    c, _, peer = server
    allow(c)
    h = {**peer, "content-type": "application/json"}
    assert c.post("/api/security/ingest", content=b"x" * 140_000, headers=h).status_code == 413
    assert c.post("/api/security/ingest", content=b'{"device_id": "dev-a", "failed_logons": NaN}', headers=h).status_code == 422
    assert c.post("/api/security/ingest", content=b"not json", headers=h).status_code == 422
    assert c.post("/api/security/ingest", content=b"[]", headers=h).status_code == 422
    assert c.post("/api/security/ingest", json={"device_id": "../etc"}, headers=h).status_code == 422
    assert c.post("/api/security/ingest", json=payload(), headers={"x-api-key": "wrong"}).status_code == 401


def test_sql_injection_attempts_are_inert(server):
    c, db, peer = server
    allow(c)
    evil = "x'); DROP TABLE security_findings;--"
    assert c.get("/api/security/overview", params={"device_id": evil}, headers=H).status_code == 422
    assert c.post("/api/security/ingest", json=payload(persistence=[{"kind": "run_key", "name": evil}]), headers=peer).status_code == 422
    c.post("/api/security/ingest", json=payload(failed_logons=30), headers=peer)
    assert c.get("/api/security/findings?device_id=dev-a", headers=H).json()["findings"]


def test_nothing_stored_looks_like_a_path_or_command_line(server):
    c, db, peer = server
    allow(c)
    c.post("/api/security/ingest", json=payload(
        persistence=[{"kind": "run_key", "name": "Updater", "exe": "updater.exe", "loc": "temp", "sig": "unsigned"}],
        listeners=[{"port": 4444, "exposed": True, "proc": "srv.exe", "loc": "user_profile", "sig": "unsigned"}],
        chains=[{"parent": "winword.exe", "child": "powershell.exe"}],
        beacons=[{"proc": "svc.exe", "dest": "93.184.216.34", "port": 443, "n": 9, "interval_s": 60, "jitter": 0.1, "loc": "temp", "sig": "unsigned"}],
        defender_events=[{"id": 1116, "age_min": 4, "threat": "Trojan:Win32/Wacatac.B!ml"}]), headers=peer)
    with sqlite3.connect(db) as cx:
        dump = "\n".join(str(v) for t in ("security_state", "security_findings", "security_baseline", "security_audit")
                         for row in cx.execute(f"SELECT * FROM {t}") for v in row)
    for forbidden in ("C:\\", "\\Users", "powershell -", "http://", "https://", "cmdline", "password"):
        assert forbidden not in dump
    assert c.get("/api/security/recent?device_id=dev-a", headers=H).json()["findings"]


def test_the_activity_endpoints_still_work_beside_security(server):
    c, _, peer = server
    assert c.get("/api/activity/privacy", headers=H).status_code == 200
    assert c.get("/api/activity/consent?device_id=dev-a", headers=peer).json()["accepted"] is False
    allow(c)
    assert c.get("/api/activity/consent?device_id=dev-a", headers=peer).json()["accepted"] is False   # separate switches
    assert c.get("/api/security/consent?device_id=dev-a", headers=peer).json()["accepted"] is True
