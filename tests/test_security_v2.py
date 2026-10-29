"""
Notice v2: file-activity (ransomware indicators), Windows events, posture, network, USB and administrator-group detections,
through the same ingest path as the older rules. All inputs are synthetic numbers; nothing here touches a real disk or log.
Run: PYTHONPATH=src:. python -m pytest tests/test_security_v2.py
"""
from datetime import datetime, timedelta, timezone
import json
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

from telemetry import monitor, posture, security, security_store as store, winevents
from telemetry.server import create_app

KEY = "unit-test-key"
H = {"x-api-key": KEY}
NOW = datetime(2026, 10, 24, 12, 0, 0, tzinfo=timezone.utc)
FIRST = ("posture", "persistence", "listeners", "chains", "beacons", "defender_events", "failed_logons")
V2 = ("files", "posture2", "events", "net", "usb", "accounts")


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


def at(s):
    return NOW + timedelta(seconds=s)


def snap(**kw):
    s = {"posture": {"defender_realtime": True, "defender_sig_age_days": 1, "firewall": {"domain": True, "private": True, "public": True}, "rdp_enabled": False},
         "persistence": [], "listeners": [], "chains": [], "beacons": [], "defender_events": [], "failed_logons": 0,
         "coverage": {k: True for k in FIRST + V2}, "files": [], "events": [], "agent": {"version": "t", "platform": "win32", "is_admin": True}}
    s.update(kw)
    return s


def win(i, base=0, **kw):
    d = dict(start=iso(at(base + 10 * i)), secs=10, created=0, modified=0, deleted=0, renamed=0, dirs=1)
    d.update(kw)
    return d


def locker(base=0, n=6):
    return [win(i, base, created=20, modified=100, renamed=120, dirs=12, exts=[{"ext": "locked", "n": 120}], double_ext=120, note_like=2 if i == 2 else 0) for i in range(n)]


def unzip(base=0, n=6):
    return [win(i, base, created=350, dirs=30, exts=[{"ext": "jpg", "n": 300}]) for i in range(n)]


@pytest.fixture
def ctx(tmp_path):
    db = tmp_path / "telemetry_context.db"
    store.set_consent(db, "dev-a", True, now=NOW)
    return db


def put(db, s, t=0):
    return store.ingest(db, "dev-a", s, now=at(t))


def by_rule(db, rule, status="all"):
    return [f for f in store.findings(db, "dev-a", status, 200) if f["rule"] == rule]


# ======================================================================= ransomware indicators

def test_a_burst_of_renames_with_one_new_extension_is_a_high_confidence_finding(ctx):
    put(ctx, snap(files=locker()), 70)
    f = by_rule(ctx, "file_burst")
    assert len(f) == 1 and f[0]["severity"] == "critical" and f[0]["confidence"] == "high" and f[0]["mitre"]["id"] == "T1486"
    ids = {s["id"] for s in f[0]["signals"]}
    assert {"mass_rename", "double_ext", "unfamiliar_ext_files"} <= ids
    assert "not proof" in f[0]["summary"] and f[0]["benign"]   # evidence and confidence, never a verdict


def test_an_unzip_or_photo_import_does_not_raise_a_finding(ctx):
    put(ctx, snap(files=unzip()), 70)
    assert by_rule(ctx, "file_burst") == []


def test_ordinary_activity_raises_nothing(ctx):
    put(ctx, snap(files=[win(i, modified=3, created=1, dirs=2) for i in range(6)]), 70)
    assert by_rule(ctx, "file_burst") == []


def test_resent_windows_are_stored_once_and_do_not_inflate_the_finding(ctx):
    w = locker()
    put(ctx, snap(files=w), 70)
    put(ctx, snap(files=w), 80)    # the sampler resends until it is acknowledged
    with sqlite3.connect(ctx) as cx:
        n = cx.execute("SELECT COUNT(*) FROM security_file_windows").fetchone()[0]
    assert n == 6
    f = by_rule(ctx, "file_burst")
    assert len(f) == 1 and f[0]["count"] == 2    # two ingests saw the same burst: one finding


def test_windows_from_the_future_or_long_ago_are_ignored(ctx):
    put(ctx, snap(files=locker(base=7200) + locker(base=-90000)), 70)
    with sqlite3.connect(ctx) as cx:
        assert cx.execute("SELECT COUNT(*) FROM security_file_windows").fetchone()[0] == 0
    assert by_rule(ctx, "file_burst") == []


def test_windows_are_not_kept_in_the_stored_snapshot_but_the_counts_are_queryable(ctx):
    put(ctx, snap(files=locker()), 70)
    st = store.latest_snapshot(ctx, "dev-a")["snapshot"]
    assert "files" not in st
    with sqlite3.connect(ctx) as cx:
        assert cx.execute("SELECT COUNT(*) FROM security_file_windows WHERE device_id='dev-a'").fetchone()[0] == 6


def test_a_critical_burst_notifies_once(ctx):
    put(ctx, snap(files=locker()), 70)
    sent = []
    ev = monitor._security_alerts(ctx, lambda t, b: sent.append((t, b)))
    assert len(ev) == 1 and ev[0]["metric"] == "security.file_burst"
    assert monitor._security_alerts(ctx, lambda t, b: sent.append(1)) == []


def test_delete_my_data_erases_the_file_windows_too(ctx):
    put(ctx, snap(files=locker()), 70)
    out = store.delete_device(ctx, "dev-a", now=at(80))
    assert out["file_windows"] == 6
    with sqlite3.connect(ctx) as cx:
        assert cx.execute("SELECT COUNT(*) FROM security_file_windows").fetchone()[0] == 0


# ======================================================================= Windows events

def ev(typ, n=1, age=1):
    return {"type": typ, "n": n, "age_min": age}


def test_clearing_the_security_log_is_a_high_finding(ctx):
    put(ctx, snap(events=[ev("audit_cleared")]), 30)
    f = by_rule(ctx, "win_event")
    assert len(f) == 1 and f[0]["key"] == "audit_cleared" and f[0]["severity"] == "high" and f[0]["mitre"]["id"] == "T1070.001"
    assert f[0]["steps"] and "Security log" in f[0]["title"]


def test_the_same_event_reported_by_two_overlapping_windows_counts_once(ctx):
    put(ctx, snap(events=[ev("audit_cleared", age=2)]), 30)
    put(ctx, snap(events=[ev("audit_cleared", age=2)]), 60)    # age is in minutes, so the event time is the same to within the minute
    assert by_rule(ctx, "win_event")[0]["count"] == 1


def test_a_later_event_of_the_same_type_is_a_new_event(ctx):
    put(ctx, snap(events=[ev("audit_cleared", age=40)]), 30)
    put(ctx, snap(events=[ev("audit_cleared", age=1)]), 3000)
    assert by_rule(ctx, "win_event")[0]["count"] == 2


def test_info_level_events_are_not_findings_and_a_crash_loop_is(ctx):
    put(ctx, snap(events=[ev("unexpected_reboot"), ev("service_crash", n=2), ev("defender_config_changed")]), 30)
    assert by_rule(ctx, "win_event") == []
    put(ctx, snap(events=[ev("service_crash", n=winevents.CRASH_LOOP_N)]), 90)
    assert [f["key"] for f in by_rule(ctx, "win_event")] == ["service_crash"]


def test_powershell_suspicious_warnings_are_low_evidence_never_a_lead(ctx):
    # measured on a real developer laptop: ~400 such warnings an hour from ordinary tooling, so a burst alone must not alarm
    assert winevents.SEVERITY["ps_suspicious"][:2] == ("low", "low")
    put(ctx, snap(events=[ev("ps_suspicious", n=432, age=0)]), 30)
    f = by_rule(ctx, "win_event")[0]
    assert f["key"] == "ps_suspicious" and f["severity"] == "low" and f["confidence"] == "low"
    assert "Developer tools" in winevents.describe({"type": "ps_suspicious", "n": 432, "age_min": 0})["summary"]


def test_defender_log_events_map_to_high_findings_and_plain_settings_changes_do_not(ctx):
    raw = {"events": [{"log": "defender_log", "id": 5001, "sub": "", "n": 1, "age": 2}, {"log": "defender_log", "id": 5013, "sub": "", "n": 1, "age": 3},
                      {"log": "defender_log", "id": 5007, "sub": "", "n": 4, "age": 1}],
           "sources": [{"id": "defender_log", "status": "available"}]}
    events, _ = winevents.parse(raw)
    got = {f["key"]: f["severity"] for f in winevents.judge(events)}
    assert got == {"defender_disabled": "high", "defender_tamper_blocked": "high"}     # 5007 (a setting changed) is shown but raises nothing


def test_events_are_ignored_when_no_log_could_be_read(ctx):
    s = snap(events=[ev("audit_cleared")])
    s["coverage"]["events"] = False
    put(ctx, s, 30)
    assert by_rule(ctx, "win_event") == []


def test_event_source_diagnostics_never_report_an_unread_log_as_fine():
    rep = {r["id"]: r for r in winevents.source_report([{"id": "system_log", "status": "available"}, {"id": "security_log", "status": "needs_admin"}])}
    assert rep["system_log"]["status"] == "available"
    assert rep["security_log"]["status"] == "needs_admin" and "Administrator" in rep["security_log"]["needs"]
    assert rep["powershell_log"]["status"] == "not_reported" and "not reported" in rep["powershell_log"]["detail"]
    assert len(rep) == 6


def test_the_collector_output_maps_to_event_types_and_ignores_unknown_ids():
    raw = {"events": [{"log": "security_log", "id": 1102, "sub": "", "n": 1, "age": 3},
                      {"log": "security_log", "id": 4732, "sub": "admin", "n": 1, "age": 5},
                      {"log": "system_log", "id": 7045, "sub": "", "n": 2, "age": 9}, {"log": "security_log", "id": 7045, "sub": "", "n": 1, "age": 1},
                      {"log": "bogus", "id": 1, "n": 1, "age": 1}, {"log": "system_log", "id": "x"}],
           "sources": [{"id": "security_log", "status": "available"}, {"id": "nonsense", "status": "available"}, {"id": "system_log", "status": "weird"}]}
    events, sources = winevents.parse(raw)
    assert {e["type"]: e["n"] for e in events} == {"audit_cleared": 1, "admin_group_add": 1, "service_installed": 2}
    assert sources == [{"id": "security_log", "status": "available"}]
    assert winevents.parse(None) == (None, None) and winevents.parse("x") == (None, None)


# ======================================================================= posture

def p2(**kw):
    base = {"uac_enabled": True, "secure_boot": True, "secure_boot_supported": True, "bitlocker": "on", "tpm_present": True, "tpm_ready": True,
            "smartscreen": "on", "rdp_nla": True, "remote_services": [], "defender_tamper": True, "defender_cfa": False,
            "shadow_copies": 2, "restore_point_age_days": 3, "updates": {"last_hotfix_age_days": 10, "reboot_pending": False}}
    base.update(kw)
    return base


def rows(s):
    return {r["id"]: r for r in posture.assess(s)}


def test_an_unreadable_setting_is_unknown_never_healthy():
    s = snap(posture2=p2(bitlocker=None, tpm_present=None, shadow_copies=None, restore_point_age_days=None),
             accounts={"admins_n": 1, "admins_fp": "0" * 16})
    s["agent"]["is_admin"] = False
    r = rows(s)
    for cid in ("bitlocker", "tpm", "backup"):
        assert r[cid]["status"] == "unknown" and r[cid]["needs"] == "administrator" and r[cid]["remediation"], cid
    assert r["agent_permissions"]["status"] == "warning" and "BitLocker" in r["agent_permissions"]["evidence"] or "Disk encryption" in r["agent_permissions"]["evidence"]


def test_each_check_has_a_status_evidence_reason_and_fix_when_not_healthy():
    s = snap(posture2=p2(bitlocker="off", uac_enabled=False, secure_boot=False, smartscreen="off", defender_tamper=False,
                         updates={"last_hotfix_age_days": 120, "reboot_pending": True}, remote_services=["WinRM"], shadow_copies=0, restore_point_age_days=200),
             accounts={"admins_n": 5, "admins_fp": "1" * 16})
    r = rows(s)
    want = {"bitlocker": "failed", "uac": "failed", "secure_boot": "failed", "smartscreen": "warning", "defender_tamper": "warning",
            "windows_updates": "failed", "remote_services": "warning", "backup": "warning", "local_admins": "warning", "tpm": "healthy"}
    for cid, st in want.items():
        assert r[cid]["status"] == st, (cid, r[cid])
        assert r[cid]["why"] and r[cid]["evidence"]
        if st != "healthy":
            assert r[cid]["remediation"], cid
    assert all(x["status"] in posture.STATUSES for x in r.values())


def test_legacy_boot_and_non_windows_are_unsupported_not_failed():
    r = rows(snap(posture2=p2(secure_boot=None, secure_boot_supported=False)))
    assert r["secure_boot"]["status"] == "unsupported"
    s = snap()
    s["agent"]["platform"] = "linux"
    s["posture"] = {}
    r = rows(s)
    assert r["bitlocker"]["status"] == "unsupported" and r["agent_permissions"]["status"] == "unsupported"


def test_failed_posture_raises_a_finding_and_a_measured_fix_resolves_it(ctx):
    put(ctx, snap(posture2=p2(bitlocker="off", uac_enabled=False), accounts={"admins_n": 1, "admins_fp": "0" * 16}), 30)
    f = {x["key"]: x for x in by_rule(ctx, "posture_fail")}
    assert set(f) == {"bitlocker", "uac"} and f["uac"]["severity"] == "high" and f["bitlocker"]["severity"] == "medium"
    put(ctx, snap(posture2=p2(bitlocker=None, uac_enabled=True), accounts={"admins_n": 1, "admins_fp": "0" * 16}), 60)
    f = {x["key"]: x["status"] for x in by_rule(ctx, "posture_fail")}
    assert f == {"bitlocker": "open", "uac": "resolved"}    # unreadable is not fixed; read-and-fine is
    put(ctx, snap(posture2=p2(bitlocker="on"), accounts={"admins_n": 1, "admins_fp": "0" * 16}), 90)
    assert {x["status"] for x in by_rule(ctx, "posture_fail")} == {"resolved"}


def test_posture_findings_are_skipped_when_the_group_was_not_measured(ctx):
    s = snap(posture2=p2(bitlocker="off"))
    s["coverage"]["posture2"] = False
    put(ctx, s, 30)
    assert by_rule(ctx, "posture_fail") == []


def test_the_posture_collector_output_is_reduced_to_the_wire_model():
    from telemetry.security_models import Posture2In
    out = posture.parse({"os_caption": "Microsoft Windows 11 Pro", "os_build": "26100", "secure_boot": True, "bitlocker": "weird", "smartscreen": "off",
                         "remote_services": "WinRM", "shadow_copies": 3, "evil": "x", "updates": {"last_hotfix_age_days": 12, "reboot_pending": False, "junk": 1}})
    assert out["remote_services"] == ["WinRM"] and "bitlocker" not in out and "evil" not in out
    Posture2In.model_validate(out)
    assert posture.parse({}) is None and posture.parse("x") is None


# ======================================================================= network

def net(**kw):
    d = {"gateway_ip": "192.168.1.1", "gateway_mac": "a" * 16, "dns": ["192.168.1.1"], "proxy": "none", "vpn": False, "wifi": True}
    d.update(kw)
    return d


def test_a_proxy_in_place_when_monitoring_began_is_learned_and_a_new_one_is_a_finding(ctx):
    put(ctx, snap(net=net(proxy="local")), 10)
    assert by_rule(ctx, "proxy_changed") == []
    put(ctx, snap(net=net(proxy="public")), 700)
    f = by_rule(ctx, "proxy_changed")
    assert len(f) == 1 and f[0]["severity"] == "medium" and f[0]["can_mark_safe"]
    put(ctx, snap(net=net(proxy="none")), 760)
    assert by_rule(ctx, "proxy_changed")[0]["status"] == "resolved"


def test_marking_a_proxy_safe_stops_it_coming_back(ctx):
    put(ctx, snap(net=net()), 10)
    put(ctx, snap(net=net(proxy="auto_config")), 700)
    fid = by_rule(ctx, "proxy_changed")[0]["id"]
    assert store.act(ctx, "dev-a", fid, "safe", now=at(710))["status"] == "safe"
    put(ctx, snap(net=net(proxy="none")), 740)
    put(ctx, snap(net=net(proxy="auto_config")), 780)
    assert by_rule(ctx, "proxy_changed")[0]["status"] == "safe"


def test_the_router_fingerprint_changing_while_on_the_same_network_is_flagged(ctx):
    put(ctx, snap(net=net()), 700)
    put(ctx, snap(net=net(gateway_mac="b" * 16)), 730)
    f = by_rule(ctx, "gateway_mac_changed")
    assert len(f) == 1 and f[0]["severity"] == "medium" and f[0]["confidence"] == "medium"


def test_moving_to_another_network_is_not_flagged(ctx):
    put(ctx, snap(net=net()), 700)
    put(ctx, snap(net=net(gateway_ip="172.20.10.1", gateway_mac="c" * 16, dns=["172.20.10.1"])), 730)   # phone hotspot
    put(ctx, snap(net=net(gateway_mac="d" * 16)), 5000)                                                   # back home after a long gap
    assert by_rule(ctx, "gateway_mac_changed") == [] and by_rule(ctx, "dns_changed") == []


def test_an_unexpected_dns_server_on_the_same_network_is_flagged_and_a_known_resolver_is_lower(ctx):
    put(ctx, snap(net=net()), 700)
    put(ctx, snap(net=net(dns=["192.168.1.1", "185.228.168.9"])), 730)
    f = by_rule(ctx, "dns_changed")
    assert len(f) == 1 and f[0]["severity"] == "medium"
    put(ctx, snap(net=net(dns=["1.1.1.1"])), 760)
    assert by_rule(ctx, "dns_changed")[0]["count"] == 2


def test_a_known_resolver_alone_is_a_low_finding(ctx):
    put(ctx, snap(net=net()), 700)
    put(ctx, snap(net=net(dns=["1.1.1.1"])), 730)
    assert by_rule(ctx, "dns_changed")[0]["severity"] == "low"


def test_outbound_connections_are_named_only_for_risky_programs_and_rated_by_risk(ctx):
    out = [{"proc": "dropper.exe", "dest": "93.184.216.34", "port": 443, "n": 2, "loc": "temp", "sig": "unsigned"},
           {"proc": "tampered.exe", "dest": "93.184.216.35", "port": 80, "n": 1, "loc": "other", "sig": "invalid"},
           {"proc": "updater.exe", "dest": "93.184.216.36", "port": 443, "n": 1, "loc": "downloads", "sig": "signed"},
           {"proc": "tool.exe", "dest": "93.184.216.37", "port": 443, "n": 1, "loc": "program_files", "sig": "unsigned"}]
    put(ctx, snap(net=net(outbound=out)), 700)
    f = {x["key"]: x["severity"] for x in by_rule(ctx, "outbound_risky")}
    assert f == {"dropper.exe>93.184.216.34:443": "medium", "tampered.exe>93.184.216.35:80": "high", "updater.exe>93.184.216.36:443": "low"}


def test_the_proxy_class_reduces_an_address_on_the_laptop():
    from telemetry import netwatch
    assert netwatch.proxy_kind(0, "x", False) == "none" and netwatch.proxy_kind(0, "", True) == "auto_config"
    assert netwatch.proxy_kind(1, "127.0.0.1:8888", False) == "local" and netwatch.proxy_kind(1, "localhost:7890", False) == "local"
    assert netwatch.proxy_kind(1, "192.168.0.9:3128", False) == "private" and netwatch.proxy_kind(1, "http=203.0.113.9:80;https=203.0.113.9:80", False) == "public"
    assert netwatch.proxy_kind(1, "proxy.corp.example:8080", False) == "public" and netwatch.proxy_kind("junk", "", False) is None
    p = netwatch.parse({"gateway_ip": "192.168.1.1", "mac": "AA-BB-CC-DD-EE-FF", "dns": ["8.8.8.8", "bad"], "proxy_enable": 1, "proxy_server": "10.0.0.1:80", "vpn": True})
    assert p["gateway_mac"] == netwatch.mac_fp("aa:bb:cc:dd:ee:ff") and len(p["gateway_mac"]) == 16 and "AA" not in json.dumps(p)
    assert p["dns"] == ["8.8.8.8"] and p["proxy"] == "private"
    assert "gateway_ip" not in netwatch.parse({"gateway_ip": "8.8.8.8", "vpn": False})   # a public gateway address is dropped


# ======================================================================= USB and administrators

def test_a_usb_drive_present_at_the_start_is_learned_and_a_new_one_is_flagged(ctx):
    put(ctx, snap(usb={"devices": [{"id": "aaaaaaaa", "kind": "storage"}]}), 10)
    assert by_rule(ctx, "usb_new") == []
    put(ctx, snap(usb={"devices": [{"id": "aaaaaaaa", "kind": "storage"}, {"id": "bbbbbbbb", "kind": "storage"}, {"id": "cccccccc", "kind": "other"}]}), 700)
    f = by_rule(ctx, "usb_new")
    assert [x["key"] for x in f] == ["usb:bbbbbbbb"] and f[0]["severity"] == "low"


def test_a_change_in_the_administrators_group_is_flagged_after_learning(ctx):
    put(ctx, snap(accounts={"admins_n": 2, "admins_fp": "a" * 16}), 10)
    put(ctx, snap(accounts={"admins_n": 2, "admins_fp": "a" * 16}), 700)
    assert by_rule(ctx, "admins_changed") == []
    put(ctx, snap(accounts={"admins_n": 3, "admins_fp": "b" * 16}), 760)
    f = by_rule(ctx, "admins_changed")
    assert len(f) == 1 and f[0]["severity"] == "high" and "3" in f[0]["summary"] and f[0]["can_mark_safe"]


# ======================================================================= the wire format (HTTP)

@pytest.fixture
def server(tmp_path):
    c = TestClient(create_app(tmp_path, KEY))
    peer = c.post("/api/admin/peers", json={"username": "u", "device_id": "dev-a"}, headers=H).json()["device_key"]
    return c, tmp_path / "telemetry_context.db", {"x-api-key": peer}


def allow(c):
    return c.put("/api/security/consent", json={"device_id": "dev-a", "accepted": True, "version": security.NOTICE_VERSION}, headers=H)


def body(**kw):
    s = snap(**kw)
    return {"device_id": "dev-a", **s}


def test_an_older_sampler_without_the_new_sections_still_validates(server):
    c, _, peer = server
    allow(c)
    old = {"device_id": "dev-a", "posture": {"defender_realtime": True}, "coverage": {"posture": True}}
    assert c.post("/api/security/ingest", json=old, headers=peer).status_code == 200


def test_notice_v1_consent_no_longer_counts_and_the_notice_lists_the_new_collection(server):
    c, db, peer = server
    allow(c)
    with sqlite3.connect(db) as cx:
        cx.execute("UPDATE security_consent SET version=1")
    assert c.post("/api/security/ingest", json=body(), headers=peer).status_code == 403
    assert c.get("/api/security/consent?device_id=dev-a", headers=H).json()["needs_update"] is True
    n = c.get("/api/security/privacy", headers=H).json()
    assert n["version"] == 3 and any("file" in x.lower() and "extension" in x.lower() for x in n["collects"])
    assert any("file names" in x.lower() or "names of files" in x.lower() for x in n["never"])


@pytest.mark.parametrize("bad", [
    {"files": [win(0, 0, path="C:\\Users\\bob\\secret.docx")]},                                             # a path smuggled into a window
    {"files": [win(0, 0, exts=[{"ext": "../../etc", "n": 1}])]},                                           # an extension that is really a path
    {"files": [win(0, 0, writers=[{"proc": "a;b/c", "mb": 1}])]},                                           # a program name with slashes
    {"events": [{"type": "format_c", "n": 1, "age_min": 0}]},                                              # unknown event type
    {"events": [{"type": "audit_cleared", "n": 1, "age_min": 0, "message": "text"}]},                       # free text
    {"eventsrc": [{"id": "security_log", "status": "ok-ish"}]},
    {"net": {"outbound": [{"proc": "a.exe", "dest": "192.168.1.5", "port": 80}]}},                          # a private address is not an outside server
    {"net": {"gateway_ip": "8.8.8.8"}}, {"net": {"gateway_mac": "AA:BB:CC:DD:EE:FF"}}, {"net": {"dns": ["not-an-ip"]}},
    {"usb": {"devices": [{"id": "SERIAL-1234", "kind": "storage"}]}}, {"accounts": {"admins_n": 1, "admins_fp": "alice,bob"}},
    {"posture2": {"os_caption": "Win\x00dows"}}, {"posture2": {"bitlocker": "maybe"}}, {"agent": {"version": "1", "platform": "plan9"}},
    {"posture2": {"secret": "x"}}, {"agent": {"version": "1", "platform": "win32", "hostname": "BOBS-PC"}},
])
def test_the_new_sections_reject_free_text_paths_and_unknown_fields(server, bad):
    c, _, peer = server
    allow(c)
    s = body()
    s.update(bad)
    r = c.post("/api/security/ingest", json=s, headers=peer)
    assert r.status_code == 422, r.text
    assert "secret.docx" not in r.text and "BOBS-PC" not in r.text    # the answer never echoes the submitted value


def test_a_full_v2_snapshot_is_accepted_and_findings_are_visible_through_the_api(server):
    c, _, peer = server
    allow(c)
    start = datetime.now(timezone.utc) - timedelta(seconds=70)    # the API judges against the real clock
    files = [dict(win(i, 0, created=20, modified=100, renamed=120, dirs=12, exts=[{"ext": "locked", "n": 120}], double_ext=120), start=iso(start + timedelta(seconds=10 * i))) for i in range(6)]
    s = body(files=files,
             events=[ev("admin_group_add")], posture2=p2(bitlocker="off"), accounts={"admins_n": 2, "admins_fp": "a" * 16},
             net=net(), usb={"devices": []}, eventsrc=[{"id": "system_log", "status": "available"}])
    r = c.post("/api/security/ingest", json=s, headers=peer)
    assert r.status_code == 200, r.text
    fs = c.get("/api/security/findings?device_id=dev-a", headers=H).json()["findings"]
    assert {f["rule"] for f in fs} >= {"file_burst", "win_event", "posture_fail"}


def test_the_event_sources_doc_names_every_event_type_and_log_the_code_knows():
    doc = (Path(__file__).resolve().parents[1] / "docs" / "EVENT_SOURCES.md").read_text(encoding="utf-8")
    missing = [x for x in list(winevents.SEVERITY) + list(winevents.LOG_NAMES.values()) if x not in doc]
    assert not missing, f"docs/EVENT_SOURCES.md does not mention: {missing}"
