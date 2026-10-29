"""
Sampler, notice v2: the folder watcher, event / posture / network / USB / admin collectors and how they are gated, acknowledged and
reduced before anything leaves. Windows, PowerShell and the file system are faked.
Run: PYTHONPATH=src:. python -m pytest tests/test_security_sampler_v2.py
"""
import json

import pytest

from telemetry import security_sampler as ss
from telemetry.security_api import SnapshotIn
from tests.test_security_sampler import Addr, Clock, Conn, FakePs, Http, P, Sigs, classify

EVENTS = {"events": [{"log": "security_log", "id": 1102, "sub": "", "n": 1, "age": 2}, {"log": "system_log", "id": 7045, "sub": "", "n": 1, "age": 4}],
          "sources": [{"id": "security_log", "status": "available"}, {"id": "system_log", "status": "available"}, {"id": "firewall_log", "status": "needs_admin"}]}
POSTURE = {"os_caption": "Microsoft Windows 11 Pro", "os_build": "26100", "secure_boot": True, "secure_boot_supported": True, "uac_enabled": True,
           "smartscreen": "on", "rdp_nla": True, "remote_services": [], "updates": {"last_hotfix_age_days": 9, "reboot_pending": False}}
NET = {"gateway_ip": "192.168.1.1", "mac": "AA-BB-CC-DD-EE-FF", "dns": ["192.168.1.1"], "proxy_enable": 0, "proxy_server": "", "pac": False, "vpn": False, "wifi": True}
USB = {"devices": [{"id": "USBSTOR\\DISK&VEN_ACME&PROD_SECRET&REV_1\\SERIAL123&0", "kind": "storage"}]}
ADMINS = {"sids": ["S-1-5-21-1-2-3-500", "S-1-5-21-1-2-3-1001"]}


def runner(fail=()):
    def run(script):
        for marker, payload in (("Get-WinEvent -ListLog", EVENTS), ("EnableLUA", POSTURE), ("Get-NetRoute", NET), ("USBSTOR", USB), ("Get-LocalGroupMember", ADMINS)):
            if marker in script:
                return None if marker in fail else json.dumps(payload)
        return "{}"
    return run


class FakeWatcher:
    def __init__(self, windows=()):
        self.pending, self.started, self.stopped, self.ticks = list(windows), 0, 0, 0
        self.running = False

    def start(self):
        self.started += 1
        self.running = True
        return True

    def stop(self):
        self.stopped += 1
        self.running = False
        self.pending.clear()

    def tick(self):
        self.ticks += 1

    def peek(self, limit=12):
        return self.pending[:limit]

    def ack(self, n):
        del self.pending[:n]

    def health(self):
        return {"running": self.running, "mode": "events", "unsent_windows": len(self.pending), "dropped_windows": 0}


def win(i=0, changes=10):
    return {"start": f"2026-10-24T12:00:{i * 10:02d}Z", "secs": 10, "created": changes, "modified": 0, "deleted": 0, "renamed": 0, "dirs": 1}


def col(watcher=None, fail=(), ps=None, clock=None, admin=True):
    c = ss.SecurityCollector(ps=ps or FakePs(), runner=runner(fail), winreg=False, sig=Sigs(), clock=clock or Clock(), env={}, classify=classify,
                             is_windows=True, ext_watcher_factory=lambda: watcher)
    c.ext.admin = admin
    return c


def scanned(c):
    c.scan_slow()
    c.ext.scan()
    c.scan_fast()
    return c


def test_the_snapshot_carries_every_new_section_and_validates():
    w = FakeWatcher([win(0), win(1)])
    c = scanned(col(w))
    c.ext.start_files()
    snap = c.snapshot("dev-a")
    SnapshotIn.model_validate(snap)
    assert len(snap["files"]) == 2 and {e["type"] for e in snap["events"]} == {"audit_cleared", "service_installed"}
    assert {s["id"]: s["status"] for s in snap["eventsrc"]}["firewall_log"] == "needs_admin"
    assert snap["posture2"]["secure_boot"] is True and snap["net"]["proxy"] == "none" and snap["accounts"]["admins_n"] == 2
    assert snap["agent"]["platform"] in ("win32", "linux", "darwin") and snap["agent"]["is_admin"] is True
    assert all(snap["coverage"][k] for k in ("files", "events", "posture2", "net", "usb", "accounts"))


def test_identifiers_are_reduced_on_the_laptop_before_they_leave():
    c = scanned(col(FakeWatcher()))
    text = json.dumps(c.snapshot("dev-a"))
    for secret in ("AA-BB-CC-DD-EE-FF", "aa:bb", "SERIAL123", "PROD_SECRET", "S-1-5-21", "USBSTOR", "ACME"):
        assert secret not in text, secret
    snap = json.loads(text)
    assert len(snap["net"]["gateway_mac"]) == 16 and len(snap["usb"]["devices"][0]["id"]) == 8 and len(snap["accounts"]["admins_fp"]) == 16


def test_a_collector_that_fails_marks_its_coverage_false_instead_of_inventing_data():
    c = scanned(col(FakeWatcher(), fail=("Get-WinEvent -ListLog", "EnableLUA", "Get-NetRoute", "USBSTOR", "Get-LocalGroupMember")))
    snap = c.snapshot("dev-a")
    SnapshotIn.model_validate(snap)
    cov = snap["coverage"]
    assert not any(cov[k] for k in ("events", "posture2", "usb", "accounts"))
    assert "posture2" not in snap and "usb" not in snap and "accounts" not in snap and snap["events"] == []
    assert snap["agent"]["sampler_errors"] >= 3


def test_off_windows_the_new_collectors_do_nothing_and_claim_nothing():
    c = ss.SecurityCollector(ps=FakePs(), runner=lambda s: pytest.fail("must not run PowerShell"), winreg=False, sig=Sigs(), clock=Clock(), env={},
                             classify=classify, is_windows=False, ext_watcher_factory=lambda: None)
    c.ext.scan()
    snap = c.snapshot("d")
    SnapshotIn.model_validate(snap)
    assert not any(snap["coverage"].get(k) for k in ("events", "posture2", "usb", "accounts"))


def test_windows_and_events_are_dropped_only_after_the_dashboard_accepted_them():
    w = FakeWatcher([win(0), win(1), win(2)])
    c = scanned(col(w))
    c.ext.start_files()
    s1 = c.snapshot("d")
    assert len(s1["files"]) == 3 and s1["events"]
    # the post failed: nothing is forgotten, the next snapshot carries the same windows and events
    s2 = c.snapshot("d")
    assert len(s2["files"]) == 3 and s2["events"] == s1["events"]
    c.sent(s2)
    s3 = c.snapshot("d")
    assert s3["files"] == [] and s3["events"] == []          # events go out once; the server also drops repeats
    assert s3["eventsrc"]                                     # source status is state, so it is always reported


def test_the_watcher_starts_only_after_consent_and_stops_and_forgets_when_it_is_withdrawn():
    w = FakeWatcher([win(0)])
    http = Http(consent=False)
    c = col(w)
    assert ss.run("http://x", "k", "d", once=True, collector=c, http=http, clock=Clock()) == 0
    assert w.started == 0 and w.ticks == 0                    # nothing is watched before Allow
    clock = Clock()
    http = Http(consent=True)
    c = col(w, clock=clock)
    n = {"i": 0}

    def sleep(s):
        n["i"] += 1
        clock.tick(s)
        if n["i"] == 2:
            http.consent = False                              # the person pressed Turn off
        if n["i"] >= 6:
            raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        ss.run("http://x", "k", "d", collector=c, http=http, sleep=sleep, clock=clock)
    assert w.started == 1 and w.stopped >= 1 and w.pending == [] and not w.running


def test_an_unreachable_server_does_not_discard_counted_activity():
    w = FakeWatcher([win(0)])
    clock = Clock()
    http = Http(consent=True)
    c = col(w, clock=clock)
    n = {"i": 0}

    def sleep(s):
        n["i"] += 1
        clock.tick(s)
        if n["i"] == 1:
            http.consent = None                               # server goes away
        if n["i"] >= 6:
            raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        ss.run("http://x", "k", "d", collector=c, http=http, sleep=sleep, clock=clock)
    assert w.stopped == 0 and w.ticks >= 3                    # still counting in memory; posting resumes when the server returns


def test_a_big_burst_is_posted_in_seconds_not_after_the_thirty_second_cycle():
    w = FakeWatcher([win(0, changes=5)])
    clock = Clock()
    http = Http()
    c = col(w, clock=clock)
    n = {"i": 0}

    def sleep(s):
        n["i"] += 1
        clock.tick(s)
        if n["i"] == 1:
            w.pending.append(win(1, changes=900))             # a burst lands 5 s after the first (quiet) post
        if n["i"] >= 4:                                       # 20 simulated seconds
            raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        ss.run("http://x", "k", "d", collector=c, http=http, sleep=sleep, clock=clock)
    assert len(http.posted) == 2 and http.posted[1][1]["files"][0]["created"] == 900    # a quiet laptop would have waited until 30 s


def test_quiet_activity_does_not_speed_up_posting():
    w = FakeWatcher([win(0, changes=5)])
    clock = Clock()
    http = Http()
    c = col(w, clock=clock)
    n = {"i": 0}

    def sleep(s):
        n["i"] += 1
        clock.tick(s)
        if n["i"] == 1:
            w.pending.append(win(1, changes=20))
        if n["i"] >= 4:
            raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        ss.run("http://x", "k", "d", collector=c, http=http, sleep=sleep, clock=clock)
    assert len(http.posted) == 1


def test_the_connection_summary_counts_without_naming_ordinary_programs():
    exes = {10: "C:\\Program Files\\Browser\\browser.exe", 11: "C:\\Users\\bob\\AppData\\Local\\Temp\\dropper.exe", 12: "C:\\Program Files\\Tool\\tool.exe"}
    conns = [Conn(1, 2, 1, Addr("192.168.1.9", 5000 + i), Addr(f"93.184.216.{i + 1}", 443), "ESTABLISHED", 10) for i in range(5)]
    conns += [Conn(1, 2, 1, Addr("192.168.1.9", 6000), Addr("93.184.216.99", 80), "ESTABLISHED", 11),
              Conn(1, 2, 1, Addr("192.168.1.9", 6001), Addr("192.168.1.20", 445), "ESTABLISHED", 12),
              Conn(1, 2, 1, Addr("127.0.0.1", 6002), Addr("127.0.0.1", 7000), "ESTABLISHED", 12),
              Conn(1, 2, 1, Addr("0.0.0.0", 8080), None, "LISTEN", 12)]
    ps = FakePs(procs=[P(10, "browser.exe"), P(11, "dropper.exe"), P(12, "tool.exe")], conns=conns, exes=exes)
    c = col(FakeWatcher(), ps=ps)
    c.sig = Sigs({"c:\\users\\bob\\appdata\\local\\temp\\dropper.exe": "unsigned", "c:\\program files\\browser\\browser.exe": "signed"})
    c.scan_slow()
    c.ext.scan()
    c.scan_fast()
    c.scan_fast()
    net = c.snapshot("d")["net"]
    assert net["conn"] == {"established": 7, "outbound_public": 6, "outbound_private": 1, "distinct_public_hosts": 6, "listening_exposed": 1}
    assert net["top"][0] == {"proc": "browser.exe", "n": 5, "hosts": 5}
    assert [(o["proc"], o["loc"], o["sig"]) for o in net["outbound"]] == [("dropper.exe", "temp", "unsigned")]    # the browser is never named with a destination
    SnapshotIn.model_validate(c.snapshot("d"))


def test_dry_run_shows_the_new_sections_and_leaves_the_watcher_stopped():
    w = FakeWatcher([win(0)])
    snap = ss.dry_run("laptop-1", collector=col(w), sleep=lambda s: None)
    SnapshotIn.model_validate(snap)
    assert snap["posture2"] and snap["files"] and w.stopped == 1 and not w.running
