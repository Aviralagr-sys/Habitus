"""
Security sampler: what it reads, what it never reads, and that it stays silent without consent.
Everything Windows-specific is faked (processes, connections, registry, PowerShell), so this runs anywhere.
Run: PYTHONPATH=src:. python -m pytest tests/test_security_sampler.py
"""
from collections import namedtuple
import json
from pathlib import Path

import pytest

from telemetry import security, security_sampler as ss
from telemetry.security_api import SnapshotIn

Addr = namedtuple("Addr", "ip port")
Conn = namedtuple("Conn", "fd family type laddr raddr status pid")


def classify(path):
    p = path.lower().replace("/", "\\")
    if "\\temp\\" in p:
        return "temp"
    if "\\downloads\\" in p:
        return "downloads"
    if p.startswith("c:\\windows"):
        return "system"
    if p.startswith("c:\\program files"):
        return "program_files"
    if p.startswith("c:\\users"):
        return "user_profile"
    return "other"


class P:
    def __init__(self, pid, name, ppid=1):
        self.info = {"pid": pid, "name": name, "ppid": ppid}


class FakePs:
    """Just enough psutil: a process table, a connection table, and exe paths."""
    def __init__(self, procs=(), conns=(), exes=None):
        self.procs, self.conns, self.exes = list(procs), list(conns), exes or {}
        self.calls = []

    def process_iter(self, attrs=None):
        self.calls.append("process_iter")
        return iter(self.procs)

    def net_connections(self, kind="inet"):
        self.calls.append("net_connections")
        return list(self.conns)

    def Process(self, pid):
        exes = self.exes

        class _P:
            def exe(self_inner):
                if pid not in exes:
                    raise PermissionError("access denied")
                return exes[pid]
        return _P()


class Sigs:
    def __init__(self, table=None, default="unknown"):
        self.table, self.default = table or {}, default

    def get_signature_status(self, path):
        return self.table.get(path.lower(), self.default)


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def tick(self, s):
        self.t += s


def collector(ps=None, runner=None, winreg=False, sig=None, clock=None, env=None, windows=True):
    return ss.SecurityCollector(ps=ps or FakePs(), runner=runner or (lambda s: None), winreg=winreg, sig=sig or Sigs(),
                                clock=clock or Clock(), env=env or {"APPDATA": "/nonexistent", "PROGRAMDATA": "/nonexistent"},
                                classify=classify, is_windows=windows, ext_watcher_factory=lambda: None)   # tests never watch real folders


# ======================================================================= command lines -> program names

@pytest.mark.parametrize("cmd,expected", [
    ('"C:\\Program Files\\App\\app.exe" --background --token=abc', "C:\\Program Files\\App\\app.exe"),
    ("C:\\Users\\bob\\AppData\\Local\\x.exe /silent", "C:\\Users\\bob\\AppData\\Local\\x.exe"),
    ("C:\\Program Files\\My App\\my app.exe -x", "C:\\Program Files\\My App\\my app.exe"),
    ("%windir%\\system32\\cmd.exe /c evil", "C:\\Windows\\system32\\cmd.exe"),
    ("C:\\Users\\bob\\Start Menu\\Programs\\Startup\\run.bat", "C:\\Users\\bob\\Start Menu\\Programs\\Startup\\run.bat"),
    ("powershell.exe", "powershell.exe"),
    ("", ""), (None, ""), ("not a program", ""),
])
def test_exe_from_command(cmd, expected):
    assert ss.exe_from_command(cmd, {"windir": "C:\\Windows"}) == expected


# ======================================================================= every 5 seconds

def test_only_a_shell_started_by_a_document_or_browser_is_reported():
    ps = FakePs(procs=[P(1, "explorer.exe", 0), P(2, "WINWORD.EXE", 1), P(3, "powershell.exe", 2), P(4, "cmd.exe", 1),
                       P(5, "chrome.exe", 1), P(6, "notepad.exe", 5), P(7, "cmd.exe", 5), P(8, "cmd.exe", 999), P(9, "powershell.exe", 5)])
    c = collector(ps)
    c.scan_fast()
    assert c.snapshot("d")["chains"] == [{"parent": "WINWORD.EXE", "child": "powershell.exe"}, {"parent": "chrome.exe", "child": "powershell.exe"}]


def test_a_chain_is_remembered_for_fifteen_minutes_after_the_shell_exits():
    clock, ps = Clock(), FakePs(procs=[P(2, "excel.exe"), P(3, "cmd.exe", 2)])
    c = collector(ps, clock=clock)
    c.scan_fast()
    ps.procs = []   # the shell has exited
    clock.tick(600)
    c.scan_fast()
    assert len(c.snapshot("d")["chains"]) == 1
    clock.tick(400)
    c.scan_fast()
    assert c.snapshot("d")["chains"] == []


def test_listeners_report_reachability_not_just_existence():
    ps = FakePs(procs=[P(10, "node.exe"), P(11, "srv.exe"), P(12, "dns.exe")], exes={10: "C:\\Program Files\\nodejs\\node.exe", 11: "C:\\Users\\bob\\Temp\\x\\srv.exe"},
                conns=[Conn(0, 2, 1, Addr("127.0.0.1", 3000), (), "LISTEN", 10), Conn(0, 2, 1, Addr("0.0.0.0", 8080), (), "LISTEN", 11),
                       Conn(0, 2, 2, Addr("0.0.0.0", 5353), (), "NONE", 12), Conn(0, 2, 1, Addr("::", 445), (), "LISTEN", 999)])
    c = collector(ps, sig=Sigs({"c:\\users\\bob\\temp\\x\\srv.exe": "unsigned"}))
    c.scan_fast()
    got = {(l["proc"], l["port"]): l for l in c.snapshot("d")["listeners"]}
    assert set(got) == {("node.exe", 3000), ("srv.exe", 8080)}      # udp ignored; a pid with no name is skipped
    assert got[("node.exe", 3000)]["exposed"] is False and got[("srv.exe", 8080)]["exposed"] is True
    assert got[("srv.exe", 8080)]["loc"] == "temp" and got[("srv.exe", 8080)]["sig"] == "unsigned"


def _beacon_world(period_s, scans, sig, path="C:\\Users\\bob\\AppData\\svc.exe", ip="93.184.216.34"):
    """A program that opens a fresh connection every `period_s`, seen by a 5 s scanner."""
    clock = Clock()
    ps = FakePs(procs=[P(20, "svc.exe")], exes={20: path})
    c = collector(ps, sig=Sigs(default=sig), clock=clock)
    c.scan_fast()                                             # prime: connections already open are not "new"
    port = 50000
    for _ in range(scans):
        port += 1
        ps.conns = [Conn(0, 2, 1, Addr("192.168.1.5", port), Addr(ip, 443), "ESTABLISHED", 20)]
        c.scan_fast()
        ps.conns = []
        for _ in range(int(period_s // 5) - 1):
            clock.tick(5)
            c.scan_fast()
        clock.tick(5)
    return c


def test_a_steady_rhythm_from_an_unsigned_program_is_reported():
    b = _beacon_world(60, 9, "unsigned").snapshot("d")["beacons"]
    assert len(b) == 1 and b[0]["proc"] == "svc.exe" and b[0]["dest"] == "93.184.216.34" and b[0]["port"] == 443
    assert b[0]["interval_s"] == pytest.approx(60, abs=1) and b[0]["sig"] == "unsigned" and b[0]["loc"] == "user_profile"


def test_the_same_rhythm_from_a_signed_program_is_ignored():
    assert _beacon_world(60, 9, "signed", path="C:\\Program Files\\App\\svc.exe").snapshot("d")["beacons"] == []
    assert _beacon_world(60, 9, "unknown").snapshot("d")["beacons"] == []     # not yet checked: never accuse


def test_a_program_from_temp_is_judged_even_before_its_signature_is_known():
    assert len(_beacon_world(60, 9, "unknown", path="C:\\Users\\bob\\AppData\\Local\\Temp\\svc.exe").snapshot("d")["beacons"]) == 1


def test_a_connection_that_stays_open_is_not_a_rhythm():
    clock, ps = Clock(), FakePs(procs=[P(20, "svc.exe")], exes={20: "C:\\Users\\bob\\svc.exe"})
    c = collector(ps, sig=Sigs(default="unsigned"), clock=clock)
    ps.conns = [Conn(0, 2, 1, Addr("192.168.1.5", 50000), Addr("93.184.216.34", 443), "ESTABLISHED", 20)]
    for _ in range(100):
        c.scan_fast()
        clock.tick(5)
    assert c.snapshot("d")["beacons"] == [] and c._arrivals == {}


def test_local_and_private_destinations_are_never_tracked():
    for ip in ("127.0.0.1", "192.168.1.1", "10.0.0.8", "169.254.1.1"):
        assert _beacon_world(60, 9, "unsigned", ip=ip).snapshot("d")["beacons"] == []


def test_an_irregular_rhythm_is_not_reported():
    clock = Clock()
    ps = FakePs(procs=[P(20, "svc.exe")], exes={20: "C:\\Users\\bob\\svc.exe"})
    c = collector(ps, sig=Sigs(default="unsigned"), clock=clock)
    c.scan_fast()
    for i, gap in enumerate([35, 140, 25, 300, 60, 45, 220, 30, 90]):
        ps.conns = [Conn(0, 2, 1, Addr("192.168.1.5", 50000 + i), Addr("93.184.216.34", 443), "ESTABLISHED", 20)]
        c.scan_fast()
        ps.conns = []
        for _ in range(gap // 5):
            clock.tick(5)
            c.scan_fast()
    assert c.snapshot("d")["beacons"] == []


def test_a_failing_scan_degrades_to_not_checked_instead_of_crashing():
    class Broken(FakePs):
        def process_iter(self, attrs=None):
            raise RuntimeError("boom")

        def net_connections(self, kind="inet"):
            raise PermissionError("denied")
    c = collector(Broken())
    c.scan_fast()
    cov = c.snapshot("d")["coverage"]
    assert cov["chains"] is False and cov["listeners"] is False and cov["beacons"] is False


# ======================================================================= every 5 minutes

PS_OUT = json.dumps({
    "defender": {"realtime": False, "sig_age": 12, "mode": "Normal"},
    "firewall": [{"name": "Domain", "enabled": True}, {"name": "Private", "enabled": True}, {"name": "Public", "enabled": False}, {"name": "Weird", "enabled": True}],
    "events": {"id": 1116, "age": 7, "threat": "Trojan:Win32/Wacatac.B!ml"},
    "failed": None,
    "tasks": [{"name": "Backup", "exe": "C:\\Program Files\\Backup\\b.exe"}, {"name": "Sneaky", "exe": "powershell.exe"}],
    "services": {"name": "VendorSvc", "exe": "\"C:\\Program Files\\Vendor\\svc.exe\" -k group"},
})


class FakeKey:
    def __init__(self, values):
        self.values = values

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class FakeWinreg:
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE = "HKCU", "HKLM"

    def __init__(self, keys, rdp_deny=1):
        self.keys, self.rdp_deny = keys, rdp_deny

    def OpenKey(self, hive, sub):
        if "Terminal Server" in sub:
            return FakeKey([("fDenyTSConnections", self.rdp_deny)])
        if (hive, sub) not in self.keys:
            raise OSError("no such key")
        return FakeKey(self.keys[(hive, sub)])

    def EnumValue(self, key, i):
        if i >= len(key.values):
            raise OSError("no more")
        n, v = key.values[i]
        return n, v, 1

    def QueryValueEx(self, key, name):
        return dict(key.values)[name], 1


RUN = r"Software\Microsoft\Windows\CurrentVersion\Run"
WINREG = FakeWinreg({("HKCU", RUN): [("Updater", '"C:\\Users\\bob\\AppData\\Local\\Temp\\upd.exe" --secret-token=abc123'),
                                     ("OneDrive", '"C:\\Program Files\\Microsoft OneDrive\\OneDrive.exe" /background')]})


def slow_collector(**kw):
    return collector(runner=lambda s: "some banner\n" + PS_OUT, winreg=WINREG, sig=Sigs({"c:\\program files\\microsoft onedrive\\onedrive.exe": "signed"}), **kw)


def test_the_slow_scan_builds_the_whole_picture():
    c = slow_collector()
    c.scan_slow()
    s = c.snapshot("d")
    assert s["posture"] == {"defender_realtime": False, "defender_sig_age_days": 12, "rdp_enabled": False,
                            "firewall": {"domain": True, "private": True, "public": False}}   # the odd profile name is dropped
    assert s["defender_events"] == [{"id": 1116, "age_min": 7, "threat": "Trojan:Win32/Wacatac.B!ml"}]   # a single object, not a list
    assert s["failed_logons"] is None and s["coverage"]["failed_logons"] is False and s["coverage"]["posture"] is True
    by = {e["name"]: e for e in s["persistence"]}
    assert set(by) == {"Updater", "OneDrive", "Backup", "Sneaky", "VendorSvc"}
    assert by["Updater"] == {"kind": "run_key", "name": "Updater", "exe": "upd.exe", "loc": "temp", "sig": "unknown"}
    assert by["OneDrive"]["sig"] == "signed" and by["OneDrive"]["loc"] == "program_files"
    assert by["Sneaky"]["exe"] == "powershell.exe" and by["VendorSvc"]["kind"] == "service"
    assert s["coverage"]["persistence"] is True and s["coverage"]["defender_events"] is True


def test_the_snapshot_passes_the_servers_schema_and_leaks_nothing_it_should_not():
    c = slow_collector()
    c.scan_slow()
    ps = c.ps
    ps.procs, ps.exes = [P(1, "winword.exe"), P(2, "powershell.exe", 1), P(10, "srv.exe")], {10: "C:\\Users\\bob\\Downloads\\srv.exe"}
    ps.conns = [Conn(0, 2, 1, Addr("0.0.0.0", 8080), (), "LISTEN", 10)]
    c.scan_fast()
    s = c.snapshot("laptop-1")
    SnapshotIn.model_validate(s)
    dump = json.dumps(s)
    for forbidden in ("\\", "C:", "secret", "abc123", "--", "Users", "bob", "http"):
        assert forbidden not in dump, forbidden


def test_another_antivirus_in_charge_is_not_reported_as_protection_off():
    out = json.loads(PS_OUT)
    out["defender"]["mode"] = "Passive"
    c = collector(runner=lambda s: json.dumps(out), winreg=WINREG)
    c.scan_slow()
    assert c.snapshot("d")["posture"]["defender_realtime"] is None


@pytest.mark.parametrize("runner", [lambda s: None, lambda s: "", lambda s: "not json at all", lambda s: "{broken",
                                    lambda s: json.dumps({"defender": None, "firewall": None, "events": None, "failed": None, "tasks": None, "services": None})])
def test_a_failing_powershell_means_not_checked_never_a_false_alarm(runner):
    c = collector(runner=runner)
    c.scan_slow()
    s = c.snapshot("d")
    SnapshotIn.model_validate(s)
    assert s["posture"] == {} and s["persistence"] == [] and s["defender_events"] == [] and s["failed_logons"] is None
    assert not any(s["coverage"][k] for k in ("posture", "persistence", "defender_events", "failed_logons"))
    dets, _ = security.evaluate(s, {"persistence": set(), "listeners": set()}, False)
    assert dets == []


def test_off_windows_nothing_is_read_and_nothing_is_claimed():
    calls = []
    c = collector(runner=lambda s: calls.append(s), windows=False)
    c.scan_slow()
    assert calls == [] and c.snapshot("d")["coverage"]["posture"] is False


def test_a_script_in_the_startup_folder_is_reported_by_name_only(tmp_path):
    d = tmp_path / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
    d.mkdir(parents=True)
    (d / "run.bat").write_text("secret contents")
    (d / "desktop.ini").write_text("")
    c = collector(runner=lambda s: PS_OUT, winreg=FakeWinreg({}), env={"APPDATA": str(tmp_path), "PROGRAMDATA": str(tmp_path / "nope")})
    c.scan_slow()
    e = [x for x in c.snapshot("d")["persistence"] if x["kind"] == "startup_folder"]
    assert len(e) == 1 and e[0]["name"] == "run" and e[0]["exe"] == "run.bat"
    assert "secret" not in json.dumps(c.snapshot("d"))


def test_a_shortcut_in_the_startup_folder_is_never_called_badly_signed(tmp_path):
    d = tmp_path / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
    d.mkdir(parents=True)
    (d / "Send to OneNote.lnk").write_text("")
    c = collector(runner=lambda s: PS_OUT, winreg=FakeWinreg({}), sig=Sigs(default="invalid"),
                  env={"APPDATA": str(tmp_path), "PROGRAMDATA": str(tmp_path / "nope")})
    c.scan_slow()
    e = [x for x in c.snapshot("d")["persistence"] if x["kind"] == "startup_folder"]
    assert len(e) == 1 and e[0]["exe"].endswith(".lnk") and e[0]["sig"] == "unknown"   # a shortcut can't be signed; "invalid" was a false alarm


def test_signatures_that_resolve_later_are_filled_in():
    sig = Sigs()
    c = collector(runner=lambda s: PS_OUT, winreg=WINREG, sig=sig)
    c.scan_slow()
    assert {e["name"]: e["sig"] for e in c.snapshot("d")["persistence"]}["OneDrive"] == "unknown"
    sig.table["c:\\program files\\microsoft onedrive\\onedrive.exe"] = "signed"   # the background check finished
    assert {e["name"]: e["sig"] for e in c.snapshot("d")["persistence"]}["OneDrive"] == "signed"


def test_end_to_end_with_the_server_rules():
    """What the fake laptop reports is judged by the real detectors."""
    c = slow_collector()
    c.scan_slow()
    c.ps.procs = [P(1, "outlook.exe"), P(2, "mshta.exe", 1)]
    c.scan_fast()
    dets, absorb = security.evaluate(c.snapshot("d"), {"persistence": set(), "listeners": set()}, learning=True)
    got = {(d["rule"], d["severity"]) for d in dets}
    assert ("defender_off", "high") in got and ("firewall_off", "high") in got and ("suspicious_chain", "high") in got
    assert ("defender_detection", "high") in got and ("defender_stale", "low") in got
    assert ("persistence_new", "high") in got                         # the Temp program is flagged even while learning
    assert absorb["persistence"] and not any(k.startswith("run_key:Updater") for k in absorb["persistence"])


# ======================================================================= consent and the loop

class Http:
    def __init__(self, consent=True, post_status=200):
        self.consent, self.post_status, self.posted, self.consent_checks = consent, post_status, [], 0

    def get(self, url, params=None, headers=None, timeout=None):
        R = namedtuple("R", "status_code json")
        if url.endswith("/agent/tasks"):
            self.task_polls = getattr(self, "task_polls", 0) + 1
            return R(200, lambda: {"tasks": getattr(self, "tasks", [])})
        self.consent_checks += 1
        if self.consent is None:
            raise ConnectionError("server down")
        return R(200, lambda: {"accepted": self.consent})

    def post(self, url, json=None, headers=None, timeout=None):
        self.posted.append((url, json))
        return namedtuple("R", "status_code")(self.post_status)


def test_nothing_is_read_while_consent_is_off():
    ps = FakePs(procs=[P(1, "winword.exe")])
    ran = []
    c = collector(ps, runner=lambda s: ran.append(s))
    http = Http(consent=False)
    assert ss.run("http://x", "k", "d", once=True, collector=c, http=http) == 0
    assert ps.calls == [] and ran == [] and http.posted == []


def test_an_unreachable_server_counts_as_no():
    ps = FakePs()
    http = Http(consent=None)
    assert ss.run("http://x", "k", "d", once=True, collector=collector(ps), http=http) == 0
    assert ps.calls == [] and http.posted == []


def test_with_consent_it_scans_and_posts_a_valid_snapshot():
    http = Http()
    c = slow_collector()
    assert ss.run("http://x/", "k", "dev-a", once=True, collector=c, http=http, clock=Clock()) == 1
    url, body = http.posted[0]
    assert url == "http://x/api/security/ingest" and body["device_id"] == "dev-a"
    SnapshotIn.model_validate(body)


def test_withdrawn_consent_between_check_and_post_stops_it():
    http = Http(post_status=403)
    clock, sleeps = Clock(), []

    def sleep(s):
        sleeps.append(s)
        clock.tick(s)
        if len(sleeps) >= 4:
            raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        ss.run("http://x", "k", "d", collector=collector(runner=lambda s: PS_OUT, winreg=WINREG), http=http, sleep=sleep, clock=clock)
    assert len(http.posted) == 1                      # after the 403 it stopped posting until the next consent check
    assert http.consent_checks >= 1


def test_it_posts_every_30_seconds_and_rechecks_consent_every_15():
    http, clock = Http(), Clock()
    n = {"i": 0}

    def sleep(s):
        n["i"] += 1
        clock.tick(s)
        if n["i"] >= 13:                              # 65 simulated seconds
            raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        ss.run("http://x", "k", "d", collector=collector(runner=lambda s: PS_OUT, winreg=WINREG, clock=clock), http=http, sleep=sleep, clock=clock)
    assert len(http.posted) == 3 and http.consent_checks == 5


def test_dry_run_returns_a_valid_snapshot_and_sends_nothing():
    c = slow_collector()
    snap = ss.dry_run("laptop-1", collector=c, sleep=lambda s: None)
    SnapshotIn.model_validate(snap)
    assert snap["device_id"] == "laptop-1" and snap["persistence"]


def test_cli_needs_a_key(capsys, monkeypatch):
    monkeypatch.delenv("TELEMETRY_API_KEY", raising=False)
    assert ss.main(["--device-id", "d", "--once"]) == 2


def test_the_module_never_asks_for_things_the_notice_says_it_does_not_read():
    src = Path(ss.__file__).read_text(encoding="utf-8")
    code = "\n".join(l for l in src.splitlines() if not l.lstrip().startswith(("#", '"""')))
    for banned in (".cmdline(", ".cwd(", ".environ(", ".open_files(", ".connections(", "GetWindowText", "MainWindowTitle",
                   "Get-Clipboard", "keylog", "screenshot"):
        assert banned not in code, banned
