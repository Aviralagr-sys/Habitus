"""
src/telemetry/security_sampler.py: the part that runs on the laptop and reports security signals.

It reports names and coarse classes only: no command lines, window titles, file paths, or file names beyond a
program's own name. A program's folder is classified in memory (system / Program Files / user profile / temp /
downloads) and then dropped. It never reads file contents, only Windows settings and logs that the person's own
account can read.

Every 5 s  : which command shells were started by documents/readers/browsers; which programs accept network
             connections; when a program opens a NEW connection to an outside server (to spot a steady rhythm).
Every 5 min: Defender and firewall state, Remote Desktop, startup entries, Defender detections, failed sign-ins.

It does nothing until the dashboard says the person pressed Allow, asks again every 15 s, and writes nothing to disk.

Run:      python -m telemetry.security_sampler --server http://localhost:8765 --key-file server_data/api_key.txt --device-id laptop-aviral
Preview:  python -m telemetry.security_sampler --device-id laptop-aviral --dry-run     (prints exactly what would be sent; sends nothing)
"""

from __future__ import annotations

import argparse
import base64
import ipaddress
import json
import logging
import os
from pathlib import Path, PureWindowsPath
import re
import subprocess
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

from telemetry import netwatch, security
from telemetry.security import clean_name, clean_threat
from telemetry.security_collect_ext import ExtCollector, URGENT_CHANGES

logger = logging.getLogger(__name__)

FAST_S = 5.0
SLOW_S = 300.0
POST_S = 30.0
CONSENT_S = 15.0
CHAIN_MEMORY_S = 900.0
MAX_ARRIVAL_KEYS = 2000
LOOPBACK = {"127.0.0.1", "::1", "::ffff:127.0.0.1"}
PASSIVE_AV = {"Passive", "SxS Passive Mode", "EDR Block Mode"}   # another product is in charge: "real-time off" would be a false alarm
EXE_IN_COMMAND = re.compile(r'^\s*"?([^"]*?\.(?:exe|com|bat|cmd|vbs|vbe|js|jse|wsf|hta|ps1|scr|lnk|msc|dll))"?(?:\s|$)', re.I)

_PS = r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$o = [ordered]@{}
try { $m = Get-MpComputerStatus -ErrorAction Stop; $o.defender = @{ realtime = [bool]$m.RealTimeProtectionEnabled; sig_age = [int]$m.AntivirusSignatureAge; mode = [string]$m.AMRunningMode } } catch { $o.defender = $null }
try { $o.firewall = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object { $e = [string]$_.Enabled; @{ name = [string]$_.Name; enabled = $(if ($e -eq 'True') { $true } elseif ($e -eq 'False') { $false } else { $null }) } }) } catch { $o.firewall = $null }
try { $ev = Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1116,1117,1118,1119; StartTime=(Get-Date).AddHours(-24)} -MaxEvents 30 -ErrorAction Stop
  $o.events = @($ev | ForEach-Object { $t = ''; if ($_.Message -match '(?m)^\s*Name:\s*(.+?)\s*$') { $t = $matches[1] }; @{ id = $_.Id; age = [int]((Get-Date) - $_.TimeCreated).TotalMinutes; threat = $t } })
} catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $o.events = @() } else { $o.events = $null } }
try { $o.failed = @(Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4625; StartTime=(Get-Date).AddMinutes(-15)} -MaxEvents 500 -ErrorAction Stop).Count
} catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $o.failed = 0 } else { $o.failed = $null } }
try { $o.tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\Microsoft\*' } | ForEach-Object { $a = $_.Actions | Select-Object -First 1; @{ name = [string]$_.TaskName; exe = [string]$a.Execute } }) } catch { $o.tasks = $null }
try { $o.services = @(Get-CimInstance Win32_Service -ErrorAction Stop | Where-Object { $_.StartMode -eq 'Auto' -and $_.PathName -and $_.PathName -notmatch '(?i)^"?[a-z]:\\Windows\\' } | ForEach-Object { @{ name = [string]$_.Name; exe = [string]$_.PathName } }) } catch { $o.services = $null }
$o | ConvertTo-Json -Depth 5 -Compress
"""


def default_runner(script: str, timeout: float = 90.0) -> Optional[str]:
    """Run PowerShell with the script passed encoded (no quoting problems, nothing written to disk). None on any failure."""
    enc = base64.b64encode(script.encode("utf-16-le")).decode()
    try:
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", enc],
                           capture_output=True, timeout=timeout, creationflags=0x08000000 if os.name == "nt" else 0)
    except (OSError, subprocess.SubprocessError):
        return None
    return r.stdout.decode("utf-8", errors="replace") if r.returncode == 0 else None


def exe_from_command(cmd: Any, env: Optional[Dict[str, str]] = None) -> str:
    """The program path at the start of a command line ('"C:\\x\\a.exe" --flag' -> 'C:\\x\\a.exe'). Arguments are discarded."""
    s = str(cmd or "")
    env = os.environ if env is None else env
    s = re.sub(r"%([^%]+)%", lambda m: env.get(m.group(1), env.get(m.group(1).upper(), m.group(0))), s)
    m = EXE_IN_COMMAND.match(s)
    return m.group(1).strip() if m else ""


def _base(path: str) -> str:
    return PureWindowsPath(path).name if path else ""


def _listify(x: Any) -> Optional[List[Any]]:
    """PowerShell's ConvertTo-Json turns a one-item array into a bare object and an empty one into nothing."""
    if x is None:
        return None
    return x if isinstance(x, list) else [x]


class SecurityCollector:
    def __init__(self, ps: Any = None, runner: Optional[Callable[[str], Optional[str]]] = None, winreg: Any = None,
                 sig: Any = None, clock: Callable[[], float] = time.monotonic, env: Optional[Dict[str, str]] = None,
                 classify: Optional[Callable[[str], str]] = None, cat: Optional[Dict[str, Any]] = None,
                 is_windows: Optional[bool] = None, ext_watcher_factory: Optional[Callable[[], Any]] = None):
        if ps is None:
            import psutil as ps  # lazy: importing this module must work without psutil
        self.ps = ps
        self.runner = runner or default_runner
        self.is_windows = (sys.platform == "win32") if is_windows is None else is_windows
        if winreg is None and self.is_windows:
            try:
                import winreg  # type: ignore
            except ImportError:
                winreg = None
        self.winreg = winreg or None   # False means "no registry": tests pass it so a real Windows machine isn't read
        if sig is None and self.is_windows:
            try:
                from telemetry.collectors_live import SignatureResolver
                sig = SignatureResolver()   # checks each file's signature in the background; answers "unknown" until it has
            except Exception:
                sig = None
        self.sig = sig
        self.clock = clock
        self.env = dict(os.environ if env is None else env)
        if classify is None:
            from telemetry.catalog import classify_exe_path as classify
        self._classify = classify
        self.cat = cat or security.load_catalog()
        self._children = {c for r in self.cat["chains"] for c in r["children"]}
        self._chains: Dict[Tuple[str, str], float] = {}
        self._listeners: List[Dict[str, Any]] = []
        self._arrivals: Dict[Tuple[str, str, int], List[float]] = {}
        self._meta: Dict[str, str] = {}          # program name -> exe path, in memory only, for the few that need a class
        self._seen_conns: set = set()
        self._primed = False
        self._exe_cache: Dict[int, str] = {}
        self._paths: Dict[str, str] = {}         # startup entry key -> exe path, in memory only
        self._fast_ok = {"chains": False, "listeners": False, "beacons": False}
        self._slow: Dict[str, Any] = {}
        self._slow_at: Optional[float] = None
        self._net_fast: Dict[str, Any] = {}
        self.ext = ExtCollector(self.runner, self.is_windows, clock, watcher_factory=ext_watcher_factory or self._make_watcher)

    # ------------------------------------------------------------------ helpers

    def _make_watcher(self) -> Any:
        """The folder watcher (file_watcher.py), built only when consent is on. Names are classified here and dropped."""
        from telemetry import file_watcher

        def classify(exe: str) -> Tuple[str, str]:
            loc = self._loc(exe)
            return loc, self._sig_of(exe, loc)
        cfg = file_watcher.load_config()
        if not cfg["enabled"] or not cfg["roots"]:
            return None
        return file_watcher.FileWatcher(cfg["roots"], cfg["exclude"], classify=classify)

    def _exe(self, pid: Optional[int]) -> str:
        if pid is None:
            return ""
        if pid not in self._exe_cache:
            if len(self._exe_cache) > 2000:
                self._exe_cache.clear()
            try:
                self._exe_cache[pid] = self.ps.Process(pid).exe() or ""
            except Exception:
                self._exe_cache[pid] = ""   # AccessDenied on system processes is normal
        return self._exe_cache[pid]

    def _loc(self, path: str) -> str:
        if not path:
            return "unknown"
        try:
            v = self._classify(path)
        except Exception:
            return "unknown"
        return v if v in security.LOCS else "other"

    def _sig_of(self, path: str, loc: str) -> str:
        if not path or self.sig is None or loc == "system":
            return "unknown"   # Windows' own files are trusted by folder; resolving each would only add noise
        ext = os.path.splitext(path)[1].lower()
        if ext and ext not in security.PE_EXT:
            return "unknown"   # a shortcut or script can't be signed, so "not valid" would be a false alarm
        try:
            v = self.sig.get_signature_status(path)
        except Exception:
            return "unknown"
        return v if v in security.SIGS else "unknown"

    # ------------------------------------------------------------------ every 5 s

    def scan_fast(self) -> None:
        now = self.clock()
        names: Dict[int, Tuple[str, Optional[int]]] = {}
        try:
            for p in self.ps.process_iter(["pid", "name", "ppid"]):
                i = p.info
                if i.get("name"):
                    names[i["pid"]] = (i["name"], i.get("ppid"))
            for pid, (name, ppid) in names.items():
                if name.lower() in self._children and ppid in names:
                    parent = names[ppid][0]
                    if security.chain_rule(parent, name, self.cat):
                        self._chains[(clean_name(parent), clean_name(name))] = now
            self._fast_ok["chains"] = True
        except Exception:
            logger.exception("process scan failed")
            self._fast_ok["chains"] = False
        self._chains = {k: t for k, t in self._chains.items() if now - t <= CHAIN_MEMORY_S}

        try:
            conns = self.ps.net_connections(kind="inet")
        except Exception:
            self._fast_ok["listeners"] = self._fast_ok["beacons"] = False
            return
        listeners: Dict[Tuple[int, str], Dict[str, Any]] = {}
        current = set()
        est = pub = priv = 0
        hosts: set = set()
        per_proc: Dict[str, Dict[str, Any]] = {}
        outbound: Dict[Tuple[str, str, int], Dict[str, Any]] = {}
        for c in conns:
            try:
                if c.status == "LISTEN" and c.laddr:
                    name = names.get(c.pid, ("", None))[0]
                    if not name:
                        continue
                    path = self._exe(c.pid)
                    loc = self._loc(path)
                    listeners[(c.laddr.port, name)] = {"port": c.laddr.port, "exposed": c.laddr.ip not in LOOPBACK, "proc": clean_name(name),
                                                       "loc": loc, "sig": self._sig_of(path, loc)}
                elif c.status == "ESTABLISHED" and c.raddr and c.pid in names:
                    ip = ipaddress.ip_address(c.raddr.ip)
                    if not ip.is_loopback:
                        est += 1
                    if not ip.is_global:
                        priv += 0 if ip.is_loopback else 1
                        continue
                    pub += 1
                    hosts.add(str(ip))
                    pname = clean_name(names[c.pid][0])
                    pp = per_proc.setdefault(pname, {"proc": pname, "n": 0, "hosts": set()})
                    pp["n"] += 1
                    pp["hosts"].add(str(ip))
                    if len(outbound) < netwatch.MAX_OUTBOUND * 2:
                        path = self._exe(c.pid)
                        loc = self._loc(path)
                        sig = self._sig_of(path, loc)
                        if netwatch.outbound_worth_reporting(loc, sig):
                            o = outbound.setdefault((pname, str(ip), c.raddr.port), {"proc": pname, "dest": str(ip), "port": c.raddr.port, "n": 0, "loc": loc, "sig": sig})
                            o["n"] += 1
                    ident = (c.pid, c.laddr.ip, c.laddr.port, c.raddr.ip, c.raddr.port)
                    current.add(ident)
                    if self._primed and ident not in self._seen_conns:   # a NEW connection, not one that was already open
                        name = clean_name(names[c.pid][0])
                        key = (name, str(ip), c.raddr.port)
                        if key in self._arrivals or len(self._arrivals) < MAX_ARRIVAL_KEYS:
                            self._arrivals.setdefault(key, []).append(now)
                            self._arrivals[key] = self._arrivals[key][-200:]
                            self._meta[name] = self._exe(c.pid)
            except Exception:
                continue
        self._seen_conns = current
        self._primed = True
        exposed = sum(1 for l in listeners.values() if l["exposed"])
        top = sorted(per_proc.values(), key=lambda x: (-x["n"], x["proc"]))[:5]
        self._net_fast = {"conn": {"established": est, "outbound_public": pub, "outbound_private": priv, "distinct_public_hosts": len(hosts),
                                   "listening_exposed": exposed},
                          "top": [{"proc": t["proc"], "n": t["n"], "hosts": len(t["hosts"])} for t in top],
                          "outbound": sorted(outbound.values(), key=lambda o: (-o["n"], o["proc"]))[:netwatch.MAX_OUTBOUND]}
        self._listeners = sorted(listeners.values(), key=lambda l: (l["proc"], l["port"]))[:200]
        window = self.cat["beacon"]["window_s"]
        self._arrivals = {k: [t for t in v if now - t <= window] for k, v in self._arrivals.items()}
        self._arrivals = {k: v for k, v in self._arrivals.items() if v}
        self._fast_ok["listeners"] = self._fast_ok["beacons"] = True

    # ------------------------------------------------------------------ every 5 min

    def _run_keys(self) -> Optional[List[Dict[str, Any]]]:
        wr = self.winreg
        if wr is None:
            return None
        out: List[Dict[str, Any]] = []
        spots = [(wr.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
                 (wr.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
                 (wr.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
                 (wr.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
                 (wr.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run")]
        for hive, sub in spots:
            try:
                with wr.OpenKey(hive, sub) as k:
                    i = 0
                    while True:
                        try:
                            name, value, _ = wr.EnumValue(k, i)
                        except OSError:
                            break
                        i += 1
                        out.append({"kind": "run_key", "name": name, "cmd": value})
            except OSError:
                continue   # the key does not exist, or is not readable: not an error
        return out

    def _startup_folders(self) -> List[Dict[str, Any]]:
        out = []
        for base in (self.env.get("APPDATA"), self.env.get("PROGRAMDATA")):
            if not base:
                continue
            d = Path(base) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
            try:
                for f in sorted(d.iterdir()):
                    if f.is_file() and f.name.lower() != "desktop.ini":
                        out.append({"kind": "startup_folder", "name": f.stem, "cmd": str(f)})
            except OSError:
                continue
        return out

    def _entry(self, kind: str, name: str, cmd: Any) -> Dict[str, Any]:
        path = exe_from_command(cmd, self.env)
        loc = self._loc(path)
        e: Dict[str, Any] = {"kind": kind, "name": clean_name(name), "loc": loc, "sig": self._sig_of(path, loc)}
        if path:
            e["exe"] = clean_name(_base(path))
            self._paths[security.persist_key(e)] = path
        return e

    def scan_slow(self) -> None:
        cov = {"posture": False, "persistence": False, "defender_events": False, "failed_logons": False}
        slow: Dict[str, Any] = {"posture": {}, "persistence": [], "defender_events": [], "failed_logons": None}
        if not self.is_windows:
            slow["coverage"] = cov
            self._slow, self._slow_at = slow, self.clock()
            return
        raw: Dict[str, Any] = {}
        text = self.runner(_PS)
        if text:
            try:
                raw = json.loads(text.strip().splitlines()[-1])
            except (ValueError, IndexError):
                raw = {}
        post: Dict[str, Any] = {}
        d = raw.get("defender")
        if isinstance(d, dict):
            passive = d.get("mode") in PASSIVE_AV
            post["defender_realtime"] = None if passive else bool(d.get("realtime"))
            if isinstance(d.get("sig_age"), int):
                post["defender_sig_age_days"] = max(0, d["sig_age"])
        fw = _listify(raw.get("firewall"))
        if fw:
            post["firewall"] = {str(p.get("name", "")).lower(): p.get("enabled") for p in fw if str(p.get("name", "")).lower() in ("domain", "private", "public")}
        rdp = self._rdp()
        if rdp is not None:
            post["rdp_enabled"] = rdp
        slow["posture"] = post
        cov["posture"] = bool(d is not None or fw or rdp is not None)

        entries: List[Dict[str, Any]] = []
        runs = self._run_keys()
        tasks, services = _listify(raw.get("tasks")), _listify(raw.get("services"))
        for it in (runs or []) + self._startup_folders():
            entries.append(self._entry(it["kind"], it["name"], it["cmd"]))
        for t in tasks or []:
            entries.append(self._entry("scheduled_task", t.get("name"), t.get("exe")))
        for s in services or []:
            e = self._entry("service", s.get("name"), s.get("exe"))
            if e["loc"] != "system":
                entries.append(e)
        seen, uniq = set(), []
        for e in entries:
            k = security.persist_key(e)
            if k not in seen:
                seen.add(k)
                uniq.append(e)
        slow["persistence"] = uniq[:300]
        cov["persistence"] = runs is not None and (tasks is not None or services is not None)

        ev = _listify(raw.get("events"))
        if ev is not None:
            slow["defender_events"] = [{"id": int(e["id"]), "age_min": max(0, int(e.get("age", 0))), "threat": clean_threat(e.get("threat"))}
                                       for e in ev if e.get("id") in (1116, 1117, 1118, 1119)][:30]
        cov["defender_events"] = ev is not None
        failed = raw.get("failed")
        slow["failed_logons"] = failed if isinstance(failed, int) else None
        cov["failed_logons"] = isinstance(failed, int)
        slow["coverage"] = cov
        self._slow, self._slow_at = slow, self.clock()

    def _rdp(self) -> Optional[bool]:
        wr = self.winreg
        if wr is None:
            return None
        try:
            with wr.OpenKey(wr.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Terminal Server") as k:
                return wr.QueryValueEx(k, "fDenyTSConnections")[0] == 0
        except OSError:
            return None

    # ------------------------------------------------------------------ the snapshot

    def snapshot(self, device: str) -> Dict[str, Any]:
        now = self.clock()
        beacons = []
        for b in security.detect_beacons(self._arrivals, now, self.cat):
            path = self._meta.get(b["proc"], "")
            loc = self._loc(path)
            sig = self._sig_of(path, loc)
            if security.beacon_candidate(sig, loc):   # signed programs in normal folders are never judged on rhythm
                beacons.append({**b, "loc": loc, "sig": sig})
        slow = self._slow or {"posture": {}, "persistence": [], "defender_events": [], "failed_logons": None, "coverage": {}}
        cov = dict(slow.get("coverage") or {})
        cov.update(self._fast_ok)
        persistence = []
        for e in slow["persistence"]:
            path = self._paths.get(security.persist_key(e))
            if e["sig"] == "unknown" and path:   # the background check may have answered since the last slow scan
                e = {**e, "sig": self._sig_of(path, e["loc"])}
            persistence.append(e)
        snap = {"device_id": device, "posture": slow["posture"], "persistence": persistence, "listeners": self._listeners,
                "chains": [{"parent": p, "child": c} for (p, c) in sorted(self._chains)][:50], "beacons": beacons[:20],
                "defender_events": slow["defender_events"], "failed_logons": slow["failed_logons"], "coverage": cov}
        part = self.ext.snapshot_part()
        cov.update(part.pop("coverage"))
        net = dict(part.pop("net", None) or {})
        if self._net_fast and self._fast_ok["listeners"]:
            net.update(self._net_fast)
        if net:
            snap["net"] = net
            cov["net"] = bool(cov.get("net") or net.get("conn"))
        snap.update(part)
        return snap

    def due_slow(self) -> bool:
        return self._slow_at is None or self.clock() - self._slow_at >= SLOW_S

    def sent(self, snap: Dict[str, Any]) -> None:
        """The dashboard accepted this snapshot: drop the file windows and events it carried."""
        self.ext.posted(len(snap.get("files") or []))


# ----------------------------------------------------------------------- talking to the dashboard

def consent_granted(http: Any, server: str, key: str, device: str, timeout: float = 5.0) -> Optional[bool]:
    """True/False from the server, None when it can't be reached or answers oddly (treated as 'no')."""
    try:
        r = http.get(f"{server}/api/security/consent", params={"device_id": device}, headers={"x-api-key": key}, timeout=timeout)
        return bool(r.json().get("accepted")) if r.status_code == 200 else None
    except Exception:
        return None


def post_snapshot(http: Any, server: str, key: str, snap: Dict[str, Any], timeout: float = 10.0) -> int:
    try:
        return http.post(f"{server}/api/security/ingest", json=snap, headers={"x-api-key": key}, timeout=timeout).status_code
    except Exception:
        return 0


URGENT_POST_S = 5.0     # a big burst of file activity is posted at once instead of waiting for the 30 s cycle
TASK_S = 15.0           # how often approved response tasks are fetched (only while monitoring is allowed)


def run(server: str, key: str, device: str, once: bool = False, collector: Optional[SecurityCollector] = None,
        http: Any = None, sleep: Callable[[float], None] = time.sleep, clock: Callable[[], float] = time.monotonic) -> int:
    """Check consent every 15 s; scan and post only while it is granted. Returns snapshots posted (for tests)."""
    if http is None:
        import requests as http
    col = collector or SecurityCollector()
    server = server.rstrip("/")
    posted, allowed, watching = 0, False, False
    last_consent = last_post = last_task = -1e9
    while True:
        t = clock()
        if t - last_consent >= CONSENT_S:
            granted = consent_granted(http, server, key, device)
            ok = bool(granted)
            if ok and not allowed:
                logger.info("security monitoring is ON for %s", device)
            elif allowed and not ok:
                logger.info("security monitoring turned off (or server unreachable); scanning stopped")
            allowed, last_consent = ok, t
            if granted is False and watching:     # withdrawn: the folder watcher stops and forgets everything it counted
                col.ext.stop_files()
                watching = False
        if allowed:
            try:
                if not watching:
                    col.ext.start_files()
                    watching = True
                if col.due_slow():
                    col.scan_slow()
                col.ext.scan()
                col.scan_fast()
                col.ext.tick_files()
                if t - last_task >= TASK_S:
                    last_task = t
                    from telemetry import response_agent
                    response_agent.poll_and_run(http, server, key, device, col)    # approved, policy-checked tasks only; usually none
                if t - last_post >= (URGENT_POST_S if col.ext.urgent() else POST_S):
                    snap = col.snapshot(device)
                    code = post_snapshot(http, server, key, snap)
                    last_post = t
                    if code == 200:
                        posted += 1
                        col.sent(snap)
                    elif code == 403:
                        allowed = False   # consent was withdrawn between the check and the post
                        col.ext.stop_files()
                        watching = False
                    elif code != 429:
                        logger.warning("security post failed (status %s)", code)
            except Exception:
                col.ext.errors += 1
                logger.exception("security scan failed")
        elif watching:
            col.ext.tick_files()    # server briefly unreachable: keep counting in memory (bounded), post again when it returns
        if once:
            return posted
        sleep(FAST_S)


def dry_run(device: str, collector: Optional[SecurityCollector] = None, sleep: Callable[[float], None] = time.sleep, scans: int = 3) -> Dict[str, Any]:
    """Collect once and return exactly what would be sent. Sends nothing; needs no server and no consent."""
    col = collector or SecurityCollector()
    col.scan_slow()
    col.ext.scan()
    col.ext.start_files()
    for i in range(scans):
        col.scan_fast()
        col.ext.tick_files()
        if i < scans - 1:
            sleep(FAST_S)
    snap = col.snapshot(device)
    col.ext.stop_files()
    return snap


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Security sampler: reports security signals (names and classes only), only after consent.")
    ap.add_argument("--server", default="http://localhost:8765")
    ap.add_argument("--key-file", default="", help="file holding the API key (preferred over --key)")
    ap.add_argument("--key", default="", help="API key (visible in process listings; prefer --key-file or TELEMETRY_API_KEY)")
    ap.add_argument("--device-id", required=True)
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--dry-run", action="store_true", help="print exactly what would be sent, check it against the server's schema, send nothing")
    a = ap.parse_args(argv)
    if a.dry_run:
        snap = dry_run(a.device_id)
        print(json.dumps(snap, indent=2, sort_keys=True))
        try:
            from telemetry.security_api import SnapshotIn
            SnapshotIn.model_validate(snap)
            print("\nSCHEMA: valid (the server would accept this)", file=sys.stderr)
        except Exception as e:
            print(f"\nSCHEMA: INVALID: {e}", file=sys.stderr)
            return 1
        return 0
    key = a.key or os.environ.get("TELEMETRY_API_KEY", "")
    if a.key_file:
        key = Path(a.key_file).read_text(encoding="utf-8").strip()
    if not key:
        sys.stderr.write("no API key: use --key-file or TELEMETRY_API_KEY\n")
        return 2
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    try:
        run(a.server, key, a.device_id, once=a.once)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
