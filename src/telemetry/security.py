"""
src/telemetry/security.py: the rules behind the Security page. Pure functions: no I/O, no clock, no database.

A laptop-side collector (security_sampler.py) reports a small snapshot: protection settings, startup entries,
listening programs, suspicious program chains, beacon-like connections, Defender detections. This module turns
a snapshot into findings. Findings hold only enums, names and numbers; the wording is composed at display
time (describe), in line with the alert store's no-free-text rule.

Nothing here reads a command line, a window title, a file path or a file name beyond a program's own name.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
import re
import statistics
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

import yaml

NOTICE_VERSION = 3          # 2: file-activity counts, Windows event counts, posture facts, network summary, USB and admin-group changes
                           # 3: no new data; the notice now also states incidents, sealed evidence, the optional approved actions and every retention period
RETENTION_DAYS = 30        # resolved findings are deleted after this long; only the newest snapshot is kept
LEARN_S = 600              # after Allow, programs already on the laptop are learned as "normal" for this long

SEVERITIES = ("info", "low", "medium", "high", "critical")
RANK = {s: i for i, s in enumerate(SEVERITIES)}
RISKY_LOCS = {"temp", "downloads"}              # a program that runs from here is how malware usually starts
TRUSTED_LOCS = {"system", "program_files"}
UNTRUSTED_SIGS = {"unsigned", "invalid"}
PE_EXT = (".exe", ".dll", ".scr", ".sys", ".com", ".cpl", ".ocx")   # only these can carry a signature; a shortcut or script never validates
LOCS = {"system", "program_files", "user_profile", "dev_root", "temp", "downloads", "other", "unknown"}
SIGS = {"signed", "microsoft", "unsigned", "invalid", "unknown"}
PERSIST_KINDS = {"run_key", "startup_folder", "scheduled_task", "service"}

NAME_RE = r"^[\w .()+\-]{1,64}$"                # program / entry names
THREAT_RE = r"^[\w .:/!$@()\-]{1,64}$"          # Defender detection names, e.g. Trojan:Win32/Wacatac.B!ml

# kind: "state" findings resolve themselves when the condition is gone; "event" findings stay until reviewed.
RULES: Dict[str, Dict[str, Any]] = {
    "defender_detection": {"kind": "event", "mitre": None},
    "defender_off":       {"kind": "state", "mitre": ("T1562.001", "Impair Defenses: Disable or Modify Tools")},
    "defender_stale":     {"kind": "state", "mitre": None},
    "firewall_off":       {"kind": "state", "mitre": ("T1562.004", "Impair Defenses: Disable or Modify System Firewall")},
    "rdp_enabled":        {"kind": "state", "mitre": ("T1021.001", "Remote Services: Remote Desktop Protocol")},
    "persistence_new":    {"kind": "state", "mitre": ("T1547.001", "Boot or Logon Autostart Execution")},
    "new_listener":       {"kind": "state", "mitre": None},
    "suspicious_chain":   {"kind": "event", "mitre": ("T1059", "Command and Scripting Interpreter")},
    "beaconing":          {"kind": "event", "mitre": ("T1071", "Application Layer Protocol")},
    "failed_logons":      {"kind": "event", "mitre": ("T1110", "Brute Force")},
    # --- added with notice v2 (judged in security_ext.py; wording in ransomware.py, winevents.py, posture.py, netwatch.py)
    "file_burst":         {"kind": "event", "mitre": ("T1486", "Data Encrypted for Impact")},
    "win_event":          {"kind": "event", "mitre": None},       # per event type, see winevents.SEVERITY
    "posture_fail":       {"kind": "state", "mitre": None},       # per check id, see posture.FINDING
    "proxy_changed":      {"kind": "state", "mitre": ("T1090", "Proxy")},
    "gateway_mac_changed": {"kind": "event", "mitre": ("T1557.002", "Adversary-in-the-Middle: ARP Cache Poisoning")},
    "dns_changed":        {"kind": "event", "mitre": ("T1584.002", "Compromise Infrastructure: DNS Server")},
    "outbound_risky":     {"kind": "event", "mitre": ("T1071", "Application Layer Protocol")},
    "usb_new":            {"kind": "event", "mitre": ("T1091", "Replication Through Removable Media")},
    "admins_changed":     {"kind": "event", "mitre": ("T1098", "Account Manipulation")},
}
PERSIST_MITRE = {
    "run_key": ("T1547.001", "Registry Run Keys / Startup Folder"),
    "startup_folder": ("T1547.001", "Registry Run Keys / Startup Folder"),
    "scheduled_task": ("T1053.005", "Scheduled Task"),
    "service": ("T1543.003", "Windows Service"),
}


# ----------------------------------------------------------------------- catalog

@lru_cache(maxsize=1)
def load_catalog(path: Optional[str] = None) -> Dict[str, Any]:
    p = Path(path) if path else Path(__file__).with_name("security_catalog.yaml")
    raw = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    chains = []
    for c in raw.get("chains", []):
        chains.append({"id": c["id"], "label": c["label"], "severity": c["severity"],
                       "parents": {x.lower() for x in c["parents"]}, "children": {x.lower() for x in c["children"]}})
    shells = {x for c in chains for x in c["children"]}
    return {"chains": chains, "shells": shells, "scripts": {x.lower() for x in raw.get("script_extensions", [])},
            "beacon": dict(raw.get("beacon", {})), "failed_logons": dict(raw.get("failed_logons", {})),
            "stale": dict(raw.get("defender_stale_days", {}))}


@lru_cache(maxsize=1)
def load_coverage() -> Dict[str, Any]:
    """The 'what protects me from what' list (threat_coverage.yaml). Tests check every rule it names exists."""
    return yaml.safe_load((Path(__file__).with_name("threat_coverage.yaml")).read_text(encoding="utf-8"))


def chain_rule(parent: str, child: str, cat: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    cat = cat or load_catalog()
    p, c = (parent or "").lower(), (child or "").lower()
    for r in cat["chains"]:
        if p in r["parents"] and c in r["children"]:
            return r
    return None


def clean_name(value: Any, limit: int = 64) -> str:
    """A program or entry name safe to store and show: no slashes, colons or control characters."""
    s = re.sub(r"[^\w .()+\-]", "_", str(value or "")).strip()
    return s[:limit] or "unnamed"


def clean_threat(value: Any) -> str:
    s = re.sub(r"[^\w .:/!$@()\-]", "_", str(value or "")).strip()
    return s[:64] or "unnamed threat"


# ----------------------------------------------------------------------- beaconing

def detect_beacons(arrivals: Dict[Tuple[str, str, int], List[float]], now: float,
                   cat: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """
    arrivals: (program, address, port) -> times (seconds) at which a NEW connection to that server was seen.
    Returns the ones whose gaps are nearly constant: [{proc, dest, port, n, interval_s, jitter}].
    """
    cfg = (cat or load_catalog())["beacon"]
    out = []
    for (proc, dest, port), times in arrivals.items():
        t = sorted(x for x in times if now - x <= cfg["window_s"])
        if len(t) < cfg["min_connections"]:
            continue
        gaps = [b - a for a, b in zip(t, t[1:])]
        mean = statistics.fmean(gaps)
        if not cfg["min_interval_s"] <= mean <= cfg["max_interval_s"]:
            continue
        jitter = statistics.pstdev(gaps) / mean
        if jitter <= cfg["max_jitter"]:
            out.append({"proc": proc, "dest": dest, "port": port, "n": len(t),
                        "interval_s": round(mean, 1), "jitter": round(jitter, 3)})
    return out


def beacon_candidate(proc_sig: str, proc_loc: str) -> bool:
    """Only unsigned programs, or programs running from Temp/Downloads, are ever judged on rhythm."""
    return proc_sig in UNTRUSTED_SIGS or proc_loc in RISKY_LOCS


# ----------------------------------------------------------------------- evaluate

def _entry_risk(e: Dict[str, Any], cat: Dict[str, Any]) -> str:
    """strong | weak | none: how suspicious a startup entry or listener looks on its own."""
    loc, sig = e.get("loc", "unknown"), e.get("sig", "unknown")
    exe = (e.get("exe") or "").lower()
    if sig == "invalid" and (not exe or exe.endswith(PE_EXT)):
        return "strong"
    if loc in RISKY_LOCS:   # vendor updaters (HP, Dell...) legitimately live in Temp, so a valid signature lowers it one step
        return "weak" if sig in ("signed", "microsoft") else "strong"
    if any(exe.endswith(x) for x in cat["scripts"]):
        return "strong" if e.get("kind") == "startup_folder" else "weak"
    if exe in cat["shells"]:
        return "weak"   # it starts through a shell, so the real program is in arguments that are never read
    if sig == "unsigned" and loc not in TRUSTED_LOCS:
        return "weak"
    return "none"


def _det(rule: str, key: str, severity: str, confidence: str, **data: Any) -> Dict[str, Any]:
    return {"rule": rule, "key": key[:128], "severity": severity, "confidence": confidence, "data": data}


def persist_key(e: Dict[str, Any]) -> str:
    return f"{e['kind']}:{e['name']}:{e.get('exe') or ''}"[:128]


def listener_key(l: Dict[str, Any]) -> str:
    return f"tcp:{l['port']}:{l['proc']}"[:128]


def evaluate(snap: Dict[str, Any], baseline: Dict[str, Set[str]], learning: bool,
             cat: Optional[Dict[str, Any]] = None) -> Tuple[List[Dict[str, Any]], Dict[str, List[str]]]:
    """
    snap: a validated snapshot. baseline: {"persistence": {...keys}, "listeners": {...keys}} already learned or marked safe.
    learning: True in the first minutes after Allow, when programs already present become the baseline instead of alerts.
    Returns (detections, absorb) where absorb lists the keys the caller should add to the baseline.
    """
    cat = cat or load_catalog()
    out: List[Dict[str, Any]] = []
    absorb: Dict[str, List[str]] = {"persistence": [], "listeners": []}
    post = snap.get("posture") or {}

    if post.get("defender_realtime") is False:
        out.append(_det("defender_off", "-", "high", "high"))
    age = post.get("defender_sig_age_days")
    if isinstance(age, (int, float)):
        if age >= cat["stale"].get("medium", 14):
            out.append(_det("defender_stale", "-", "medium", "high", days=int(age)))
        elif age >= cat["stale"].get("low", 7):
            out.append(_det("defender_stale", "-", "low", "high", days=int(age)))
    for prof, on in (post.get("firewall") or {}).items():
        if on is False:
            out.append(_det("firewall_off", prof, "high" if prof == "public" else "medium", "high", profile=prof))
    if post.get("rdp_enabled") is True:
        out.append(_det("rdp_enabled", "-", "medium", "medium"))

    handled = {1116: ("detected", "high"), 1117: ("handled", "medium"), 1118: ("failed", "critical"), 1119: ("failed", "critical")}
    worst: Dict[str, Dict[str, Any]] = {}
    for ev in snap.get("defender_events") or []:
        action, sev = handled.get(ev["id"], ("detected", "high"))
        cur = worst.get(ev["threat"])
        if cur is None or RANK[sev] > RANK[cur["severity"]]:
            worst[ev["threat"]] = _det("defender_detection", ev["threat"], sev, "high", threat=ev["threat"],
                                       action=action, age_min=ev.get("age_min"), event_id=ev["id"])
    out.extend(worst.values())

    for e in snap.get("persistence") or []:
        key = persist_key(e)
        if key in baseline.get("persistence", set()):
            continue
        risk = _entry_risk(e, cat)
        if learning and risk != "strong":
            absorb["persistence"].append(key)
            continue
        sev = {"strong": "high", "weak": "medium", "none": "low"}[risk]
        out.append(_det("persistence_new", key, sev, "high" if risk == "strong" else "medium", kind=e["kind"], name=e["name"],
                        exe=e.get("exe"), loc=e.get("loc"), sig=e.get("sig"), existing=bool(learning)))

    for l in snap.get("listeners") or []:
        if not l.get("exposed"):
            continue   # bound to this laptop only: nobody else can reach it
        key = listener_key(l)
        if key in baseline.get("listeners", set()):
            continue
        risk = _entry_risk(l, cat)
        if learning and risk != "strong":
            absorb["listeners"].append(key)
            continue
        sev = {"strong": "high", "weak": "medium", "none": "low"}[risk]
        out.append(_det("new_listener", key, sev, "medium", port=l["port"], proc=l["proc"], loc=l.get("loc"), sig=l.get("sig")))

    for c in snap.get("chains") or []:
        r = chain_rule(c["parent"], c["child"], cat)
        if r:   # the server decides; a sender can't make a harmless pair look bad, or hide a bad one by omitting the label
            out.append(_det("suspicious_chain", f"{c['parent']}>{c['child']}", r["severity"],
                            "high" if r["severity"] == "high" else "medium", parent=c["parent"], child=c["child"], pattern=r["id"]))

    bc = cat["beacon"]
    for b in snap.get("beacons") or []:
        if not beacon_candidate(b.get("sig", "unknown"), b.get("loc", "unknown")):
            continue
        if b["n"] < bc["min_connections"] or not bc["min_interval_s"] <= b["interval_s"] <= bc["max_interval_s"] or b["jitter"] > bc["max_jitter"]:
            continue
        strong = b.get("loc") in RISKY_LOCS or b.get("sig") == "invalid"
        out.append(_det("beaconing", f"{b['proc']}>{b['dest']}:{b['port']}", "high" if strong else "medium",
                        "medium", proc=b["proc"], dest=b["dest"], port=b["port"], n=b["n"], interval_s=b["interval_s"],
                        loc=b.get("loc"), sig=b.get("sig")))

    n = snap.get("failed_logons")
    fl = cat["failed_logons"]
    if isinstance(n, int) and n >= fl.get("medium", 10):
        out.append(_det("failed_logons", "-", "high" if n >= fl.get("high", 50) else "medium", "medium", count=n))
    return out, absorb


def input_available(rule: str, key: str, snap: Dict[str, Any]) -> bool:
    """
    True when this snapshot actually measured what `rule` is about. A condition is only called resolved when it was
    measured and found clear; "could not read it this time" must never close a real finding.
    """
    p = snap.get("posture") or {}
    cov = snap.get("coverage") or {}
    if rule == "defender_off":
        return p.get("defender_realtime") is not None
    if rule == "defender_stale":
        return p.get("defender_sig_age_days") is not None
    if rule == "firewall_off":
        return (p.get("firewall") or {}).get(key) is not None
    if rule == "rdp_enabled":
        return p.get("rdp_enabled") is not None
    if rule == "persistence_new":
        return bool(cov.get("persistence"))
    if rule == "new_listener":
        return bool(cov.get("listeners"))
    if rule == "posture_fail":
        from telemetry import posture
        return bool(cov.get("posture2")) and posture.measured(key, snap)
    if rule == "proxy_changed":
        return bool(cov.get("net")) and (snap.get("net") or {}).get("proxy") is not None
    return False


# ----------------------------------------------------------------------- score and checklist

SCORE_COST = {"critical": 40, "high": 25, "medium": 10, "low": 3, "info": 0}


def score(open_severities: Iterable[str]) -> Dict[str, Any]:
    sevs = list(open_severities)
    s = max(0, 100 - sum(SCORE_COST.get(x, 0) for x in sevs))
    worst = max((RANK[x] for x in sevs), default=-1)
    level = "at_risk" if worst >= RANK["high"] else "attention" if worst >= RANK["medium"] or s < 90 else "good"
    return {"score": s, "level": level}


def posture_checks(snap: Optional[Dict[str, Any]], cat: Optional[Dict[str, Any]] = None) -> List[Dict[str, str]]:
    """The 'Protection status' checklist: one row per thing we looked at, including what we could not read."""
    cat = cat or load_catalog()
    if not snap:
        return []
    p = snap.get("posture") or {}
    cov = snap.get("coverage") or {}
    rows: List[Dict[str, str]] = []

    rt = p.get("defender_realtime")
    rows.append({"id": "defender", "label": "Windows Defender real-time protection",
                 "state": "unknown" if rt is None else "ok" if rt else "bad",
                 "detail": "Could not be read. Another antivirus may be managing protection." if rt is None
                 else "On." if rt else "Off. Files are not being checked as they open."})
    age = p.get("defender_sig_age_days")
    if isinstance(age, (int, float)):
        st = "bad" if age >= cat["stale"].get("medium", 14) else "warn" if age >= cat["stale"].get("low", 7) else "ok"
        rows.append({"id": "signatures", "label": "Virus definitions", "state": st,
                     "detail": f"Updated {int(age)} day{'s' if int(age) != 1 else ''} ago." if age >= 1 else "Updated today."})
    else:
        rows.append({"id": "signatures", "label": "Virus definitions", "state": "unknown", "detail": "Could not be read."})

    fw = p.get("firewall") or {}
    known = {k: v for k, v in fw.items() if v is not None}
    off = [k for k, v in known.items() if v is False]
    rows.append({"id": "firewall", "label": "Windows Firewall",
                 "state": "unknown" if not known else "bad" if "public" in off else "warn" if off else "ok",
                 "detail": "Could not be read." if not known else
                 ("Off for: " + ", ".join(off) + ".") if off else "On for all networks."})
    rdp = p.get("rdp_enabled")
    rows.append({"id": "rdp", "label": "Remote Desktop", "state": "unknown" if rdp is None else "warn" if rdp else "ok",
                 "detail": "Could not be read." if rdp is None else "On. Someone with your password could sign in from another computer." if rdp else "Off."})
    n = snap.get("failed_logons")
    if isinstance(n, int):
        lim = cat["failed_logons"].get("medium", 10)
        rows.append({"id": "logons", "label": "Failed sign-ins (last 15 min)", "state": "warn" if n >= lim else "ok",
                     "detail": f"{n} failed attempts." if n else "None."})
    else:
        rows.append({"id": "logons", "label": "Failed sign-ins (last 15 min)", "state": "unknown",
                     "detail": "Skipped: Windows only lets administrators read the Security log."})
    for key, label in (("persistence", "Startup programs"), ("listeners", "Programs listening on the network"),
                       ("chains", "Program chains"), ("beacons", "Connection rhythm")):
        if key in cov and not cov[key]:
            rows.append({"id": key, "label": label, "state": "unknown", "detail": "Could not be read on this check."})
    return rows


# ----------------------------------------------------------------------- wording (composed at display time)

def _chips(*pairs: Tuple[str, Any]) -> List[Dict[str, str]]:
    return [{"label": k, "value": str(v)} for k, v in pairs if v not in (None, "", "unknown")]


_LOC = {"system": "Windows folder", "program_files": "Program Files", "user_profile": "your user folder",
        "dev_root": "a project folder", "temp": "a Temp folder", "downloads": "Downloads", "other": "another folder"}
_SIG = {"signed": "signed", "microsoft": "signed by Microsoft", "unsigned": "not signed", "invalid": "signature invalid"}
_KIND = {"run_key": "a Windows startup entry", "startup_folder": "the Startup folder",
         "scheduled_task": "a scheduled task", "service": "a Windows service"}

SCAN_STEP = "Run a full scan: Windows Security > Virus & threat protection > Scan options > Full scan."
OTHER_DEVICE_STEP = "If you think it got in, change important passwords from a different, trusted device."


def describe(rule: str, key: str, severity: str, data: Dict[str, Any]) -> Dict[str, Any]:
    """{title, summary, steps, evidence, mitre} for a finding. Built from enums and names only."""
    mitre = RULES.get(rule, {}).get("mitre")
    if rule in _EXTENDED:
        return _describe_extended(rule, data, mitre)
    if rule == "defender_detection":
        action = data.get("action")
        title = f"Windows Defender found {data.get('threat', 'a threat')}"
        summary = {"handled": "Defender reported a threat and says it dealt with it. Check how it got here.",
                   "failed": "Defender found a threat but could not remove it. This needs your attention now.",
                   }.get(action, "Defender reported a threat. Check what it did with it.")
        steps = ["Open Windows Security > Virus & threat protection > Protection history and read what was found and what Defender did.",
                 "If anything shows as active or 'action needed', choose Remove or Quarantine.", SCAN_STEP,
                 "Don't reopen the file or email attachment that triggered it.", OTHER_DEVICE_STEP]
        ev = _chips(("Threat", data.get("threat")), ("Outcome", action), ("Minutes ago", data.get("age_min")))
    elif rule == "defender_off":
        title, summary = "Windows Defender real-time protection is off", \
            "Files are not being checked as they open. If you installed another antivirus this is expected."
        steps = ["Windows Security > Virus & threat protection > Manage settings > turn Real-time protection on.",
                 "If it switches itself off again or won't turn on, malware may be disabling it: run a Microsoft Defender Offline scan."]
        ev = []
    elif rule == "defender_stale":
        d = data.get("days", 0)
        title, summary = f"Virus definitions are {d} days old", "An antivirus with old definitions misses recent threats."
        steps = ["Windows Security > Virus & threat protection > Protection updates > Check for updates.", "Connect to the internet and install pending Windows updates."]
        ev = _chips(("Age (days)", d))
    elif rule == "firewall_off":
        prof = data.get("profile", "")
        title, summary = f"Windows Firewall is off for {prof} networks", "Nothing is filtering incoming connections on this network type."
        steps = [f"Windows Security > Firewall & network protection > open the {prof} network and turn the firewall on."]
        ev = _chips(("Network type", prof))
    elif rule == "rdp_enabled":
        title, summary = "Remote Desktop is turned on", "Anyone who learns your password could sign in to this laptop from another computer."
        steps = ["Settings > System > Remote Desktop: turn it off unless you set it up on purpose.",
                 "If you need it, require Network Level Authentication and use a long, unique password."]
        ev = []
    elif rule == "persistence_new":
        kind = _KIND.get(data.get("kind"), "startup")
        mitre = PERSIST_MITRE.get(data.get("kind"), mitre)
        title = f"New program set to start automatically: {data.get('name')}"
        summary = f"Added to {kind}" + (" and was already there when monitoring began." if data.get("existing") else " since monitoring began.")
        if data.get("loc") in RISKY_LOCS:
            summary += (" It runs from a Temp or Downloads folder and is signed, so it may be a vendor updater, but check the publisher."
                        if data.get("sig") in ("signed", "microsoft") else
                        " It runs from a Temp or Downloads folder, which is where malware usually hides.")
        elif data.get("sig") in UNTRUSTED_SIGS:
            summary += " Its signature is missing or invalid, so its publisher can't be checked."
        elif (data.get("exe") or "").lower() in load_catalog()["shells"]:
            summary += " It starts through a command shell, which hides the real program in arguments this monitor never reads."
        steps = ["If you just installed software, this is probably it: use Mark as safe.",
                 "If you don't recognise it: Task Manager > Startup apps (or Settings > Apps > Startup), disable it, then run a scan.", SCAN_STEP]
        ev = _chips(("Program", data.get("exe")), ("Where", _LOC.get(data.get("loc"))), ("Signature", _SIG.get(data.get("sig"))), ("Type", kind))
    elif rule == "new_listener":
        title = f"{data.get('proc')} started accepting network connections on port {data.get('port')}"
        summary = "Other computers on your network can try to connect to it. Normal for a game host or dev server, unusual for anything else."
        steps = ["If you started a server or hosted a game, this is expected: use Mark as safe.",
                 "Otherwise open Task Manager > Details, find the program, right-click > Open file location, and check it. End it and scan if unsure.",
                 "Windows Security > Firewall & network protection > Allow an app through firewall shows what is permitted."]
        ev = _chips(("Program", data.get("proc")), ("Port", data.get("port")), ("Where", _LOC.get(data.get("loc"))), ("Signature", _SIG.get(data.get("sig"))))
    elif rule == "suspicious_chain":
        title = f"{data.get('parent')} started {data.get('child')}"
        summary = "Documents, PDF readers and browsers don't normally open a command shell. This is how a malicious attachment or download usually begins."
        steps = ["Close the document or page that was open. Don't enable editing or macros.", SCAN_STEP,
                 "If you didn't open anything just before this, treat it as a possible compromise: turn Wi-Fi off, then " + OTHER_DEVICE_STEP[0].lower() + OTHER_DEVICE_STEP[1:]]
        ev = _chips(("Started by", data.get("parent")), ("Started", data.get("child")))
    elif rule == "beaconing":
        title = f"{data.get('proc')} contacts the same server at fixed intervals"
        summary = (f"It opened {data.get('n')} separate connections to one outside address about every "
                   f"{int(round(data.get('interval_s') or 0))} s. Remote-control malware often 'phones home' like this. It is also how some update checkers behave.")
        steps = ["Open Task Manager > Details, find the program, right-click > Open file location, and check that you recognise it.",
                 "If you don't: end the task, delete the file, and " + SCAN_STEP[0].lower() + SCAN_STEP[1:],
                 "If it is software you installed, use Mark as safe."]
        ev = _chips(("Program", data.get("proc")), ("Server", f"{data.get('dest')}:{data.get('port')}"), ("Every", f"{int(round(data.get('interval_s') or 0))} s"),
                    ("Where", _LOC.get(data.get("loc"))), ("Signature", _SIG.get(data.get("sig"))))
    elif rule == "failed_logons":
        title, summary = f"{data.get('count')} failed Windows sign-ins in 15 minutes", "Someone, or a program, may be guessing a password."
        steps = ["If you were mistyping, ignore this. Otherwise check whether Remote Desktop is on and turn it off.",
                 "Use a long password or PIN. Event Viewer > Windows Logs > Security (event 4625) shows the attempts."]
        ev = _chips(("Failed attempts", data.get("count")))
    else:
        title, summary, steps, ev = rule.replace("_", " "), "", [], []
    return {"title": title, "summary": summary, "steps": steps, "evidence": ev,
            "mitre": {"id": mitre[0], "name": mitre[1], "url": "https://attack.mitre.org/techniques/" + mitre[0].replace(".", "/") + "/"} if mitre else None}


_EXTENDED = {"file_burst", "win_event", "posture_fail", "proxy_changed", "gateway_mac_changed", "dns_changed", "outbound_risky", "usb_new", "admins_changed"}


def _mitre(m: Optional[Tuple[str, str]]) -> Optional[Dict[str, str]]:
    return {"id": m[0], "name": m[1], "url": "https://attack.mitre.org/techniques/" + m[0].replace(".", "/") + "/"} if m else None


def _describe_extended(rule: str, data: Dict[str, Any], mitre: Optional[Tuple[str, str]]) -> Dict[str, Any]:
    """Wording for the notice-v2 rules. Imported lazily: those modules import this one for its constants."""
    if rule == "file_burst":
        from telemetry import ransomware
        return {**ransomware.describe(data), "mitre": _mitre(mitre)}
    if rule == "win_event":
        from telemetry import winevents
        return winevents.describe(data)
    if rule == "posture_fail":
        from telemetry import posture
        return posture.describe(data)
    if rule in ("proxy_changed", "gateway_mac_changed", "dns_changed", "outbound_risky"):
        from telemetry import netwatch
        return netwatch.describe(rule, data)
    if rule == "usb_new":
        return {"title": "A new USB storage device was connected",
                "summary": "USB drives are a common way for malware to move between computers. A device ID is remembered only as an irreversible fingerprint, so a device you have seen before is not flagged again.",
                "steps": ["If it is your own drive or you just plugged something in, use Mark as safe.", "If you did not plug anything in, unplug it, and run a full Defender scan.", "Never open files named like documents that turn out to be programs (.exe, .lnk, .scr)."],
                "evidence": [], "mitre": _mitre(mitre)}
    # admins_changed
    return {"title": "The group of local administrators changed",
            "summary": f"The Administrators group now has {data.get('n', '?')} account(s)" + (f" (it had {data['prev_n']})" if data.get("prev_n") is not None else "") + ". Anyone in this group can change anything on the laptop, so unexpected additions are a classic privilege-escalation step. Installing some software also adds service accounts.",
            "steps": ["If you added an administrator or installed software that manages the laptop (remote support tools, VPN clients), use Mark as safe.",
                      "Otherwise open a terminal and run `net localgroup administrators` to see who is in the group; remove accounts you do not recognise (Settings > Accounts)."],
            "evidence": [{"label": "Administrator accounts", "value": str(data.get("n", "?"))}], "mitre": _mitre(mitre)}


# ----------------------------------------------------------------------- the notice shown before Allow

NOTICE: Dict[str, Any] = {
    "version": NOTICE_VERSION,
    "title": "Security monitoring",
    "purpose": "Looks for signs that something harmful is on this laptop, even when nothing is slow: malware Windows Defender found, programs set up to start with Windows, programs that open your laptop to the network, a document launching a command shell, or a program that keeps calling the same outside server.",
    "collects": [
        "Whether Windows Defender and the Windows Firewall are on, how old Defender's virus definitions are, and whether Remote Desktop is enabled.",
        "The names of Defender's recent detections (for example 'Trojan:Win32/...') and when they happened. Not which file was flagged.",
        "The names of programs set to start with Windows (startup entries, scheduled tasks, services), each with a coarse folder class and whether it is digitally signed. Not the path or command line.",
        "Which programs accept connections from the network: the program name and the port.",
        "When a document, PDF reader or browser starts a command shell: the two program names.",
        "For a program that opens connections to the same outside server at fixed intervals (only unsigned programs, or programs running from Temp or Downloads): its name, that server's address and port, and how often.",
        "How many Windows sign-ins failed in the last 15 minutes, as a number, if Windows lets the sampler read it.",
        "NEW in version 2: how many files were created, changed, deleted and renamed every ten seconds in your Documents, Desktop, Pictures, Downloads, Videos and Music folders, how many folders were touched, and how often each file extension (like .docx or .locked) appeared. Never file names, folder names or contents. Ransom-note-like names are counted on your laptop; only the count leaves it.",
        "NEW in version 2: for a burst of file changes, the names of the few programs that wrote the most data anywhere on the laptop at that moment, with whether each is signed and which kind of folder it runs from. This is an estimate: Windows does not say which program changed which file.",
        "NEW in version 2: how often these Windows events happened: a log was cleared, an account was created or added to Administrators, a service or scheduled task was installed, the firewall or Defender was changed or switched off, PowerShell marked a script as suspicious, a Remote Desktop sign-in, an unexpected restart. Types and counts only: never account names, event text or script contents.",
        "NEW in version 2: security settings as yes/no facts: BitLocker, Secure Boot, TPM, User Account Control, SmartScreen, Defender tamper protection, whether a restore point or shadow copy exists, how old the last Windows update is, and whether remote-access services are running.",
        "NEW in version 2: your default gateway, DNS servers and proxy setting (the router's hardware address only as an irreversible fingerprint, the proxy only as a class), how many connections are open, and, for programs running from Temp/Downloads or with an invalid signature, the outside address and port they connect to.",
        "NEW in version 2: a fingerprint of each USB storage device (never its name or serial number) and the number of local administrator accounts with a fingerprint of the group, to notice changes.",
        "NEW in version 2: whether this sampler runs as administrator, which Windows event logs it could read, and its own error counts, so the dashboard can tell 'nothing wrong' from 'could not look'.",
    ],
    "never": [
        "Window titles, web addresses, browsing history, file names, document contents or any program's command line.",
        "Passwords, keystrokes, screenshots, the clipboard, microphone or camera.",
        "What your network traffic contains, how much there is, or which sites you visit.",
        "Who failed to sign in, or from where.",
        "Names of files or folders, ransom-note text, account names, event messages, script contents, DNS queries, or any other device's traffic.",
    ],
    "stays": [
        "Findings come from fixed, open rules (security_catalog.yaml) on the dashboard server you run. No AI service, antivirus cloud or outside server is called.",
        "Data goes only to your own dashboard server and is stored in its local database file. Findings, incidents, sealed evidence copies and "
        f"finished action records are deleted {RETENTION_DAYS} days after they are resolved or closed; the ten-second file-activity counts after 24 hours; "
        "the audit log of your own actions after one year. Only the latest snapshot is kept.",
        "NEW in version 3: when a serious incident opens, a sealed copy of the numbers and program names behind it is kept (never file names, folder names or contents), "
        "so you can review it later and see that it was not changed.",
    ],
    "controls": [
        "You can turn this off at any time. Collection stops within seconds.",
        "'Delete my security data' removes everything stored for this device immediately.",
        "'Show what is stored' lists the exact records, so you can check this notice against reality.",
        "'Mark as safe' stops a program being flagged again. Every action is written to an audit log.",
        "Nothing is collected until you press Allow.",
        "NEW in version 3: two optional actions exist, both OFF for every device until you switch them on, and each needs your typed approval every time: ending one named program, "
        "and starting Windows Defender's own quick scan. Ending a program cannot be undone, and Habitus refuses Windows system programs, signed programs inside Windows or Program Files, "
        "and any program it cannot verify there. The program named for a burst of file changes is an estimate, so check it before you approve. "
        "Nothing is deleted, quarantined or blocked, and there is no remote command access.",
    ],
    "limits": [
        "This is an early-warning aid, not antivirus. It does not scan files and it blocks nothing by itself. Keep Windows Defender on.",
        "It looks every few seconds, so a program that starts and exits within a few seconds can be missed.",
        "Failed sign-ins can only be read with administrator rights; without them that check is skipped and shown as skipped.",
        f"For the first {LEARN_S // 60} minutes after you press Allow, programs already on the laptop are learned as normal. Anything clearly dangerous (for example one running from Temp or Downloads) is still flagged.",
        "File-activity warnings are behavioural: a backup tool, a big unzip or a build can look similar for a moment, so they carry a confidence level and the numbers behind them, never a verdict. By the time many files are changed, some damage may already be done; this does not stop anything.",
        "Without administrator rights the Security event log, BitLocker, TPM and shadow-copy checks cannot be read. They are shown as 'not read', never as fine.",
        "On a laptop the monitor sees only this laptop: not other devices, not the contents of traffic, and not traffic inside a VPN tunnel.",
    ],
}
