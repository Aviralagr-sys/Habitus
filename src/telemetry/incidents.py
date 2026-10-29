"""
src/telemetry/incidents.py: turns separate findings and resource spikes into incidents a person can investigate.

An incident groups the signals that happened close together on one device. Everything about it is decided HERE, from rows already
stored on the server (security_findings, spike_events); the endpoint never says "this is an incident" or how severe it is.

  severity    how bad it is IF it is real (low/medium/high/critical): the worst lead signal, raised one level when signs from three or more
              different stages (for example tampering + new persistence + unusual network) fall in the same window
  confidence  how sure we are that it IS real (low/medium/high): the best lead signal's own confidence, raised one step when at least two
              different kinds of sign agree. One kind of sign alone is never rated above its own confidence.

A "lead" is a signal serious enough to open an incident on its own (severity >= high with confidence >= medium, or a resource spike that
triage traced to a threat). Weaker signals in the same window attach as context. Posture gaps (BitLocker, updates...) are context
only for ransomware incidents, where a missing backup matters.

Tables (telemetry_context.db): security_incidents, security_incident_members, security_incident_log (status history and audited actions).
"""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from telemetry import security, security_store as store
from telemetry.security import RANK

SCHEMA = """
CREATE TABLE IF NOT EXISTS security_incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT NOT NULL, kind TEXT NOT NULL, title TEXT NOT NULL,
    severity TEXT NOT NULL, confidence TEXT NOT NULL, status TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, opened_at TEXT NOT NULL, resolved_at TEXT,
    why TEXT NOT NULL DEFAULT '{}', notified INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_incidents_dev ON security_incidents (device_id, status);
CREATE TABLE IF NOT EXISTS security_incident_members (
    incident_id INTEGER NOT NULL, source TEXT NOT NULL, ref INTEGER NOT NULL, role TEXT NOT NULL, added_at TEXT NOT NULL,
    PRIMARY KEY (incident_id, source, ref)
);
CREATE TABLE IF NOT EXISTS security_incident_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id INTEGER NOT NULL, ts TEXT NOT NULL, actor TEXT NOT NULL,
    event TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_incident_log ON security_incident_log (incident_id);
"""

GAP = timedelta(minutes=30)          # signals closer together than this belong to one incident
LOOKBACK = timedelta(hours=6)        # only recent signals open or extend incidents
AUTO_RESOLVE = timedelta(hours=24)   # no new activity for this long: closed by the system, and logged as such
STATUSES = ("open", "investigating", "resolved", "false_positive", "accepted_risk")
ACTIVE = ("open", "investigating")
USER_TRANSITIONS = {"open": {"investigating", "resolved", "false_positive", "accepted_risk"},
                    "investigating": {"open", "resolved", "false_positive", "accepted_risk"},
                    "resolved": {"open"}, "false_positive": {"open"}, "accepted_risk": {"open"}}
NOTE_MAX = 300
LEVELS = ("low", "medium", "high")

EVASION_EVENTS = {"audit_cleared", "log_cleared", "audit_policy_changed", "defender_disabled", "defender_scan_disabled", "defender_tamper_blocked",
                  "firewall_rule_added", "firewall_rule_changed", "firewall_rule_deleted", "firewall_settings_changed"}
PERSIST_EVENTS = {"account_created", "account_enabled", "account_deleted", "admin_group_add", "task_created", "service_installed"}
CATEGORY_RULES = {"file_burst": "ransomware", "defender_off": "evasion", "firewall_off": "evasion", "persistence_new": "persistence",
                  "admins_changed": "persistence", "new_listener": "persistence", "usb_new": "initial_access", "rdp_enabled": "remote_access",
                  "failed_logons": "remote_access", "suspicious_chain": "execution", "defender_detection": "execution",
                  "beaconing": "network", "outbound_risky": "network", "proxy_changed": "network", "gateway_mac_changed": "network", "dns_changed": "network"}
CATEGORY_LABEL = {"ransomware": "mass file activity", "evasion": "protection tampering", "persistence": "persistence or new access", "execution": "suspicious program activity",
                   "network": "network changes", "remote_access": "remote access or sign-in attempts", "initial_access": "removable media", "resource": "resource spike"}

TITLE = {"ransomware": "Possible ransomware activity", "multi": "Several suspicious signs close together",
         "evasion": "Security protections were switched off or tampered with", "persistence": "New persistence or administrator access appeared",
         "execution": "A suspicious program ran", "network": "Network settings or connections look tampered with",
         "remote_access": "Remote access or sign-in attempts", "resource": "A resource spike traced to a suspicious program", "initial_access": "A new removable device was connected"}
BENIGN = {
    "ransomware": ["A backup or sync tool (OneDrive, Dropbox, File History) catching up.", "Unzipping an archive, importing photos, a git checkout, an installer or a build.", "An antivirus scan or a cleanup you started."],
    "evasion": ["You or an IT tool turned a protection off on purpose (for example while installing software).", "Another security product took over and switched Windows' own off."],
    "persistence": ["You installed software, which adds startup entries, services, tasks or service accounts.", "An update or driver installer."],
    "execution": ["A macro or script you meant to run.", "Developer tools or installers that start shells."],
    "network": ["You moved between networks, connected a VPN, or use a developer proxy tool.", "An updater or installer talking to its vendor."],
    "remote_access": ["You enabled Remote Desktop yourself, or mistyped a password several times."],
    "resource": ["A heavy job you started (render, build, game, scan)."], "initial_access": ["Your own USB drive."],
    "multi": ["Installing or updating software can touch several of these at once: check whether you just installed something."],
}
STEPS = {
    "ransomware": ["If you did not start a large file operation, disconnect from the network now and keep the laptop on.", "Do not open renamed files. End any program you do not recognise (Task Manager > Details, sort by Disk).", "Restore from an offline backup if files are being encrypted; do not pay or contact anyone yet."],
    "evasion": ["Turn the protection back on (Windows Security) and run a full scan.", "Check Event Viewer > Windows Logs > System and Security around the time shown."],
    "persistence": ["Review each new entry in the timeline; Mark as safe the ones you installed.", "Remove accounts or startup entries you do not recognise, then scan."],
    "execution": ["Close the document or page that was open and run a full scan.", "Check where the named program lives (Task Manager > Details > Open file location)."],
    "network": ["Settings > Network & internet: reset proxy and DNS to automatic if you did not set them.", "If on public Wi-Fi, disconnect and use mobile data or a VPN."],
    "remote_access": ["Turn off Remote Desktop unless needed; use a long password."], "resource": ["Open the named program in Task Manager and end it if unknown."],
    "initial_access": ["Scan the drive before opening anything on it."],
    "multi": ["Work through the timeline from the oldest sign to the newest and decide which ones you recognise.", "If you recognise none of them, run a full scan and change important passwords from a different, trusted device."],
}


# Measured on a real laptop: the file watcher cannot ask Windows which program changed which file, so it lists the programs that wrote the
# most data anywhere on the laptop while the files were changing. That list can include innocent programs.
WRITER_NOTE = ("These are the programs that wrote the most data on the whole laptop while the files were changing. Windows does not say which "
               "program changed which file, so an innocent program can appear here. Check them before acting on one.")


def _prep(cx: sqlite3.Connection) -> None:
    cx.row_factory = sqlite3.Row
    cx.executescript(SCHEMA)


def _iso(dt: datetime) -> str:
    return store.iso(dt)


def _pt(ts: Optional[str]) -> Optional[datetime]:
    try:
        return store.parse(ts) if ts else None
    except ValueError:
        return None


# ----------------------------------------------------------------------- signals

def _category(rule: str, key: str, data: Dict[str, Any]) -> Optional[str]:
    if rule == "win_event":
        t = data.get("type") or key
        return "evasion" if t in EVASION_EVENTS else "persistence" if t in PERSIST_EVENTS else "execution" if t == "ps_suspicious" else "remote_access" if t == "logon_remote" else None
    return CATEGORY_RULES.get(rule)


def _is_lead(sev: str, conf: str) -> bool:
    return RANK[sev] >= RANK["high"] and conf in ("medium", "high")


def signals(cx: sqlite3.Connection, device: str, now: datetime) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    horizon = _iso(now - LOOKBACK)
    for r in cx.execute("SELECT * FROM security_findings WHERE device_id=? AND status IN ('open','acknowledged') AND last_seen >= ?", (device, horizon)):
        data = json.loads(r["data"])
        if r["rule"] in ("posture_fail", "defender_stale"):
            out.append(_sig("finding", r["id"], r["rule"], r["key"], "posture", r["severity"], r["confidence"], r["first_seen"], r["last_seen"], data))
            continue
        cat = _category(r["rule"], r["key"], data)
        if cat:
            out.append(_sig("finding", r["id"], r["rule"], r["key"], cat, r["severity"], r["confidence"], r["first_seen"], r["last_seen"], data))
    if cx.execute("SELECT name FROM sqlite_master WHERE name='spike_events'").fetchone():
        for r in cx.execute("SELECT * FROM spike_events WHERE device_id=? AND suppressed=0 AND last_seen >= ?", (device, horizon)):
            threat = (r["cause"] or "") == "threat"
            sev = "high" if (threat and r["level"] == "crit") else "medium" if threat else "low"
            out.append(_sig("spike", r["id"], "spike", r["metric"], "resource", sev, "medium" if threat else "low", r["first_seen"], r["last_seen"],
                            {"metric": r["metric"], "level": r["level"], "value": r["value"], "peak": r["peak"], "median": r["median"], "cause": r["cause"]}))
    return out


def _sig(source, ref, rule, key, cat, sev, conf, t0, t1, data):
    return {"source": source, "ref": ref, "rule": rule, "key": key, "category": cat, "severity": sev, "confidence": conf,
            "t0": _pt(t0), "t1": _pt(t1), "data": data, "lead": cat != "posture" and _is_lead(sev, conf)}


# ----------------------------------------------------------------------- classification

def classify(members: List[Dict[str, Any]]) -> Dict[str, Any]:
    """kind, title, severity, confidence and the reasons, from the member signals only."""
    leads = [m for m in members if m["lead"]]
    meaningful = [m for m in members if m["category"] != "posture" and RANK[m["severity"]] >= RANK["medium"]]
    cats = {m["category"] for m in meaningful} | {m["category"] for m in leads}
    top = max(leads or members, key=lambda m: (RANK[m["severity"]], LEVELS.index(m["confidence"]) if m["confidence"] in LEVELS else 0))
    if "ransomware" in cats:
        kind = "ransomware"
    elif len(cats) >= 2:
        kind = "multi"
    else:
        kind = top["category"]
    sev_i = max((RANK[m["severity"]] for m in (leads or members)), default=0)
    sev_why = f"The most serious sign is rated {security.SEVERITIES[sev_i]} ({_label(top)})."
    if len(cats) >= 3 and sev_i < RANK["critical"]:
        sev_i += 1
        sev_why += f" Raised one level because signs from {len(cats)} different stages ({', '.join(CATEGORY_LABEL.get(c, c) for c in sorted(cats))}) fall in the same window."
    conf_i = max((LEVELS.index(m["confidence"]) for m in (leads or members) if m["confidence"] in LEVELS), default=0)
    conf_why = f"The strongest sign is itself rated {LEVELS[conf_i]} confidence."
    if len(cats) >= 2 and conf_i < len(LEVELS) - 1:
        conf_i += 1
        conf_why += f" Raised one step because {len(cats)} different kinds of sign agree."
    return {"kind": kind, "title": TITLE.get(kind, TITLE["multi"]), "severity": security.SEVERITIES[sev_i], "confidence": LEVELS[conf_i],
            "why": {"severity": sev_why, "confidence": conf_why, "categories": sorted(cats)}}


def _label(m: Dict[str, Any]) -> str:
    if m["source"] == "spike":
        return f"{m['key']} spike"
    return security.describe(m["rule"], m["key"], m["severity"], m["data"])["title"]


# ----------------------------------------------------------------------- correlation

def _members(cx: sqlite3.Connection, incident_id: int) -> List[sqlite3.Row]:
    return cx.execute("SELECT * FROM security_incident_members WHERE incident_id=?", (incident_id,)).fetchall()


def _log(cx: sqlite3.Connection, incident_id: int, now: datetime, actor: str, event: str, detail: Optional[Dict[str, Any]] = None) -> None:
    cx.execute("INSERT INTO security_incident_log (incident_id, ts, actor, event, detail) VALUES (?,?,?,?,?)",
               (incident_id, _iso(now), actor, event, json.dumps(detail or {}, sort_keys=True)))


def correlate(cx: sqlite3.Connection, device: str, now: datetime) -> List[int]:
    """Open or extend incidents for this device from its current signals. Returns the incident ids touched."""
    _prep(cx)
    sigs = signals(cx, device, now)
    used = {(r["source"], r["ref"]) for r in cx.execute(
        "SELECT m.source, m.ref FROM security_incident_members m JOIN security_incidents i ON i.id=m.incident_id WHERE i.device_id=? AND m.role='lead'", (device,))}
    fresh = sorted((s for s in sigs if s["lead"] and (s["source"], s["ref"]) not in used), key=lambda s: s["t0"] or now)
    touched: Dict[int, List[Dict[str, Any]]] = {}
    open_inc = cx.execute("SELECT * FROM security_incidents WHERE device_id=? AND status IN ('open','investigating')", (device,)).fetchall()
    clusters: List[List[Dict[str, Any]]] = []
    for s in fresh:
        t0, t1 = s["t0"] or now, s["t1"] or now
        home = next((i for i in open_inc if (_pt(i["first_seen"]) - GAP) <= t1 and t0 <= (_pt(i["last_seen"]) + GAP)), None)
        if home is not None:
            touched.setdefault(home["id"], []).append(s)
            continue
        if clusters and t0 <= max((x["t1"] or now) for x in clusters[-1]) + GAP:
            clusters[-1].append(s)
        else:
            clusters.append([s])
    for cl in clusters:
        iid = cx.execute("INSERT INTO security_incidents (device_id, kind, title, severity, confidence, status, first_seen, last_seen, opened_at) "
                         "VALUES (?,?,?,?,?,?,?,?,?)", (device, "multi", "", "low", "low", "open", _iso(min(x["t0"] or now for x in cl)),
                                                       _iso(max(x["t1"] or now for x in cl)), _iso(now))).lastrowid
        _log(cx, iid, now, "system", "opened", {"lead_rules": sorted({x["rule"] for x in cl})})
        touched[iid] = cl
    out = []
    for iid, leads in touched.items():
        for s in leads:
            cx.execute("INSERT OR IGNORE INTO security_incident_members (incident_id, source, ref, role, added_at) VALUES (?,?,?,?,?)",
                       (iid, s["source"], s["ref"], "lead", _iso(now)))
        _refresh(cx, iid, device, sigs, now)
        out.append(iid)
    # incidents that are still open also pick up newly seen context
    for i in open_inc:
        if i["id"] not in touched:
            _refresh(cx, i["id"], device, sigs, now)
    auto_resolve(cx, now)
    return out


def _refresh(cx: sqlite3.Connection, iid: int, device: str, sigs: List[Dict[str, Any]], now: datetime) -> None:
    inc = cx.execute("SELECT * FROM security_incidents WHERE id=?", (iid,)).fetchone()
    mem = {(r["source"], r["ref"]): r["role"] for r in _members(cx, iid)}
    by_key = {(s["source"], s["ref"]): s for s in sigs}
    lead_sigs = [by_key[k] for k, role in mem.items() if role == "lead" and k in by_key]
    lead_sigs += [_stored_signal(cx, k) for k, role in mem.items() if role == "lead" and k not in by_key]
    lead_sigs = [s for s in lead_sigs if s]
    if not lead_sigs:
        return
    t0 = min(s["t0"] for s in lead_sigs if s["t0"])
    t1 = max(s["t1"] for s in lead_sigs if s["t1"])
    is_ransom = any(s["category"] == "ransomware" for s in lead_sigs)
    for s in sigs:
        k = (s["source"], s["ref"])
        if k in mem or not (s["t0"] and s["t1"]):
            continue
        if s["category"] == "posture" and not (is_ransom and s["key"] in ("backup", "defender_tamper", "defender_cfa", "bitlocker")):
            continue
        if s["t0"] - GAP <= t1 and t0 - GAP <= s["t1"]:
            cx.execute("INSERT OR IGNORE INTO security_incident_members (incident_id, source, ref, role, added_at) VALUES (?,?,?,?,?)", (iid, s["source"], s["ref"], "context", _iso(now)))
            mem[k] = "context"
    allm = [by_key.get(k) or _stored_signal(cx, k) for k in mem]
    allm = [m for m in allm if m]
    for m in allm:
        m["lead"] = mem[(m["source"], m["ref"])] == "lead"
    c = classify(allm)
    first = min(m["t0"] for m in allm if m["t0"] and m["lead"]) if any(m["lead"] and m["t0"] for m in allm) else _pt(inc["first_seen"])
    last = max([m["t1"] for m in allm if m["t1"]] + [_pt(inc["last_seen"])])
    changed = (c["severity"], c["confidence"], c["kind"]) != (inc["severity"], inc["confidence"], inc["kind"])
    cx.execute("UPDATE security_incidents SET kind=?, title=?, severity=?, confidence=?, first_seen=?, last_seen=?, why=? WHERE id=?",
               (c["kind"], c["title"], c["severity"], c["confidence"], _iso(first), _iso(last), json.dumps(c["why"]), iid))
    if changed and inc["title"]:
        _log(cx, iid, now, "system", "reclassified", {"severity": c["severity"], "confidence": c["confidence"], "kind": c["kind"]})


def _stored_signal(cx: sqlite3.Connection, key: Tuple[str, int]) -> Optional[Dict[str, Any]]:
    src, ref = key
    if src == "finding":
        r = cx.execute("SELECT * FROM security_findings WHERE id=?", (ref,)).fetchone()
        if not r:
            return None
        data = json.loads(r["data"])
        cat = _category(r["rule"], r["key"], data) or ("posture" if r["rule"] in ("posture_fail", "defender_stale") else "execution")
        return _sig("finding", ref, r["rule"], r["key"], cat, r["severity"], r["confidence"], r["first_seen"], r["last_seen"], data)
    r = cx.execute("SELECT * FROM spike_events WHERE id=?", (ref,)).fetchone() if cx.execute("SELECT name FROM sqlite_master WHERE name='spike_events'").fetchone() else None
    if not r:
        return None
    threat = (r["cause"] or "") == "threat"
    return _sig("spike", ref, "spike", r["metric"], "resource", "high" if (threat and r["level"] == "crit") else "medium" if threat else "low",
                "medium" if threat else "low", r["first_seen"], r["last_seen"],
                {"metric": r["metric"], "level": r["level"], "value": r["value"], "peak": r["peak"], "median": r["median"], "cause": r["cause"]})


def auto_resolve(cx: sqlite3.Connection, now: datetime) -> int:
    """Close incidents with no new activity for AUTO_RESOLVE. The system says so in the history; a person can reopen."""
    _prep(cx)
    n = 0
    for i in cx.execute("SELECT id, last_seen FROM security_incidents WHERE status IN ('open','investigating')").fetchall():
        if now - _pt(i["last_seen"]) > AUTO_RESOLVE:
            cx.execute("UPDATE security_incidents SET status='resolved', resolved_at=? WHERE id=?", (_iso(now), i["id"]))
            _log(cx, i["id"], now, "system", "auto_resolved", {"reason": "no new activity for 24 hours"})
            n += 1
    return n


def correlate_all(db: Path | str, now: Optional[datetime] = None) -> List[int]:
    """For every device that allowed monitoring (called by the monitor tick, so spike-only incidents form too)."""
    return [i for _, i in correlate_pairs(db, now)]


def correlate_pairs(db: Path | str, now: Optional[datetime] = None) -> List[Tuple[str, int]]:
    now = now or datetime.now(timezone.utc)
    out: List[Tuple[str, int]] = []
    with closing(store.connect(db)) as cx, cx:
        _prep(cx)
        for r in cx.execute("SELECT device_id FROM security_consent WHERE accepted=1 AND version=?", (security.NOTICE_VERSION,)).fetchall():
            out += [(r["device_id"], i) for i in correlate(cx, r["device_id"], now)]
        auto_resolve(cx, now)
    return out


# ----------------------------------------------------------------------- user actions and reads

def clean_note(note: Any) -> str:
    """A person's note: plain text, no control characters, bounded. The UI renders it as text, never as HTML."""
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", str(note or "")).strip()[:NOTE_MAX]


def set_status(db: Path | str, device: str, iid: int, status: str, note: str = "", actor: str = "user", now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
    if status not in STATUSES:
        raise ValueError("unknown status")
    now = now or datetime.now(timezone.utc)
    with closing(store.connect(db)) as cx, cx:
        _prep(cx)
        inc = cx.execute("SELECT * FROM security_incidents WHERE id=? AND device_id=?", (iid, device)).fetchone()
        if inc is None:
            return None
        if status == inc["status"]:
            raise ValueError("already " + status)
        if status not in USER_TRANSITIONS.get(inc["status"], set()):
            raise ValueError(f"cannot go from {inc['status']} to {status}")
        resolved_at = _iso(now) if status in ("resolved", "false_positive", "accepted_risk") else None
        cx.execute("UPDATE security_incidents SET status=?, resolved_at=? WHERE id=?", (status, resolved_at, iid))
        _log(cx, iid, now, actor, "status:" + status, {"note": clean_note(note)} if note else {})
        cx.execute("INSERT INTO security_audit (ts, device_id, action, rule, key) VALUES (?,?,?,?,?)", (_iso(now), device, "incident_" + status, "incident", str(iid)))
    return get(db, device, iid, now)


def record_action(db: Path | str, device: str, iid: int, actor: str, event: str, detail: Dict[str, Any], now: Optional[datetime] = None) -> None:
    """Used by the response framework: every response step lands in the incident's history."""
    now = now or datetime.now(timezone.utc)
    with closing(store.connect(db)) as cx, cx:
        _prep(cx)
        if cx.execute("SELECT 1 FROM security_incidents WHERE id=? AND device_id=?", (iid, device)).fetchone():
            _log(cx, iid, now, actor, event, detail)


def _shape_member(m: Dict[str, Any]) -> Dict[str, Any]:
    s = m
    t = {"ts": _iso(s["t0"]) if s["t0"] else None, "until": _iso(s["t1"]) if s["t1"] else None, "source": s["source"], "ref": s["ref"], "rule": s["rule"],
         "category": s["category"], "severity": s["severity"], "confidence": s["confidence"], "role": "lead" if s["lead"] else "context", "label": _label(s)}
    d = s["data"]
    if s["rule"] == "file_burst":
        st = d.get("stats", {})
        t["metrics"] = {k: st.get(k) for k in ("changes", "renamed", "created", "deleted", "dirs") if st.get(k)}
        t["processes"] = [w["proc"] for w in st.get("writers", [])][:3]
    elif s["rule"] == "suspicious_chain":
        t["processes"] = [d.get("parent"), d.get("child")]
    elif s["rule"] in ("persistence_new",):
        t["processes"] = [x for x in (d.get("name"), d.get("exe")) if x]
    elif s["rule"] in ("new_listener", "beaconing", "outbound_risky"):
        t["processes"] = [d.get("proc")]
        t["network"] = {k: d.get(k) for k in ("dest", "port", "interval_s") if d.get(k) is not None} or {"port": d.get("port")}
    elif s["rule"] in ("dns_changed", "gateway_mac_changed", "proxy_changed"):
        t["network"] = {k: d.get(k) for k in ("added", "gateway", "kind") if d.get(k)}
    elif s["rule"] == "defender_detection":
        t["processes"] = []
        t["detail"] = d.get("threat")
    elif s["source"] == "spike":
        t["metrics"] = {k: d.get(k) for k in ("level", "value", "peak", "median", "cause") if d.get(k) is not None}
    t["processes"] = [p for p in t.get("processes", []) if p]
    return t


def _row(i: sqlite3.Row) -> Dict[str, Any]:
    return {k: i[k] for k in ("id", "device_id", "kind", "title", "severity", "confidence", "status", "first_seen", "last_seen", "opened_at", "resolved_at")}


def get(db: Path | str, device: str, iid: int, now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
    with closing(store.connect(db)) as cx:
        return get_cx(cx, device, iid)


def get_cx(cx: sqlite3.Connection, device: str, iid: int) -> Optional[Dict[str, Any]]:
    """The full incident view, read through an existing connection (so a writer can see its own uncommitted changes)."""
    _prep(cx)
    inc = cx.execute("SELECT * FROM security_incidents WHERE id=? AND device_id=?", (iid, device)).fetchone()
    if inc is None:
        return None
    mem = {(r["source"], r["ref"]): r["role"] for r in _members(cx, iid)}
    shaped, lead_sigs = [], []
    for k, role in mem.items():
        sg = _stored_signal(cx, k)
        if sg:
            sg["lead"] = role == "lead"
            shaped.append(_shape_member(sg))
            if sg["lead"]:
                lead_sigs.append(sg)
    log = cx.execute("SELECT ts, actor, event, detail FROM security_incident_log WHERE incident_id=? ORDER BY id", (iid,)).fetchall()
    shaped.sort(key=lambda t: (t["ts"] or "", RANK.get(t["severity"], 0)))
    kind = inc["kind"]
    steps: List[str] = list(STEPS.get(kind, []))
    for sg in lead_sigs:
        if sg["source"] == "finding":
            for st in security.describe(sg["rule"], sg["key"], sg["severity"], sg["data"])["steps"]:
                if st not in steps:
                    steps.append(st)
    out = {**_row(inc), "why": json.loads(inc["why"] or "{}"), "rules": sorted({t["rule"] for t in shaped}),
           "process_note": WRITER_NOTE if any(t["rule"] == "file_burst" and t.get("processes") for t in shaped) else "",
           "timeline": shaped, "processes": sorted({p for t in shaped for p in t.get("processes", [])}),
           "metrics": [{"label": t["label"], **t["metrics"]} for t in shaped if t.get("metrics")],
           "network": [{"label": t["label"], **t["network"]} for t in shaped if t.get("network")],
           "evidence_refs": [{"type": t["source"], "id": t["ref"], "rule": t["rule"]} for t in shaped],
           "benign_explanations": BENIGN.get(kind, BENIGN["multi"]), "investigation_steps": steps[:10],
           "history": [{"ts": r["ts"], "actor": r["actor"], "event": r["event"], **json.loads(r["detail"] or "{}")} for r in log],
           "allowed_statuses": sorted(USER_TRANSITIONS.get(inc["status"], set()))}
    return out


def list_incidents(db: Path | str, device: str, status: str = "active", limit: int = 100) -> List[Dict[str, Any]]:
    limit = max(1, min(500, limit))
    where, args = "device_id=?", [device]
    if status == "active":
        where += " AND status IN ('open','investigating')"
    elif status in STATUSES:
        where += " AND status=?"
        args.append(status)
    with closing(store.connect(db)) as cx:
        _prep(cx)
        rows = cx.execute(f"SELECT * FROM security_incidents WHERE {where} ORDER BY last_seen DESC LIMIT ?", (*args, limit)).fetchall()
        counts = {r["incident_id"]: r["n"] for r in cx.execute("SELECT incident_id, COUNT(*) n FROM security_incident_members GROUP BY incident_id")}
    out = [{**_row(r), "signals": counts.get(r["id"], 0)} for r in rows]
    out.sort(key=lambda i: i["last_seen"], reverse=True)                       # newest first...
    out.sort(key=lambda i: (i["status"] not in ACTIVE, -RANK[i["severity"]]))   # ...then active before closed, worst first (stable)
    return out


def pending_notifications(db: Path | str) -> List[Dict[str, Any]]:
    """High/critical incidents that were not already announced by a single high finding. Marks them told."""
    out: List[Dict[str, Any]] = []
    with closing(store.connect(db)) as cx, cx:
        _prep(cx)
        for i in cx.execute("SELECT * FROM security_incidents WHERE status='open' AND notified=0").fetchall():
            if RANK[i["severity"]] < RANK["high"]:
                continue
            cx.execute("UPDATE security_incidents SET notified=1 WHERE id=?", (i["id"],))
            rows = cx.execute("SELECT f.severity FROM security_incident_members m JOIN security_findings f ON f.id=m.ref WHERE m.incident_id=? AND m.source='finding' AND m.role='lead'", (i["id"],)).fetchall()
            if any(RANK[r["severity"]] >= RANK["high"] for r in rows):
                continue    # a finding already told the person; the incident adds no new alarm
            out.append({"device": i["device_id"], **_row(i)})
    return out


def purge(cx: sqlite3.Connection, now: datetime) -> None:
    _prep(cx)
    cutoff = _iso(now - timedelta(days=security.RETENTION_DAYS))
    old = [r["id"] for r in cx.execute("SELECT id FROM security_incidents WHERE status NOT IN ('open','investigating') AND COALESCE(resolved_at, last_seen) < ?", (cutoff,))]
    for iid in old:
        for t in ("security_incident_members", "security_incident_log"):
            cx.execute(f"DELETE FROM {t} WHERE incident_id=?", (iid,))
        cx.execute("DELETE FROM security_incidents WHERE id=?", (iid,))


def erase(cx: sqlite3.Connection, device: str) -> int:
    _prep(cx)
    ids = [r["id"] for r in cx.execute("SELECT id FROM security_incidents WHERE device_id=?", (device,))]
    for iid in ids:
        for t in ("security_incident_members", "security_incident_log"):
            cx.execute(f"DELETE FROM {t} WHERE incident_id=?", (iid,))
    return cx.execute("DELETE FROM security_incidents WHERE device_id=?", (device,)).rowcount
