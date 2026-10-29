"""
src/telemetry/security_views.py: read models for the Security page's views. Pure reads over the context database.

Every view returns a `state` so the page can tell apart "nothing wrong" from "nothing known":
  no_consent  the person has not pressed Allow (or must re-read a changed notice)
  no_data     consent is on but the sampler has not reported yet
  stale       the last report is older than STALE_S: the data shown is the last known, not current
  ok          fresh data
A section that could not be read carries its own `status` (needs_admin / not_reporting / unsupported); a failed or missing reading is
never converted into a zero, an empty list that looks healthy, or a green tick.
"""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from telemetry import incidents, netwatch, posture, ransomware, security, security_ext, security_store as store, spikes, winevents
from telemetry.security_models import EVENT_SOURCES

STALE_S = store.STALE_S
LIMITS_NETWORK = [
    "Only this laptop is observed: other devices on the network, the router's own logs and inbound scans are not visible.",
    "Traffic content, volume and DNS queries are never read.",
    "Traffic inside a VPN tunnel looks like one connection to the VPN server.",
    "Programs are named with a destination only if they run from Temp/Downloads or have an invalid signature.",
]
COLLECTORS = [
    ("files", "Folder activity watcher", "Counts file changes in your Documents, Desktop, Pictures, Downloads, Videos and Music folders."),
    ("events", "Windows event logs", "Counts security-relevant events (log cleared, account changes, firewall or Defender changes...)."),
    ("posture2", "System security settings", "BitLocker, Secure Boot, TPM, UAC, SmartScreen, updates, remote-access services."),
    ("net", "Network settings and connections", "Gateway, DNS, proxy, connection counts."),
    ("usb", "USB devices", "Fingerprints of connected USB devices."),
    ("accounts", "Administrator group", "Size and fingerprint of the local Administrators group."),
    ("posture", "Defender and firewall", "Real-time protection, definitions, firewall profiles, Remote Desktop."),
    ("persistence", "Startup entries", "Run keys, startup folder, scheduled tasks, services."),
    ("listeners", "Listening programs", "Programs accepting network connections."),
    ("chains", "Program chains", "Documents or browsers starting command shells."),
    ("beacons", "Connection rhythm", "Programs that call one server at fixed intervals."),
    ("defender_events", "Defender detections", "Threats Defender found."),
    ("failed_logons", "Failed sign-ins", "Counts failed Windows sign-ins (needs administrator rights)."),
]
NEEDS_ADMIN = {"failed_logons", "events"}      # events: only the Security log needs it; the others still work, see the sources list
RULE_NEEDS = {   # rule -> (coverage key the rule depends on, what it needs)
    "file_burst": ("files", "the folder watcher"), "win_event": ("events", "at least one Windows event log"),
    "posture_fail": ("posture2", "the security-settings reader"), "proxy_changed": ("net", "the network reader"),
    "gateway_mac_changed": ("net", "the network reader"), "dns_changed": ("net", "the network reader"), "outbound_risky": ("net", "the network reader"),
    "usb_new": ("usb", "the USB reader"), "admins_changed": ("accounts", "the Administrators-group reader"),
    "defender_off": ("posture", "the Defender reader"), "defender_stale": ("posture", "the Defender reader"), "firewall_off": ("posture", "the Defender reader"),
    "rdp_enabled": ("posture", "the Defender reader"), "persistence_new": ("persistence", "the startup-entry reader"), "new_listener": ("listeners", "the listener reader"),
    "suspicious_chain": ("chains", "the process reader"), "beaconing": ("beacons", "the connection reader"),
    "defender_detection": ("defender_events", "the Defender-events reader"), "failed_logons": ("failed_logons", "administrator rights"),
}


def _now(now: Optional[datetime]) -> datetime:
    return now or datetime.now(timezone.utc)


def base(db: Path | str, device: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    """consent + newest snapshot + a state/message every view starts from."""
    now = _now(now)
    consent = store.get_consent(db, device)
    st = store.latest_snapshot(db, device) if consent["accepted"] else None
    age = (now - store.parse(st["ts"])).total_seconds() if st else None
    if not consent["accepted"]:
        state, msg = "no_consent", ("The privacy notice changed: press Allow again to continue." if consent["needs_update"] else "Security monitoring is off. Nothing is collected.")
    elif not st:
        state, msg = "no_data", "Waiting for the first report from the sampler. Is it running on this device?"
    elif age > STALE_S:
        state, msg = "stale", f"The sampler last reported {int(age // 60)} min ago. What follows is the last known state, not the current one."
    else:
        state, msg = "ok", ""
    return {"device_id": device, "consent": consent, "state": state, "message": msg, "last_seen": st["ts"] if st else None,
            "age_s": int(age) if age is not None else None, "snap": st["snapshot"] if st else None}


def _out(b: Dict[str, Any], **kw: Any) -> Dict[str, Any]:
    return {k: b[k] for k in ("device_id", "state", "message", "last_seen", "age_s")} | {"consent": {"accepted": b["consent"]["accepted"], "needs_update": b["consent"]["needs_update"]}} | kw


def _count_by(rows: List[Dict[str, Any]], key: str) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for r in rows:
        out[r[key]] = out.get(r[key], 0) + 1
    return out


# ----------------------------------------------------------------------- 1. overview

def summary(db: Path | str, device: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    now = _now(now)
    b = base(db, device, now)
    ov = store.overview(db, device, now)
    inc = incidents.list_incidents(db, device, "active")
    rows = posture.assess(b["snap"], b["last_seen"]) if b["snap"] else []
    gaps = coverage_gaps(b["snap"]) if b["snap"] else []
    rw = ransomware_view(db, device, now)
    return _out(b, score=ov["score"] if b["state"] != "no_consent" else None, level=ov["level"] if b["state"] != "no_consent" else None,
                findings=ov["counts"], learning=ov["learning"],
                incidents={"open": len(inc), "by_severity": _count_by(inc, "severity"), "newest": inc[:3]},
                posture={"counts": _count_by(rows, "status"), "worst": [r for r in rows if r["status"] in ("failed", "warning")][:5], "total": len(rows)},
                ransomware={"state": rw["state"], "watcher": rw["watcher"], "current": rw["current"]},
                agent=agent_view(db, device, now)["agent"], coverage_gaps=gaps, top_findings=ov["findings"][:5])


def coverage_gaps(snap: Optional[Dict[str, Any]]) -> List[Dict[str, str]]:
    """What is NOT being watched right now, and why. An empty list means every collector read something on the last report."""
    if not snap:
        return []
    cov, agent = snap.get("coverage") or {}, snap.get("agent") or {}
    out = []
    for cid, label, _ in COLLECTORS:
        if cov.get(cid):
            continue
        if cid in ("files", "events", "posture2", "net", "usb", "accounts") and not agent:
            why = "The sampler is an older version that does not report this."
        elif cid == "failed_logons" or (cid == "events" and agent.get("is_admin") is False):
            why = "Needs administrator rights."
        elif cid == "files":
            why = "The folder watcher is not running (off in its config, or no watchable folders)."
        else:
            why = "Could not be read on the last check."
        out.append({"id": cid, "label": label, "why": why})
    return out


# ----------------------------------------------------------------------- 2. threat coverage (live)

def coverage_live(db: Path | str, device: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    """For each security rule: is the data it needs being read on this device right now?"""
    b = base(db, device, now)
    cov = (b["snap"] or {}).get("coverage") or {}
    rules = {}
    for rule, (key, what) in RULE_NEEDS.items():
        if b["state"] in ("no_consent", "no_data"):
            rules[rule] = {"active": False, "reason": b["message"]}
        elif cov.get(key):
            rules[rule] = {"active": True, "reason": "" if b["state"] == "ok" else b["message"]}
        else:
            rules[rule] = {"active": False, "reason": f"{what[0].upper() + what[1:]} did not report on the last check."}
    return _out(b, rules=rules)


# ----------------------------------------------------------------------- 8. posture

def posture_view(db: Path | str, device: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    b = base(db, device, now)
    rows = posture.assess(b["snap"], b["last_seen"]) if b["snap"] else []
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for r in rows:
        groups.setdefault(r["group"], []).append(r)
    return _out(b, checks=rows, groups=[{"name": g, "checks": c} for g, c in groups.items()], counts=_count_by(rows, "status"),
                statuses=list(posture.STATUSES))


# ----------------------------------------------------------------------- 9. ransomware

def ransomware_view(db: Path | str, device: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    now = _now(now)
    b = base(db, device, now)
    snap = b["snap"] or {}
    cov, agent = snap.get("coverage") or {}, snap.get("agent") or {}
    cat = ransomware.load_catalog()
    with closing(store.connect(db)) as cx:
        wins = _windows(cx, device, now, 1800)
        finds = [f for f in store.findings(db, device, "all", 50) if f["rule"] == "file_burst"][:10]
    cur = None
    judged = [w for w in wins if _ep(w["start"]) > now.timestamp() - cat["window"]["judge_s"] - 10]
    if judged:
        agg = ransomware.aggregate(judged)
        score, sigs = ransomware.score_span(agg, cat)
        lv = ransomware.level_for(score, cat)
        cur = {"score": score, "level": lv[0] if lv else None, "changes": agg["changes"], "renamed": agg["renamed"], "created": agg["created"],
               "deleted": agg["deleted"], "dirs": agg["dirs"], "signals": [{"id": s["id"], "points": s["points"], "n": s["n"]} for s in sigs]}
    if b["state"] in ("no_consent", "no_data"):
        status = "not_watching"
    elif not cov.get("files"):
        status = "watcher_off" if agent else "not_reporting"
    else:
        status = "watching" if b["state"] == "ok" else "stale"
    prot = {r["id"]: r for r in posture.assess(snap, b["last_seen"])} if snap else {}
    return _out(b, watcher={"status": status, "mode": agent.get("files_mode"), "unsent": agent.get("files_unsent"), "dropped": agent.get("files_dropped"),
                            "note": {"watching": "Counting file changes in your Documents, Desktop, Pictures, Downloads, Videos and Music folders.",
                                     "stale": "The sampler stopped reporting; nothing is being checked right now.",
                                     "watcher_off": "The sampler runs, but the folder watcher is not (its config may disable it, or none of the folders exist).",
                                     "not_reporting": "This sampler is an older version without the folder watcher.",
                                     "not_watching": "Not watching: monitoring is off or the sampler has not reported."}[status]},
                series=[{"start": w["start"], "changes": w["created"] + w["modified"] + w["deleted"] + w["renamed"], "renamed": w["renamed"], "created": w["created"],
                         "modified": w["modified"], "deleted": w["deleted"], "overflow": bool(w.get("overflow"))} for w in wins],
                current=cur, thresholds={"levels": {k: v["min_score"] for k, v in cat["levels"].items()}, "window_s": cat["window"]["judge_s"]},
                findings=finds, protections=[prot[k] for k in ("defender_cfa", "backup", "defender_tamper") if k in prot],
                limits=["It watches behaviour, not file contents, so it can be wrong in both directions.", "It cannot stop or undo anything.",
                        "Only the watched folders are covered; the per-folder list is in ~/.telemetry-agent/file_watch.json on the laptop."])


def _ep(ts: str) -> float:
    return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()


def _windows(cx: sqlite3.Connection, device: str, now: datetime, seconds: int) -> List[Dict[str, Any]]:
    cx.row_factory = sqlite3.Row
    cx.executescript(security_ext.SCHEMA)
    return [json.loads(r["data"]) for r in cx.execute("SELECT data FROM security_file_windows WHERE device_id=? AND start>=? ORDER BY start",
                                                      (device, store.iso(now - timedelta(seconds=seconds))))]


# ----------------------------------------------------------------------- 7. windows events

def events_view(db: Path | str, device: str, now: Optional[datetime] = None, limit: int = 100) -> Dict[str, Any]:
    now = _now(now)
    b = base(db, device, now)
    snap = b["snap"] or {}
    with closing(store.connect(db)) as cx:
        cx.row_factory = sqlite3.Row
        cx.executescript(security_ext.SCHEMA)
        recent = [dict(r) for r in cx.execute("SELECT type, event_ts, n FROM security_event_log WHERE device_id=? ORDER BY event_ts DESC LIMIT ?", (device, max(1, min(500, limit))))]
    for r in recent:
        sev, conf, m = winevents.SEVERITY.get(r["type"], ("info", "low", None))
        r.update({"time": store.iso(datetime.fromtimestamp(r["event_ts"], timezone.utc)), "title": winevents.TITLE.get(r["type"], r["type"]), "severity": sev,
                  "confidence": conf, "mitre": m[0] if m else None})
    totals = {}
    for r in recent:
        totals[r["type"]] = totals.get(r["type"], 0) + r["n"]
    findings = [f for f in store.findings(db, device, "all", 100) if f["rule"] == "win_event"]
    sources = winevents.source_report(snap.get("eventsrc") or []) if snap else []
    readable = [s for s in sources if s["status"] == "available"]
    return _out(b, sources=sources, sources_readable=len(readable), sources_total=len(sources),
                reading="none" if snap and not readable else "partial" if snap and len(readable) < len(sources) else "all" if snap else "unknown",
                events=recent, totals=totals, findings=findings,
                admin=(snap.get("agent") or {}).get("is_admin") if snap else None,
                note="Each row is a kind of event and when it last happened. Account names, messages and script text are never read.")


# ----------------------------------------------------------------------- 6. network

def network_view(db: Path | str, device: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    b = base(db, device, now)
    snap = b["snap"] or {}
    cov = snap.get("coverage") or {}
    net = snap.get("net") or {}
    findings = [f for f in store.findings(db, device, "active", 100) if f["rule"] in ("proxy_changed", "gateway_mac_changed", "dns_changed", "outbound_risky", "beaconing", "new_listener")]
    exposed = [l for l in snap.get("listeners", []) if l.get("exposed")]
    return _out(b, settings={k: net.get(k) for k in ("gateway_ip", "dns", "proxy", "vpn", "wifi")} if cov.get("net") else None,
                settings_status="ok" if cov.get("net") else "not_read", gateway_fingerprint=(net.get("gateway_mac") or "")[:8] or None,
                connections=net.get("conn") if cov.get("listeners") else None, top=net.get("top", []), outbound=net.get("outbound", []),
                listeners=exposed if cov.get("listeners") else None, beacons=snap.get("beacons", []) if cov.get("beacons") else None,
                findings=findings, limits=LIMITS_NETWORK)


# ----------------------------------------------------------------------- 5. processes

def processes_view(db: Path | str, device: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Security-relevant programs only (never the full process list): where each was seen, how it runs, and what flagged it."""
    now = _now(now)
    b = base(db, device, now)
    snap = b["snap"] or {}
    procs: Dict[str, Dict[str, Any]] = {}

    def p(name: str) -> Dict[str, Any]:
        return procs.setdefault(name, {"proc": name, "seen_as": [], "loc": None, "sig": None, "ports": [], "connections": 0, "hosts": 0, "written_mb": 0.0, "flags": []})

    for l in snap.get("listeners", []):
        e = p(l["proc"])
        e["seen_as"].append("listening" if l["exposed"] else "local listener")
        e["ports"].append(l["port"])
        e["loc"], e["sig"] = l.get("loc"), l.get("sig")
    for it in snap.get("persistence", []):
        if it.get("loc") in security.RISKY_LOCS or it.get("sig") in security.UNTRUSTED_SIGS:
            e = p(it.get("exe") or it["name"])
            e["seen_as"].append("starts with Windows (" + it["kind"].replace("_", " ") + ")")
            e["loc"], e["sig"] = it.get("loc"), it.get("sig")
    for c in snap.get("chains", []):
        p(c["parent"])["seen_as"].append("started " + c["child"])
        p(c["child"])["seen_as"].append("started by " + c["parent"])
    net = snap.get("net") or {}
    for t in net.get("top", []):
        e = p(t["proc"])
        e["connections"], e["hosts"] = t["n"], t["hosts"]
    for o in net.get("outbound", []):
        e = p(o["proc"])
        e["seen_as"].append("connected outside from " + {"temp": "Temp", "downloads": "Downloads"}.get(o["loc"], "an unusual place"))
        e["loc"], e["sig"] = o["loc"], o["sig"]
    with closing(store.connect(db)) as cx:
        wins = _windows(cx, device, now, 1800)
    for w in wins:
        for wr in w.get("writers") or []:
            e = p(wr["proc"])
            e["written_mb"] += float(wr.get("mb") or 0)
            e["loc"], e["sig"] = e["loc"] or wr.get("loc"), e["sig"] or wr.get("sig")
            if "heavy disk writer while files changed (estimate)" not in e["seen_as"]:
                e["seen_as"].append("heavy disk writer while files changed (estimate)")
    for f in store.findings(db, device, "active", 200):
        d = f
        for name in _names_in(f):
            if name in procs:
                procs[name]["flags"].append({"finding_id": d["id"], "rule": d["rule"], "severity": d["severity"], "title": d["title"]})
    out = []
    for e in procs.values():
        e["seen_as"] = sorted(set(e["seen_as"]))
        e["ports"] = sorted(set(e["ports"]))
        e["written_mb"] = round(e["written_mb"], 1)
        e["risk"] = max((f["severity"] for f in e["flags"]), key=lambda s: security.RANK[s], default=None)
        out.append(e)
    out.sort(key=lambda e: (-(security.RANK[e["risk"]] if e["risk"] else -1), e["proc"].lower()))
    return _out(b, processes=out[:100], note="Only programs that matter to security are listed: listening, starting with Windows from risky places, starting shells, "
                                               "talking outside, or writing heavily during a file burst. The full process list is never collected.")


def _names_in(f: Dict[str, Any]) -> List[str]:
    names = []
    for c in f.get("evidence", []):
        if c["label"] in ("Program", "Started by", "Started"):
            names.append(c["value"])
    k = f.get("key", "")
    names += [k.split(">")[0]] if ">" in k else []
    return names


# ----------------------------------------------------------------------- 10. agent health

def agent_view(db: Path | str, device: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    b = base(db, device, now)
    snap = b["snap"] or {}
    agent, cov = snap.get("agent") or {}, snap.get("coverage") or {}
    collectors = []
    for cid, label, what in COLLECTORS:
        if b["state"] in ("no_consent", "no_data"):
            st, detail = "off", b["message"]
        elif cov.get(cid):
            st, detail = ("reading" if b["state"] == "ok" else "stale"), what
        elif cid in NEEDS_ADMIN and agent.get("is_admin") is False:
            st, detail = "needs_admin", "Needs administrator rights; not being read."
        elif not agent and cid in ("files", "events", "posture2", "net", "usb", "accounts"):
            st, detail = "not_reported", "This sampler version does not report it."
        else:
            st, detail = "not_reading", "Did not read anything on the last check."
        collectors.append({"id": cid, "label": label, "status": st, "detail": detail})
    return _out(b, agent={"version": agent.get("version"), "platform": agent.get("platform"), "is_admin": agent.get("is_admin"),
                          "sampler_errors": agent.get("sampler_errors"), "files_mode": agent.get("files_mode"), "files_unsent": agent.get("files_unsent"),
                          "files_dropped": agent.get("files_dropped"), "uptime_s": agent.get("uptime_s"), "reporting": b["state"] == "ok",
                          "notice_version": b["consent"]["version"], "current_notice_version": security.NOTICE_VERSION} if snap or b["consent"]["accepted"] else None,
                collectors=collectors, event_sources=winevents.source_report(snap.get("eventsrc") or []) if snap else [], gaps=coverage_gaps(snap))


# ----------------------------------------------------------------------- 4. anomalies

def anomalies_view(context_db: Path | str, telemetry_db: Optional[Path | str], device: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    from telemetry import spike_runner
    now = _now(now)
    events = spike_runner.list_events(Path(context_db), device, "all", 60)
    baselines: Optional[List[Dict[str, Any]]] = None
    note = ""
    if telemetry_db and Path(telemetry_db).exists():
        try:
            baselines = spike_runner.baseline_view(Path(telemetry_db), device, now)
        except Exception:
            baselines, note = None, "The baseline could not be computed right now."
    else:
        note = "The telemetry database is not available, so the learned baselines cannot be shown."
    return {"device_id": device, "events": events, "baselines": baselines, "note": note,
            "how": ["Each metric has a rolling baseline of its own history (median and spread, ignoring earlier spikes).",
                    "A spike needs a high absolute level, a large rise over the baseline, and (usually) to persist for several samples. A level that is extreme by itself alerts at once.",
                    "A spike is judged alone: it does not need a second rule, the browser or the network. When the threshold advisor already alerts on the same metric the spike is kept as evidence instead of a second alert.",
                    "Resolution is about 15 seconds (the agent's sampling interval); shorter blips can be missed."]}


# ----------------------------------------------------------------------- 12. configuration

def config_view() -> Dict[str, Any]:
    rc = ransomware.load_catalog()
    return {
        "retention": {"findings_days": security.RETENTION_DAYS, "file_windows_hours": 24, "incidents_days": security.RETENTION_DAYS, "evidence_days": security.RETENTION_DAYS, "audit_days": 365,
                      "note": "Only the newest snapshot is kept; resolved findings, closed incidents and sealed evidence are deleted after the retention period."},
        "learning": {"minutes": security.LEARN_S // 60, "note": "After Allow, programs, listeners, proxy, USB devices and administrators already present become the baseline."},
        "notifications": {"findings": "Desktop alert for new findings rated high or critical.", "incidents": "A correlated incident rated high or critical that no single finding announced.",
                          "never": "Low and medium findings, resource spikes explained by what you were doing."},
        "ransomware": {"judged_window_s": rc["window"]["judge_s"], "thresholds": rc["thresholds"], "points": rc["points"], "levels": rc["levels"],
                       "default_folders": rc.get("default_roots", []), "excluded_folder_names": rc.get("default_excluded_dirs", []),
                       "agent_config_file": "~/.telemetry-agent/file_watch.json", "agent_config_example": '{"enabled": true, "roots": ["D:\\\\Work"], "exclude": ["my-cache"]}'},
        "spikes": [{"metric": r.key, "label": r.label, "min_absolute": r.min_abs, "min_rise": r.min_rise, "min_ratio": r.min_ratio, "sustain_samples": r.sustain,
                    "critical_at": None if r.crit_abs == float("inf") else r.crit_abs, "alert_alone_at": None if r.strong_abs == float("inf") else r.strong_abs, "unit": r.unit}
                   for r in spikes.RULES],
        "events": [{"type": t, "severity": winevents.SEVERITY[t][0], "confidence": winevents.SEVERITY[t][1], "title": winevents.TITLE[t]} for t in winevents.SEVERITY],
        "event_sources": [{"id": s, "log": winevents.LOG_NAMES[s], "needs": winevents.LOG_NEEDS[s]} for s in EVENT_SOURCES],
        "posture": {"update_warning_days": posture.UPDATE_WARN_DAYS, "update_failed_days": posture.UPDATE_FAIL_DAYS, "admins_warning_above": posture.ADMINS_WARN,
                    "restore_point_max_days": posture.MAX_RESTORE_AGE_DAYS},
        "incidents": {"group_within_minutes": int(incidents.GAP.total_seconds() // 60), "auto_resolve_hours": int(incidents.AUTO_RESOLVE.total_seconds() // 3600),
                      "lead_rule": "A sign opens an incident when it is rated high or critical with at least medium confidence.",
                      "severity_rule": "Worst lead sign, raised one level when three or more stages appear together.",
                      "confidence_rule": "Best lead sign's own confidence, raised one step when two or more kinds of sign agree."},
        "network": {"same_network_gap_s": int(netwatch.SAME_NETWORK_GAP_S), "known_resolvers": sorted(netwatch.KNOWN_RESOLVERS)[:12]},
        "editable": False, "note": "These come from the code and catalog files in the repository, so every number the dashboard uses can be audited. Change them there, with tests.",
    }
