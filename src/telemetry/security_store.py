"""
src/telemetry/security_store.py: where the consent decision, the latest snapshot and the findings live.

Tables in telemetry_context.db (created here, idempotent):
  security_consent   one row per device: did the person press Allow, for which notice version
  security_state     the newest snapshot as received (what "show what is stored" displays) + when learning began
  security_baseline  programs learned as normal, or marked safe by the person
  security_findings  one row per (device, rule, key): severity, status, counts, and a small JSON of names/numbers
  security_audit     who did what: consent changes, acknowledge, mark safe, delete

Finding statuses: open -> acknowledged | safe | resolved. "State" findings (a setting is off, a new startup entry)
resolve themselves when the condition is measured and found clear; "event" findings (Defender hit, Office
starting a shell) stay until a person reviews them or they age out.
"""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional

from telemetry import incidents, response, security, security_ext
from telemetry.security import NOTICE_VERSION, RANK, RETENTION_DAYS, RULES

SCHEMA = """
CREATE TABLE IF NOT EXISTS security_consent (
    device_id TEXT PRIMARY KEY, accepted INTEGER NOT NULL, version INTEGER NOT NULL, ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS security_state (
    device_id TEXT PRIMARY KEY, ts TEXT NOT NULL, learn_started TEXT, snapshot TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS security_baseline (
    device_id TEXT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL, first_seen TEXT NOT NULL,
    PRIMARY KEY (device_id, kind, key)
);
CREATE TABLE IF NOT EXISTS security_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL, rule TEXT NOT NULL, key TEXT NOT NULL,
    severity TEXT NOT NULL, confidence TEXT NOT NULL, status TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, count INTEGER NOT NULL DEFAULT 1,
    data TEXT NOT NULL, notified INTEGER NOT NULL DEFAULT 0, resolved_at TEXT,
    UNIQUE (device_id, rule, key)
);
CREATE INDEX IF NOT EXISTS idx_security_findings_dev ON security_findings (device_id, status);
CREATE TABLE IF NOT EXISTS security_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, device_id TEXT NOT NULL,
    action TEXT NOT NULL, rule TEXT, key TEXT
);
"""

STALE_S = 120            # a snapshot older than this means the sampler is not running
EVENT_EXPIRY_DAYS = 7    # an unreviewed event finding stops being "open" after this long
NOTIFY_MIN = RANK["high"]
BASELINE_RULES = {"persistence_new": "persistence", "new_listener": "listeners", "proxy_changed": "net",
                  "usb_new": "usb", "admins_changed": "accounts"}
SAFE_RULES = {"persistence_new", "new_listener", "suspicious_chain", "beaconing", "proxy_changed", "usb_new", "admins_changed"}   # others can only be acknowledged
ACTIONS = {"acknowledge", "safe", "reopen"}
_saves = {"n": 0}


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def connect(db: Path | str) -> sqlite3.Connection:
    p = Path(db)
    p.parent.mkdir(parents=True, exist_ok=True)
    cx = sqlite3.connect(str(p), timeout=10)
    cx.row_factory = sqlite3.Row
    cx.executescript(SCHEMA)
    return cx


def _audit(cx: sqlite3.Connection, device: str, action: str, now: datetime, rule: str = None, key: str = None) -> None:
    cx.execute("INSERT INTO security_audit (ts, device_id, action, rule, key) VALUES (?,?,?,?,?)",
               (iso(now), device, action, rule, key))


# ----------------------------------------------------------------------- consent

def get_consent(db: Path | str, device: str) -> Dict[str, Any]:
    with closing(connect(db)) as cx:
        r = cx.execute("SELECT accepted, version, ts FROM security_consent WHERE device_id=?", (device,)).fetchone()
    return {"device_id": device, "accepted": bool(r and r["accepted"] and r["version"] == NOTICE_VERSION),
            "since": r["ts"] if r else None, "version": r["version"] if r else None, "current_version": NOTICE_VERSION,
            "needs_update": bool(r and r["accepted"] and r["version"] != NOTICE_VERSION)}


def set_consent(db: Path | str, device: str, accepted: bool, now: Optional[datetime] = None) -> Dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    with closing(connect(db)) as cx, cx:
        cx.execute(
            "INSERT INTO security_consent (device_id, accepted, version, ts) VALUES (?,?,?,?) "
            "ON CONFLICT(device_id) DO UPDATE SET accepted=excluded.accepted, version=excluded.version, ts=excluded.ts",
            (device, 1 if accepted else 0, NOTICE_VERSION, iso(now)))
        _audit(cx, device, "allow" if accepted else "turn_off", now)
    return get_consent(db, device)


def delete_device(db: Path | str, device: str, now: Optional[datetime] = None) -> Dict[str, int]:
    """Erase the snapshot, baseline and findings. The consent decision and the audit trail are kept."""
    now = now or datetime.now(timezone.utc)
    with closing(connect(db)) as cx, cx:
        out = {t: cx.execute(f"DELETE FROM {t} WHERE device_id=?", (device,)).rowcount
               for t in ("security_state", "security_baseline", "security_findings")}
        ext = security_ext.erase(cx, device)
        ext["incidents"] = incidents.erase(cx, device)
        ext.update(response.erase(cx, device))
        _audit(cx, device, "delete_data", now)
    return {"snapshots": out["security_state"], "baseline": out["security_baseline"], "findings": out["security_findings"], **ext}


# ----------------------------------------------------------------------- write

def _baseline(cx: sqlite3.Connection, device: str) -> Dict[str, set]:
    out: Dict[str, set] = {"persistence": set(), "listeners": set(), "net": set(), "usb": set(), "accounts": set()}
    for r in cx.execute("SELECT kind, key FROM security_baseline WHERE device_id=?", (device,)):
        out.setdefault(r["kind"], set()).add(r["key"])
    return out


def _apply(cx: sqlite3.Connection, device: str, dets: List[Dict[str, Any]], snap: Dict[str, Any], now: datetime) -> None:
    ts = iso(now)
    present = set()
    for d in dets:
        present.add((d["rule"], d["key"]))
        row = cx.execute("SELECT * FROM security_findings WHERE device_id=? AND rule=? AND key=?",
                         (device, d["rule"], d["key"])).fetchone()
        data = json.dumps(d["data"], sort_keys=True)
        if row is None:
            cx.execute("INSERT INTO security_findings (device_id, rule, key, severity, confidence, status, first_seen, last_seen, data) "
                       "VALUES (?,?,?,?,?,?,?,?,?)", (device, d["rule"], d["key"], d["severity"], d["confidence"], "open", ts, ts, data))
        elif row["status"] == "safe":
            continue   # the person said this one is fine
        elif row["status"] == "resolved":
            cx.execute("UPDATE security_findings SET severity=?, confidence=?, status='open', first_seen=?, last_seen=?, count=1, "
                       "data=?, notified=0, resolved_at=NULL WHERE id=?", (d["severity"], d["confidence"], ts, ts, data, row["id"]))
        else:
            escalated = RANK[d["severity"]] > RANK[row["severity"]]
            cx.execute("UPDATE security_findings SET severity=?, confidence=?, last_seen=?, count=count+1, data=?, notified=? WHERE id=?",
                       (d["severity"] if escalated else row["severity"], d["confidence"], ts, data,
                        0 if escalated else row["notified"], row["id"]))
    # State findings close only when this snapshot measured the thing and found it clear.
    for row in cx.execute("SELECT id, rule, key FROM security_findings WHERE device_id=? AND status IN ('open','acknowledged')",
                          (device,)).fetchall():
        if RULES.get(row["rule"], {}).get("kind") == "state" and (row["rule"], row["key"]) not in present \
                and security.input_available(row["rule"], row["key"], snap):
            cx.execute("UPDATE security_findings SET status='resolved', resolved_at=? WHERE id=?", (ts, row["id"]))
    cutoff = iso(now - timedelta(days=EVENT_EXPIRY_DAYS))
    cx.execute("UPDATE security_findings SET status='resolved', resolved_at=? WHERE device_id=? AND status IN ('open','acknowledged') "
               "AND last_seen < ?", (ts, device, cutoff))


def ingest(db: Path | str, device: str, snap: Dict[str, Any], now: Optional[datetime] = None,
           cat: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Judge one snapshot (server time is used; the sender's clock is not trusted) and update the findings."""
    now = now or datetime.now(timezone.utc)
    cat = cat or security.load_catalog()
    ts = iso(now)
    with closing(connect(db)) as cx, cx:
        st = cx.execute("SELECT learn_started, ts, snapshot FROM security_state WHERE device_id=?", (device,)).fetchone()
        started = st["learn_started"] if st and st["learn_started"] else ts
        learning = (now - parse(started)).total_seconds() < security.LEARN_S
        base = _baseline(cx, device)
        dets, absorb = security.evaluate(snap, base, learning, cat)
        prev = json.loads(st["snapshot"]) if st else None
        d2, a2 = security_ext.evaluate(cx, device, snap, prev, st["ts"] if st else None, base, learning, now)
        dets += d2
        for kind, keys in a2.items():
            absorb.setdefault(kind, []).extend(keys)
        stored = {k: v for k, v in snap.items() if k != "files"}   # the 10-second windows live in their own table
        for kind, keys in absorb.items():
            for k in keys:
                cx.execute("INSERT OR IGNORE INTO security_baseline (device_id, kind, key, first_seen) VALUES (?,?,?,?)", (device, kind, k, ts))
        _apply(cx, device, dets, snap, now)
        for iid in incidents.correlate(cx, device, now):
            response.preserve(cx, device, iid, now)    # automatic and safe: a sealed copy of the evidence when an incident is high or worse
        cx.execute("INSERT OR REPLACE INTO security_state (device_id, ts, learn_started, snapshot) VALUES (?,?,?,?)",
                   (device, ts, started, json.dumps(stored, sort_keys=True)))
        _saves["n"] += 1
        if _saves["n"] % 200 == 0:
            purge(cx, now)
        n_open = cx.execute("SELECT COUNT(*) n FROM security_findings WHERE device_id=? AND status='open'", (device,)).fetchone()["n"]
    return {"learning": learning, "learn_ends": iso(parse(started) + timedelta(seconds=security.LEARN_S)), "open": n_open}


def purge(cx: sqlite3.Connection, now: Optional[datetime] = None) -> None:
    cutoff = iso((now or datetime.now(timezone.utc)) - timedelta(days=RETENTION_DAYS))
    cx.execute("DELETE FROM security_findings WHERE status IN ('resolved') AND COALESCE(resolved_at, last_seen) < ?", (cutoff,))
    cx.execute("DELETE FROM security_audit WHERE ts < ?", (iso((now or datetime.now(timezone.utc)) - timedelta(days=365)),))
    security_ext.purge(cx, now or datetime.now(timezone.utc))
    incidents.purge(cx, now or datetime.now(timezone.utc))
    response.purge(cx, now or datetime.now(timezone.utc))


def act(db: Path | str, device: str, finding_id: int, action: str, now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
    """acknowledge | safe | reopen. Returns the updated row, or None if that finding is not this device's."""
    if action not in ACTIONS:
        raise ValueError("unknown action")
    now = now or datetime.now(timezone.utc)
    with closing(connect(db)) as cx, cx:
        row = cx.execute("SELECT * FROM security_findings WHERE id=? AND device_id=?", (finding_id, device)).fetchone()
        if row is None:
            return None
        bl = BASELINE_RULES.get(row["rule"])
        if action == "acknowledge":
            cx.execute("UPDATE security_findings SET status='acknowledged' WHERE id=? AND status='open'", (row["id"],))
        elif action == "safe":
            if row["rule"] not in SAFE_RULES:
                raise ValueError("this kind of finding can only be acknowledged")
            cx.execute("UPDATE security_findings SET status='safe' WHERE id=?", (row["id"],))
            if bl:   # also learn it, so a later snapshot never raises it again
                cx.execute("INSERT OR IGNORE INTO security_baseline (device_id, kind, key, first_seen) VALUES (?,?,?,?)",
                           (device, bl, row["key"], iso(now)))
        else:
            cx.execute("UPDATE security_findings SET status='open', notified=1 WHERE id=?", (row["id"],))
            if bl:
                cx.execute("DELETE FROM security_baseline WHERE device_id=? AND kind=? AND key=?", (device, bl, row["key"]))
        _audit(cx, device, action, now, row["rule"], row["key"])
        out = cx.execute("SELECT * FROM security_findings WHERE id=?", (row["id"],)).fetchone()
    return _shape(out)


# ----------------------------------------------------------------------- read

def _shape(r: sqlite3.Row) -> Dict[str, Any]:
    data = json.loads(r["data"])
    d = security.describe(r["rule"], r["key"], r["severity"], data)
    return {"id": r["id"], "rule": r["rule"], "key": r["key"], "severity": r["severity"], "confidence": r["confidence"],
            "status": r["status"], "kind": RULES.get(r["rule"], {}).get("kind", "state"), "first_seen": r["first_seen"],
            "last_seen": r["last_seen"], "count": r["count"], "resolved_at": r["resolved_at"],
            "can_mark_safe": r["rule"] in SAFE_RULES, **d}


def findings(db: Path | str, device: str, status: str = "active", limit: int = 100) -> List[Dict[str, Any]]:
    """status: active (open + acknowledged) | open | acknowledged | safe | resolved | all."""
    limit = max(1, min(500, limit))
    where, args = "device_id=?", [device]
    if status == "active":
        where += " AND status IN ('open','acknowledged')"
    elif status in ("open", "acknowledged", "safe", "resolved"):
        where += " AND status=?"
        args.append(status)
    with closing(connect(db)) as cx:
        rows = cx.execute(f"SELECT * FROM security_findings WHERE {where}", args).fetchall()
    out = [_shape(r) for r in rows]
    out.sort(key=lambda f: f["last_seen"], reverse=True)   # stable: newest first within the same severity
    out.sort(key=lambda f: (f["status"] != "open", -RANK[f["severity"]]))
    return out[:limit]


def latest_snapshot(db: Path | str, device: str) -> Optional[Dict[str, Any]]:
    with closing(connect(db)) as cx:
        r = cx.execute("SELECT ts, learn_started, snapshot FROM security_state WHERE device_id=?", (device,)).fetchone()
    if not r:
        return None
    return {"ts": r["ts"], "learn_started": r["learn_started"], "snapshot": json.loads(r["snapshot"])}


def overview(db: Path | str, device: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    consent = get_consent(db, device)
    st = latest_snapshot(db, device)
    acts = findings(db, device, "active")
    open_ = [f for f in acts if f["status"] == "open"]
    snap = st["snapshot"] if st else None
    age = (now - parse(st["ts"])).total_seconds() if st else None
    learning_ends = parse(st["learn_started"]) + timedelta(seconds=security.LEARN_S) if st and st["learn_started"] else None
    with closing(connect(db)) as cx:
        reviewed = cx.execute("SELECT COUNT(*) n FROM security_findings WHERE device_id=? AND status IN ('acknowledged','safe')",
                              (device,)).fetchone()["n"]
        resolved = cx.execute("SELECT COUNT(*) n FROM security_findings WHERE device_id=? AND status='resolved'", (device,)).fetchone()["n"]
    by_sev = {s: sum(1 for f in open_ if f["severity"] == s) for s in security.SEVERITIES}
    return {
        "consent": consent, "monitoring": consent["accepted"],
        "last_seen": st["ts"] if st else None, "stale": age is None or age > STALE_S,
        "learning": {"active": bool(learning_ends and now < learning_ends and consent["accepted"]),
                     "ends_at": iso(learning_ends) if learning_ends else None},
        **security.score(f["severity"] for f in open_),
        "checks": security.posture_checks(snap),
        "watching": {"startup_entries": len(snap.get("persistence") or []), "listeners": len([l for l in snap.get("listeners") or [] if l.get("exposed")]),
                     "defender_events": len(snap.get("defender_events") or [])} if snap else None,
        "counts": {"open": len(open_), "by_severity": by_sev, "reviewed": reviewed, "resolved": resolved},
        "findings": acts,
    }


def recent_rows(db: Path | str, device: str) -> Dict[str, Any]:
    """The raw stored records, exactly as they sit in the database, for the 'show what is stored' view."""
    st = latest_snapshot(db, device)
    with closing(connect(db)) as cx:
        rows = cx.execute("SELECT id, rule, key, severity, confidence, status, first_seen, last_seen, count, data FROM security_findings "
                          "WHERE device_id=? ORDER BY last_seen DESC LIMIT 50", (device,)).fetchall()
        base = cx.execute("SELECT COUNT(*) n FROM security_baseline WHERE device_id=?", (device,)).fetchone()["n"]
    return {"device_id": device, "retention_days": RETENTION_DAYS, "snapshot": st, "baseline_entries": base,
            "findings": [{**{k: r[k] for k in r.keys() if k != "data"}, "data": json.loads(r["data"])} for r in rows]}


def audit_rows(db: Path | str, device: str, limit: int = 50) -> List[Dict[str, Any]]:
    limit = max(1, min(200, limit))
    with closing(connect(db)) as cx:
        rows = cx.execute("SELECT ts, action, rule, key FROM security_audit WHERE device_id=? ORDER BY id DESC LIMIT ?", (device, limit)).fetchall()
    return [dict(r) for r in rows]


def pending_notifications(db: Path | str, now: Optional[datetime] = None) -> List[Dict[str, Any]]:
    """High/critical findings nobody has been told about yet, for devices that allowed monitoring. Marks them told."""
    out: List[Dict[str, Any]] = []
    with closing(connect(db)) as cx, cx:
        rows = cx.execute(
            "SELECT f.* FROM security_findings f JOIN security_consent c ON c.device_id=f.device_id "
            "WHERE f.status='open' AND f.notified=0 AND c.accepted=1 AND c.version=?", (NOTICE_VERSION,)).fetchall()
        for r in rows:
            if RANK[r["severity"]] < NOTIFY_MIN:
                continue
            cx.execute("UPDATE security_findings SET notified=1 WHERE id=?", (r["id"],))
            out.append({"device": r["device_id"], **_shape(r)})
    return out
