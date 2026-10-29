"""
src/telemetry/response.py: controlled, auditable response. There is NO remote shell and no free-form command anywhere in this module.

What can happen, and who decides:

  automatic and safe (policy default ON, can be turned off)
    notify              desktop alert for high/critical findings (monitor.py)
    create incident     incidents.py
    preserve evidence   an insert-only, hash-sealed copy of an incident's evidence is stored on the server when a high/critical incident opens or worsens

  sensitive (policy default OFF; each use is proposed, approved, run once, and audited)
    terminate_process   the sampler ends processes of one program name, but only if their folder class and signature still match what the
                        finding recorded, never a protected Windows program, never the sampler itself, at most 5 processes
    defender_scan       the sampler starts a Microsoft Defender quick scan (changes nothing on disk)

  manual
    guided steps shown with an incident (disconnect from the network, restore from backup...). The person ticks them off; each tick is audited.

A sensitive action needs: policy enabled for that device -> a proposal -> a typed confirmation from the dashboard admin -> the device's own
sampler fetching it within 15 minutes -> a result reported back. Every step is written to the audit log and the incident history.
Rollback: neither action can be undone by Habitus. The proposal says so, and what the person can do instead (restart the program, etc.).
"""

from __future__ import annotations

from contextlib import closing
from datetime import datetime, timedelta, timezone
import hashlib
import json
import re
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from telemetry import incidents, security, security_store as store
from telemetry.security import NAME_RE, RANK

SCHEMA = """
CREATE TABLE IF NOT EXISTS security_response_policy (
    device_id TEXT PRIMARY KEY, allow_terminate INTEGER NOT NULL DEFAULT 0, allow_scan INTEGER NOT NULL DEFAULT 0,
    auto_preserve INTEGER NOT NULL DEFAULT 1, updated TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS security_responses (
    id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT NOT NULL, incident_id INTEGER, action TEXT NOT NULL, target TEXT NOT NULL,
    status TEXT NOT NULL, created TEXT NOT NULL, expires TEXT NOT NULL, approved_at TEXT, approved_by TEXT, dispatched_at TEXT,
    completed_at TEXT, result TEXT, rollback TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_responses_dev ON security_responses (device_id, status);
CREATE TABLE IF NOT EXISTS security_evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT NOT NULL, incident_id INTEGER NOT NULL, created TEXT NOT NULL,
    severity TEXT NOT NULL, sha256 TEXT NOT NULL, payload TEXT NOT NULL
);
CREATE TRIGGER IF NOT EXISTS security_evidence_no_update BEFORE UPDATE ON security_evidence BEGIN SELECT RAISE(ABORT, 'evidence is insert-only'); END;
"""

POLICY_KEY = {"terminate_process": "allow_terminate_process", "defender_scan": "allow_defender_scan"}

ACTIONS: Dict[str, Dict[str, Any]] = {
    "terminate_process": {
        "label": "End a program", "policy": "allow_terminate", "needs_target": True,
        "does": "The sampler on the laptop ends running copies of ONE program (same name, same kind of folder, same signature as the finding recorded), at most 5 copies.",
        "never": "Protected Windows programs, signed programs from Windows or Program Files, the sampler itself, and any program whose folder or signature no longer matches.",
        "rollback": {"reversible": False, "why": "An ended program cannot be un-ended and unsaved work in it is lost. No files are changed.",
                     "instead": ["Start the program again normally if it was legitimate.", "Nothing needs undoing on disk."]}},
    "defender_scan": {
        "label": "Start a Defender quick scan", "policy": "allow_scan", "needs_target": False,
        "does": "The sampler asks Microsoft Defender to run a quick scan. Defender decides what to do with anything it finds, as it normally would.",
        "never": "It does not delete or quarantine anything itself.",
        "rollback": {"reversible": True, "why": "A scan only reads files.", "instead": ["Cancel it from Windows Security > Virus & threat protection if it slows the laptop."]}},
}
MANUAL_STEPS = {
    "ransomware": ["Disconnect from Wi-Fi/Ethernet (keep the laptop on).", "Do not open or rename the affected files.", "Photograph or note any ransom message.",
                   "Restore from an offline backup after the cause is gone."],
    "evasion": ["Turn the protection back on in Windows Security.", "Run a full scan.", "Check who has administrator access."],
    "multi": ["Disconnect from the network if you do not recognise the activity.", "Run a full scan.", "Change important passwords from a different, trusted device."],
}
PROTECTED = {"system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "svchost.exe", "dwm.exe",
             "explorer.exe", "fontdrvhost.exe", "sihost.exe", "taskhostw.exe", "audiodg.exe", "memcompression", "msmpeng.exe", "nissrv.exe",
             "securityhealthservice.exe", "python.exe", "pythonw.exe", "powershell.exe", "pwsh.exe", "cmd.exe", "conhost.exe", "wmiprvse.exe",
             "spoolsv.exe", "taskmgr.exe", "ctfmon.exe", "searchindexer.exe", "runtimebroker.exe"}


def is_protected(name: str) -> bool:
    """Case, spaces, trailing dots and a missing ".exe" must not turn a protected program into an ordinary name ("LSASS", "lsass.exe.")."""
    n = str(name).strip().rstrip(". ").lower()
    return n in PROTECTED or n + ".exe" in PROTECTED


TTL = timedelta(minutes=15)           # a proposal that is not run within this long expires
DISPATCH_TIMEOUT = timedelta(minutes=5)
MAX_PENDING = 3
MAX_KILL = 5
STATUSES = ("proposed", "approved", "dispatched", "completed", "failed", "rejected", "expired", "cancelled")
PENDING = ("proposed", "approved", "dispatched")
OUTCOMES = ("done", "no_match", "refused_protected", "refused_mismatch", "refused_trusted", "error")


def _iso(dt: datetime) -> str:
    return store.iso(dt)


def _prep(cx: sqlite3.Connection) -> None:
    cx.row_factory = sqlite3.Row
    cx.executescript(incidents.SCHEMA)          # an incident reference is checked even before the first snapshot ever created the table
    cx.executescript(SCHEMA)


def _audit(cx: sqlite3.Connection, device: str, action: str, now: datetime, key: Optional[str] = None) -> None:
    cx.execute("INSERT INTO security_audit (ts, device_id, action, rule, key) VALUES (?,?,?,?,?)", (_iso(now), device, action, "response", key))


# ----------------------------------------------------------------------- policy

def get_policy(db: Path | str, device: str) -> Dict[str, Any]:
    with closing(store.connect(db)) as cx:
        _prep(cx)
        r = cx.execute("SELECT * FROM security_response_policy WHERE device_id=?", (device,)).fetchone()
    return {"device_id": device, "auto_preserve_evidence": bool(r["auto_preserve"]) if r else True, "allow_terminate_process": bool(r["allow_terminate"]) if r else False,
            "allow_defender_scan": bool(r["allow_scan"]) if r else False, "updated": r["updated"] if r else None,
            "defaults": "Safe automatic actions are on; sensitive actions are off until you turn them on for this device."}


def set_policy(db: Path | str, device: str, auto_preserve: bool, allow_terminate: bool, allow_scan: bool, now: Optional[datetime] = None) -> Dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    with closing(store.connect(db)) as cx, cx:
        _prep(cx)
        cx.execute("INSERT INTO security_response_policy (device_id, allow_terminate, allow_scan, auto_preserve, updated) VALUES (?,?,?,?,?) "
                   "ON CONFLICT(device_id) DO UPDATE SET allow_terminate=excluded.allow_terminate, allow_scan=excluded.allow_scan, auto_preserve=excluded.auto_preserve, updated=excluded.updated",
                   (device, int(allow_terminate), int(allow_scan), int(auto_preserve), _iso(now)))
        _audit(cx, device, "policy:" + ",".join(f"{k}={int(v)}" for k, v in (("preserve", auto_preserve), ("terminate", allow_terminate), ("scan", allow_scan))), now)
    return get_policy(db, device)


# ----------------------------------------------------------------------- evidence (automatic, safe)

def preserve(cx: sqlite3.Connection, device: str, iid: int, now: datetime) -> Optional[int]:
    """Seal a copy of the incident's evidence. Insert-only; the hash covers the payload so later edits would be visible."""
    _prep(cx)
    pol = cx.execute("SELECT auto_preserve FROM security_response_policy WHERE device_id=?", (device,)).fetchone()
    if pol is not None and not pol["auto_preserve"]:
        return None
    inc = incidents.get_cx(cx, device, iid)
    if inc is None or RANK[inc["severity"]] < RANK["high"]:
        return None
    last = cx.execute("SELECT severity, created FROM security_evidence WHERE incident_id=? ORDER BY id DESC LIMIT 1", (iid,)).fetchone()
    if last and RANK[last["severity"]] >= RANK[inc["severity"]] and store.parse(last["created"]) > now - timedelta(minutes=10):
        return None      # already sealed this level recently
    wins = [json.loads(r["data"]) for r in cx.execute("SELECT data FROM security_file_windows WHERE device_id=? AND start>=? ORDER BY start", (device, _iso(now - timedelta(minutes=30))))] \
        if cx.execute("SELECT name FROM sqlite_master WHERE name='security_file_windows'").fetchone() else []
    payload = json.dumps({"incident": inc, "file_windows_last_30_min": wins[-60:], "sealed": _iso(now)}, sort_keys=True, default=str)
    cur = cx.execute("INSERT INTO security_evidence (device_id, incident_id, created, severity, sha256, payload) VALUES (?,?,?,?,?,?)",
                     (device, iid, _iso(now), inc["severity"], hashlib.sha256(payload.encode()).hexdigest(), payload))
    incidents._log(cx, iid, now, "system", "evidence_preserved", {"evidence_id": cur.lastrowid, "sha256": hashlib.sha256(payload.encode()).hexdigest()[:16]})
    return cur.lastrowid


def evidence_list(db: Path | str, device: str) -> List[Dict[str, Any]]:
    with closing(store.connect(db)) as cx:
        _prep(cx)
        return [{"id": r["id"], "incident_id": r["incident_id"], "created": r["created"], "severity": r["severity"], "sha256": r["sha256"], "bytes": r["n"]}
                for r in cx.execute("SELECT id, incident_id, created, severity, sha256, LENGTH(payload) n FROM security_evidence WHERE device_id=? ORDER BY id DESC LIMIT 100", (device,))]


def evidence_get(db: Path | str, device: str, eid: int) -> Optional[Dict[str, Any]]:
    with closing(store.connect(db)) as cx:
        _prep(cx)
        r = cx.execute("SELECT * FROM security_evidence WHERE id=? AND device_id=?", (eid, device)).fetchone()
    if not r:
        return None
    ok = hashlib.sha256(r["payload"].encode()).hexdigest() == r["sha256"]
    return {"id": r["id"], "incident_id": r["incident_id"], "created": r["created"], "sha256": r["sha256"], "intact": ok, "payload": json.loads(r["payload"])}


# ----------------------------------------------------------------------- sensitive actions

def _clean_target(action: str, target: Dict[str, Any]) -> Dict[str, Any]:
    if not ACTIONS[action]["needs_target"]:
        return {}
    proc = str(target.get("proc", ""))
    if not re.fullmatch(NAME_RE, proc):
        raise ValueError("invalid program name")
    loc, sig = str(target.get("loc", "unknown")), str(target.get("sig", "unknown"))
    if loc not in security.LOCS or sig not in security.SIGS:
        raise ValueError("invalid target")
    if is_protected(proc):
        raise ValueError("this program is protected and can never be ended by Habitus")
    if loc in security.TRUSTED_LOCS and sig in ("signed", "microsoft"):
        raise ValueError("signed programs from Windows or Program Files are never ended by Habitus")
    return {"proc": proc, "loc": loc, "sig": sig}


def propose(db: Path | str, device: str, action: str, target: Optional[Dict[str, Any]] = None, incident_id: Optional[int] = None,
            now: Optional[datetime] = None) -> Dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    if action not in ACTIONS:
        raise ValueError("unknown action")
    spec = ACTIONS[action]
    clean = _clean_target(action, target or {})
    if not store.get_consent(db, device)["accepted"]:
        raise PermissionError("security monitoring is off for this device")
    if not get_policy(db, device)[POLICY_KEY[action]]:
        raise PermissionError("this action is not enabled for this device; turn it on in the response policy first")
    with closing(store.connect(db)) as cx, cx:
        _prep(cx)
        expire(cx, now)
        if incident_id is not None and not cx.execute("SELECT 1 FROM security_incidents WHERE id=? AND device_id=?", (incident_id, device)).fetchone():
            raise LookupError("no such incident for this device")
        if cx.execute("SELECT COUNT(*) n FROM security_responses WHERE device_id=? AND status IN ('proposed','approved','dispatched')", (device,)).fetchone()["n"] >= MAX_PENDING:
            raise OverflowError("too many pending actions for this device; wait for them to finish or expire")
        rid = cx.execute("INSERT INTO security_responses (device_id, incident_id, action, target, status, created, expires, rollback) VALUES (?,?,?,?,?,?,?,?)",
                         (device, incident_id, action, json.dumps(clean, sort_keys=True), "proposed", _iso(now), _iso(now + TTL), json.dumps(spec["rollback"]))).lastrowid
        _audit(cx, device, "proposed:" + action, now, str(rid))
        if incident_id is not None:
            incidents._log(cx, incident_id, now, "user", "response_proposed", {"response_id": rid, "action": action})
    return view(db, device, rid)  # type: ignore[return-value]


def _row_view(r: sqlite3.Row) -> Dict[str, Any]:
    spec = ACTIONS.get(r["action"], {})
    return {"id": r["id"], "device_id": r["device_id"], "incident_id": r["incident_id"], "action": r["action"], "label": spec.get("label", r["action"]),
            "does": spec.get("does"), "never": spec.get("never"), "target": json.loads(r["target"]) or None, "status": r["status"], "created": r["created"],
            "expires": r["expires"], "approved_at": r["approved_at"], "approved_by": r["approved_by"], "dispatched_at": r["dispatched_at"],
            "completed_at": r["completed_at"], "result": json.loads(r["result"]) if r["result"] else None, "rollback": json.loads(r["rollback"])}


def view(db: Path | str, device: str, rid: int) -> Optional[Dict[str, Any]]:
    with closing(store.connect(db)) as cx:
        _prep(cx)
        r = cx.execute("SELECT * FROM security_responses WHERE id=? AND device_id=?", (rid, device)).fetchone()
    return _row_view(r) if r else None


def history(db: Path | str, device: str, limit: int = 50) -> List[Dict[str, Any]]:
    with closing(store.connect(db)) as cx, cx:
        _prep(cx)
        expire(cx, datetime.now(timezone.utc))
        rows = cx.execute("SELECT * FROM security_responses WHERE device_id=? ORDER BY id DESC LIMIT ?", (device, max(1, min(200, limit)))).fetchall()
    return [_row_view(r) for r in rows]


def expire(cx: sqlite3.Connection, now: datetime) -> int:
    n = 0
    for r in cx.execute("SELECT id, device_id, incident_id, status, expires, dispatched_at FROM security_responses WHERE status IN ('proposed','approved','dispatched')").fetchall():
        if r["status"] == "dispatched":
            if now - store.parse(r["dispatched_at"]) <= DISPATCH_TIMEOUT:
                continue
            cx.execute("UPDATE security_responses SET status='failed', completed_at=?, result=? WHERE id=?", (_iso(now), json.dumps({"ok": False, "outcome": "no_report"}), r["id"]))
            _audit(cx, r["device_id"], "no_report", now, str(r["id"]))
        elif store.parse(r["expires"]) < now:
            cx.execute("UPDATE security_responses SET status='expired', completed_at=? WHERE id=?", (_iso(now), r["id"]))
            _audit(cx, r["device_id"], "expired", now, str(r["id"]))
        else:
            continue
        n += 1
        if r["incident_id"] is not None:
            incidents._log(cx, r["incident_id"], now, "system", "response_" + ("failed" if r["status"] == "dispatched" else "expired"), {"response_id": r["id"]})
    return n


def decide(db: Path | str, device: str, rid: int, decision: str, confirm: str = "", approver: str = "dashboard admin", now: Optional[datetime] = None) -> Dict[str, Any]:
    """decision: approve | reject | cancel. Approve needs the action name typed back exactly."""
    now = now or datetime.now(timezone.utc)
    with closing(store.connect(db)) as cx, cx:
        _prep(cx)
        expire(cx, now)
        r = cx.execute("SELECT * FROM security_responses WHERE id=? AND device_id=?", (rid, device)).fetchone()
        if r is None:
            raise LookupError("no such action")
        if decision == "approve":
            if r["status"] != "proposed":
                raise ValueError(f"cannot approve an action that is {r['status']}")
            if confirm != r["action"]:
                raise ValueError("type the action name to confirm")
            if not get_policy(db, device)[POLICY_KEY[r["action"]]]:
                raise PermissionError("the response policy no longer allows this action")
            cx.execute("UPDATE security_responses SET status='approved', approved_at=?, approved_by=? WHERE id=?", (_iso(now), approver[:40], rid))
            ev = "approved"
        elif decision in ("reject", "cancel"):
            if r["status"] not in ("proposed", "approved"):
                raise ValueError(f"cannot {decision} an action that is {r['status']}")
            cx.execute("UPDATE security_responses SET status=?, completed_at=? WHERE id=?", ("rejected" if decision == "reject" else "cancelled", _iso(now), rid))
            ev = "rejected" if decision == "reject" else "cancelled"
        else:
            raise ValueError("unknown decision")
        _audit(cx, device, ev + ":" + r["action"], now, str(rid))
        if r["incident_id"] is not None:
            incidents._log(cx, r["incident_id"], now, "user", "response_" + ev, {"response_id": rid, "action": r["action"]})
    return view(db, device, rid)  # type: ignore[return-value]


# ----------------------------------------------------------------------- what the sampler fetches and reports

def fetch_tasks(db: Path | str, device: str, now: Optional[datetime] = None) -> List[Dict[str, Any]]:
    """Approved actions for this device, marked dispatched so each is handed out once. Only after consent; only if the policy still allows it."""
    now = now or datetime.now(timezone.utc)
    if not store.get_consent(db, device)["accepted"]:
        return []
    pol = get_policy(db, device)
    out = []
    with closing(store.connect(db)) as cx, cx:
        _prep(cx)
        expire(cx, now)
        for r in cx.execute("SELECT * FROM security_responses WHERE device_id=? AND status='approved' ORDER BY id", (device,)).fetchall():
            if not pol[POLICY_KEY[r["action"]]]:
                cx.execute("UPDATE security_responses SET status='cancelled', completed_at=? WHERE id=?", (_iso(now), r["id"]))
                _audit(cx, device, "cancelled_by_policy:" + r["action"], now, str(r["id"]))
                continue
            cx.execute("UPDATE security_responses SET status='dispatched', dispatched_at=? WHERE id=?", (_iso(now), r["id"]))
            _audit(cx, device, "dispatched:" + r["action"], now, str(r["id"]))
            out.append({"id": r["id"], "action": r["action"], "target": json.loads(r["target"]), "expires": r["expires"]})
    return out


def report(db: Path | str, device: str, rid: int, ok: bool, outcome: str, count: int = 0, now: Optional[datetime] = None) -> Dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    if outcome not in OUTCOMES:
        raise ValueError("unknown outcome")
    with closing(store.connect(db)) as cx, cx:
        _prep(cx)
        r = cx.execute("SELECT * FROM security_responses WHERE id=? AND device_id=?", (rid, device)).fetchone()
        if r is None:
            raise LookupError("no such action")
        if r["status"] != "dispatched":
            raise ValueError(f"cannot report on an action that is {r['status']}")
        res = {"ok": bool(ok), "outcome": outcome, "count": max(0, min(int(count), 1000))}
        cx.execute("UPDATE security_responses SET status=?, completed_at=?, result=? WHERE id=?", ("completed" if ok else "failed", _iso(now), json.dumps(res), rid))
        _audit(cx, device, ("completed:" if ok else "failed:") + r["action"], now, str(rid))
        if r["incident_id"] is not None:
            incidents._log(cx, r["incident_id"], now, "agent", "response_" + ("completed" if ok else "failed"), {"response_id": rid, "action": r["action"], **res})
    return view(db, device, rid)  # type: ignore[return-value]


def manual_steps(kind: str) -> List[str]:
    return MANUAL_STEPS.get(kind, MANUAL_STEPS["multi"])


def tick_manual(db: Path | str, device: str, iid: int, step: int, done: bool, now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
    now = now or datetime.now(timezone.utc)
    inc = incidents.get(db, device, iid)
    if inc is None:
        return None
    steps = manual_steps(inc["kind"])
    if not 0 <= step < len(steps):
        raise ValueError("no such step")
    with closing(store.connect(db)) as cx, cx:
        _prep(cx)
        incidents._log(cx, iid, now, "user", "manual_step_done" if done else "manual_step_undone", {"step": step, "text": steps[step]})
        _audit(cx, device, "manual_step:" + str(step), now, str(iid))
    return incidents.get(db, device, iid)


def erase(cx: sqlite3.Connection, device: str) -> Dict[str, int]:
    """Delete my data removes responses and evidence too; the policy is a setting and stays."""
    _prep(cx)
    out = {"responses": cx.execute("DELETE FROM security_responses WHERE device_id=?", (device,)).rowcount,
           "evidence": cx.execute("DELETE FROM security_evidence WHERE device_id=?", (device,)).rowcount}
    return out


def purge(cx: sqlite3.Connection, now: datetime) -> None:
    _prep(cx)
    cx.execute("DELETE FROM security_responses WHERE status NOT IN ('proposed','approved','dispatched') AND COALESCE(completed_at, created) < ?",
               (_iso(now - timedelta(days=security.RETENTION_DAYS)),))
    cx.execute("DELETE FROM security_evidence WHERE created < ?", (_iso(now - timedelta(days=security.RETENTION_DAYS)),))


def preserve_many(db: Path | str, pairs: List[Any], now: Optional[datetime] = None) -> int:
    """For incidents formed outside an ingest (spike-led ones from the monitor tick). pairs: [(device, incident_id)]."""
    now = now or datetime.now(timezone.utc)
    n = 0
    with closing(store.connect(db)) as cx, cx:
        for device, iid in pairs:
            n += 1 if preserve(cx, device, iid, now) else 0
    return n
