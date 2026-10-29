"""
src/telemetry/activity_store.py: where activity records and the consent decision live.

Tables in telemetry_context.db (created here, idempotent):
  activity_consent  one row per device: did the person press Allow, for which notice version
  activity_samples  one row per sample: label + coarse numbers (no titles, URLs, paths, command lines)
  activity_apps     per sample, the top program families: name, process count, memory, CPU

Everything older than RETENTION_DAYS is deleted as new samples arrive.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional

from telemetry.activity import NOTICE_VERSION, RETENTION_DAYS, Catalog, classify, load_catalog

SCHEMA = """
CREATE TABLE IF NOT EXISTS activity_consent (
    device_id TEXT PRIMARY KEY,
    accepted INTEGER NOT NULL,
    version INTEGER NOT NULL,
    ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS activity_samples (
    device_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    activity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    fg_app TEXT,
    idle_s REAL,
    mem_total_mb REAL,
    mem_used_pct REAL,
    cpu_pct REAL,
    PRIMARY KEY (device_id, ts)
);
CREATE TABLE IF NOT EXISTS activity_apps (
    device_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    app TEXT NOT NULL,
    kind TEXT NOT NULL,
    procs INTEGER NOT NULL,
    mem_mb REAL NOT NULL,
    cpu_pct REAL NOT NULL,
    risk TEXT NOT NULL DEFAULT 'ok',
    PRIMARY KEY (device_id, ts, app)
);
CREATE INDEX IF NOT EXISTS idx_activity_samples_ts ON activity_samples (device_id, ts);
"""

GAP_S = 90          # a quiet stretch longer than this ends an activity run on the timeline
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


# ----------------------------------------------------------------------- consent

def get_consent(db: Path | str, device: str) -> Dict[str, Any]:
    with closing(connect(db)) as cx:
        r = cx.execute("SELECT accepted, version, ts FROM activity_consent WHERE device_id=?", (device,)).fetchone()
    granted = bool(r and r["accepted"] and r["version"] == NOTICE_VERSION)
    return {"device_id": device, "accepted": granted, "since": r["ts"] if r else None,
            "version": r["version"] if r else None, "current_version": NOTICE_VERSION,
            # a person who agreed to an older notice must be asked again
            "needs_update": bool(r and r["accepted"] and r["version"] != NOTICE_VERSION)}


def _forget_conclusions(cx: sqlite3.Connection, device: str) -> int:
    """
    Alerts whose cause was worked out from activity data go back to "cause unknown" once that data is
    withdrawn or deleted, so no conclusion outlives the data it came from. Only enums are rewritten.
    """
    try:
        return cx.execute(
            "UPDATE advisories SET cause='unknown', verdict=NULL WHERE device_id=? AND verdict LIKE 'activity\\_%' ESCAPE '\\'",
            (device,)).rowcount
    except sqlite3.OperationalError:   # the monitor has not created its table yet: nothing to forget
        return 0


def set_consent(db: Path | str, device: str, accepted: bool, now: Optional[datetime] = None) -> Dict[str, Any]:
    ts = iso(now or datetime.now(timezone.utc))
    with closing(connect(db)) as cx, cx:
        cx.execute(
            "INSERT INTO activity_consent (device_id, accepted, version, ts) VALUES (?,?,?,?) "
            "ON CONFLICT(device_id) DO UPDATE SET accepted=excluded.accepted, version=excluded.version, ts=excluded.ts",
            (device, 1 if accepted else 0, NOTICE_VERSION, ts))
        if not accepted:
            _forget_conclusions(cx, device)
    return get_consent(db, device)


def delete_device(db: Path | str, device: str) -> Dict[str, int]:
    """Erase every activity record for the device. The consent decision itself is kept."""
    with closing(connect(db)) as cx, cx:
        a = cx.execute("DELETE FROM activity_apps WHERE device_id=?", (device,)).rowcount
        s = cx.execute("DELETE FROM activity_samples WHERE device_id=?", (device,)).rowcount
        _forget_conclusions(cx, device)
    return {"samples": s, "apps": a}


# ----------------------------------------------------------------------- write

def save_snapshot(db: Path | str, device: str, snap: Dict[str, Any], cat: Optional[Catalog] = None,
                  now: Optional[datetime] = None) -> Dict[str, Any]:
    """Classify and store one sample (server time is used; the sender's clock is not trusted)."""
    cat = cat or load_catalog()
    now = now or datetime.now(timezone.utc)
    ts = iso(now)
    verdict = classify(snap, cat)
    with closing(connect(db)) as cx, cx:
        cx.execute(
            "INSERT OR REPLACE INTO activity_samples (device_id, ts, activity, confidence, fg_app, idle_s, mem_total_mb, mem_used_pct, cpu_pct) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (device, ts, verdict["activity"], verdict["confidence"], snap.get("fg_app"), snap.get("idle_s"),
             snap.get("mem_total_mb"), snap.get("mem_used_pct"), snap.get("cpu_pct")))
        for a in snap.get("apps") or []:
            info = cat.info(a["app"])
            cx.execute(
                "INSERT OR REPLACE INTO activity_apps (device_id, ts, app, kind, procs, mem_mb, cpu_pct, risk) VALUES (?,?,?,?,?,?,?,?)",
                (device, ts, info["id"], info["kind"], int(a["procs"]), float(a["mem_mb"]), float(a["cpu_pct"]),
                 "suspect" if a.get("risk") == "suspect" else "ok"))
        _saves["n"] += 1
        if _saves["n"] % 100 == 0:   # ~every 25 min at the default interval; apps has no ts-only index, so not every call
            purge(cx, now)
    return verdict


def purge(cx: sqlite3.Connection, now: Optional[datetime] = None, days: int = RETENTION_DAYS) -> None:
    cutoff = iso((now or datetime.now(timezone.utc)) - timedelta(days=days))
    cx.execute("DELETE FROM activity_apps WHERE ts < ?", (cutoff,))
    cx.execute("DELETE FROM activity_samples WHERE ts < ?", (cutoff,))


# ----------------------------------------------------------------------- read

def _apps_between(cx: sqlite3.Connection, device: str, start: str, end: str) -> List[sqlite3.Row]:
    return cx.execute("SELECT * FROM activity_apps WHERE device_id=? AND ts>=? AND ts<=?", (device, start, end)).fetchall()


def window_snapshot(db: Path | str, device: str, start: datetime, end: datetime) -> Optional[Dict[str, Any]]:
    """
    Average of all samples in [start, end] as one snapshot for activity.attribute / classify.
    A program missing from a tick counts as zero for that tick, so a 10 s burst isn't reported as steady load.
    None when nothing was sampled (consent off, sampler not running).
    """
    with closing(connect(db)) as cx:
        samples = cx.execute("SELECT * FROM activity_samples WHERE device_id=? AND ts>=? AND ts<=? ORDER BY ts",
                             (device, iso(start), iso(end))).fetchall()
        if not samples:
            return None
        rows = _apps_between(cx, device, iso(start), iso(end))
    n = len(samples)
    acc: Dict[str, Dict[str, float]] = defaultdict(lambda: {"procs": 0.0, "mem_mb": 0.0, "cpu_pct": 0.0, "suspect": 0})
    for r in rows:
        g = acc[r["app"]]
        g["procs"] += r["procs"]
        g["mem_mb"] += r["mem_mb"]
        g["cpu_pct"] += r["cpu_pct"]
        g["suspect"] |= 1 if r["risk"] == "suspect" else 0
    last = samples[-1]
    fg = Counter(s["fg_app"] for s in samples if s["fg_app"]).most_common(1)
    return {
        "mem_total_mb": last["mem_total_mb"], "idle_s": last["idle_s"], "fg_app": fg[0][0] if fg else None,
        "samples": n,
        "apps": [{"app": k, "procs": round(v["procs"] / n), "mem_mb": round(v["mem_mb"] / n, 1),
                  "cpu_pct": round(v["cpu_pct"] / n, 2), "risk": "suspect" if v["suspect"] else "ok"}
                 for k, v in acc.items()],
    }


def latest(db: Path | str, device: str, max_age_s: float = 120.0, now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
    """Newest sample as a snapshot (plus its timestamp), or None if there is none fresh enough."""
    now = now or datetime.now(timezone.utc)
    with closing(connect(db)) as cx:
        s = cx.execute("SELECT * FROM activity_samples WHERE device_id=? ORDER BY ts DESC LIMIT 1", (device,)).fetchone()
        if not s or (now - parse(s["ts"])).total_seconds() > max_age_s:
            return None
        apps = cx.execute("SELECT * FROM activity_apps WHERE device_id=? AND ts=?", (device, s["ts"])).fetchall()
    return {"ts": s["ts"], "mem_total_mb": s["mem_total_mb"], "mem_used_pct": s["mem_used_pct"], "cpu_pct": s["cpu_pct"],
            "idle_s": s["idle_s"], "fg_app": s["fg_app"],
            "apps": [{"app": a["app"], "procs": a["procs"], "mem_mb": a["mem_mb"], "cpu_pct": a["cpu_pct"], "risk": a["risk"]}
                     for a in apps]}


def timeline(db: Path | str, device: str, start: datetime, end: datetime) -> List[Dict[str, Any]]:
    """Consecutive samples with the same label merged into runs: [{start, end, activity}]."""
    with closing(connect(db)) as cx:
        rows = cx.execute("SELECT ts, activity FROM activity_samples WHERE device_id=? AND ts>=? AND ts<=? ORDER BY ts",
                          (device, iso(start), iso(end))).fetchall()
    runs: List[Dict[str, Any]] = []
    for r in rows:
        t = parse(r["ts"])
        if runs and runs[-1]["activity"] == r["activity"] and (t - parse(runs[-1]["end"])).total_seconds() <= GAP_S:
            runs[-1]["end"] = r["ts"]
        else:
            runs.append({"start": r["ts"], "end": r["ts"], "activity": r["activity"]})
    return runs


def recent_rows(db: Path | str, device: str, limit: int = 20) -> Dict[str, Any]:
    """The raw stored records, exactly as they sit in the database, for the 'show what is stored' view."""
    limit = max(1, min(100, limit))
    with closing(connect(db)) as cx:
        s = cx.execute("SELECT * FROM activity_samples WHERE device_id=? ORDER BY ts DESC LIMIT ?", (device, limit)).fetchall()
        out = []
        for r in s:
            apps = cx.execute("SELECT app, kind, procs, mem_mb, cpu_pct, risk FROM activity_apps WHERE device_id=? AND ts=? ORDER BY mem_mb DESC",
                              (device, r["ts"])).fetchall()
            out.append({**{k: r[k] for k in r.keys()}, "apps": [dict(a) for a in apps]})
        total = cx.execute("SELECT COUNT(*) n FROM activity_samples WHERE device_id=?", (device,)).fetchone()["n"]
    return {"device_id": device, "stored_samples": total, "retention_days": RETENTION_DAYS, "samples": out}
