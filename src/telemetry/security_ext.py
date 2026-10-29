"""
src/telemetry/security_ext.py: the notice-v2 half of the security store (file activity, Windows events, posture, network, USB, admins).

security_store.ingest() calls evaluate() once per snapshot, inside its transaction. This module:
  - keeps the 10-second file-activity windows (counts only) for 24 h and turns the newest minutes into a ransomware assessment,
  - judges Windows event counts, posture checks, network changes, USB devices and the administrator group,
  - returns detections in the same shape as security.evaluate(), so findings, states, notifications and "mark safe" work unchanged.

Every judgement is made here from facts the sender reported. The sender never says how bad something is.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import sqlite3
from typing import Any, Dict, List, Optional, Tuple

from telemetry import netwatch, posture, ransomware, winevents

SCHEMA = """
CREATE TABLE IF NOT EXISTS security_file_windows (
    device_id TEXT NOT NULL, start TEXT NOT NULL, ts TEXT NOT NULL, data TEXT NOT NULL,
    PRIMARY KEY (device_id, start)
);
CREATE TABLE IF NOT EXISTS security_event_log (
    device_id TEXT NOT NULL, type TEXT NOT NULL, event_ts INTEGER NOT NULL, n INTEGER NOT NULL, seen TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_event_log ON security_event_log (device_id, type, event_ts);
CREATE TABLE IF NOT EXISTS security_usb (
    device_id TEXT NOT NULL, id TEXT NOT NULL, kind TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
    PRIMARY KEY (device_id, id)
);
"""
FILE_RETAIN_H = 24
EVENT_SAME_S = 150          # a repeat of the same event type within this many seconds is the same event, reported twice
CLOCK_FUTURE_S = 120


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _epoch(ts: Optional[str]) -> Optional[float]:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def store_windows(cx: sqlite3.Connection, device: str, windows: List[Dict[str, Any]], now: datetime) -> int:
    """Keep each window once (the sampler resends until it is acknowledged). Windows from the future or far past are ignored."""
    t = now.timestamp()
    n = 0
    for w in windows:
        e = _epoch(w.get("start"))
        if e is None or e > t + CLOCK_FUTURE_S or e < t - FILE_RETAIN_H * 3600:
            continue
        n += cx.execute("INSERT OR IGNORE INTO security_file_windows (device_id, start, ts, data) VALUES (?,?,?,?)",
                        (device, w["start"], _iso(now), json.dumps(w, sort_keys=True))).rowcount
    cx.execute("DELETE FROM security_file_windows WHERE device_id=? AND start < ?",
               (device, _iso(now - timedelta(hours=FILE_RETAIN_H))))
    return n


def recent_windows(cx: sqlite3.Connection, device: str, now: datetime, seconds: int) -> List[Dict[str, Any]]:
    rows = cx.execute("SELECT data FROM security_file_windows WHERE device_id=? AND start >= ? ORDER BY start",
                      (device, _iso(now - timedelta(seconds=seconds)))).fetchall()
    return [json.loads(r["data"]) for r in rows]


def _ransomware(cx: sqlite3.Connection, device: str, now: datetime) -> List[Dict[str, Any]]:
    cat = ransomware.load_catalog()
    ws = recent_windows(cx, device, now, cat["window"]["history_s"] + 120)
    best = ransomware.assess(ws, now.timestamp(), _epoch, cat)
    if not best:
        return []
    bucket = int((_epoch(best["peak_end"]) or now.timestamp()) // 900)
    data = {k: best[k] for k in ("score", "confidence", "signals", "stats", "peak_start", "peak_end")}
    return [{"rule": "file_burst", "key": f"burst:{bucket}", "severity": best["severity"], "confidence": best["confidence"], "data": data}]


def log_events(cx: sqlite3.Connection, device: str, events: List[Dict[str, Any]], now: datetime) -> None:
    """Every reported event type, including the ones too ordinary to be a finding, for the Windows events view."""
    for e in events:
        ev_ts = int(now.timestamp() - 60 * int(e["age_min"]))
        old = cx.execute("SELECT MAX(event_ts) m FROM security_event_log WHERE device_id=? AND type=?", (device, e["type"])).fetchone()
        if old["m"] is not None and abs(ev_ts - old["m"]) <= EVENT_SAME_S:
            continue
        cx.execute("INSERT INTO security_event_log (device_id, type, event_ts, n, seen) VALUES (?,?,?,?,?)", (device, e["type"], ev_ts, int(e["n"]), _iso(now)))


def _events(cx: sqlite3.Connection, device: str, snap: Dict[str, Any], now: datetime) -> List[Dict[str, Any]]:
    """Event findings, skipping a repeat of an event already recorded (the sampler's collection windows overlap)."""
    log_events(cx, device, snap.get("events") or [], now)
    out = []
    for d in winevents.judge(snap.get("events") or []):
        ev_ts = now.timestamp() - 60 * int(d["data"]["age_min"])
        old = cx.execute("SELECT data FROM security_findings WHERE device_id=? AND rule='win_event' AND key=?", (device, d["key"])).fetchone()
        if old:
            prev = json.loads(old["data"]).get("event_ts")
            if prev is not None and abs(ev_ts - prev) <= EVENT_SAME_S:
                continue
        d["data"]["event_ts"] = int(ev_ts)
        out.append(d)
    return out


def _usb(cx: sqlite3.Connection, device: str, snap: Dict[str, Any], baseline: Dict[str, set], learning: bool, now: datetime
         ) -> Tuple[List[Dict[str, Any]], List[str]]:
    out, absorb = [], []
    ts = _iso(now)
    for u in (snap.get("usb") or {}).get("devices") or []:
        cx.execute("INSERT INTO security_usb (device_id, id, kind, first_seen, last_seen) VALUES (?,?,?,?,?) "
                   "ON CONFLICT(device_id, id) DO UPDATE SET last_seen=excluded.last_seen", (device, u["id"], u["kind"], ts, ts))
        if u["kind"] != "storage":
            continue
        key = f"usb:{u['id']}"
        if key in baseline.get("usb", set()):
            continue
        if learning:
            absorb.append(key)
        else:
            out.append({"rule": "usb_new", "key": key, "severity": "low", "confidence": "medium", "data": {"kind": u["kind"]}})
    return out, absorb


def _accounts(snap: Dict[str, Any], prev: Optional[Dict[str, Any]], baseline: Dict[str, set], learning: bool
              ) -> Tuple[List[Dict[str, Any]], List[str]]:
    a = snap.get("accounts")
    if not a:
        return [], []
    key = f"admins:{a['admins_fp']}"
    if key in baseline.get("accounts", set()):
        return [], []
    if learning:
        return [], [key]
    prev_n = ((prev or {}).get("accounts") or {}).get("admins_n")
    return [{"rule": "admins_changed", "key": key, "severity": "high" if (prev_n is not None and a["admins_n"] > prev_n) else "medium",
             "confidence": "medium", "data": {"n": a["admins_n"], "prev_n": prev_n}}], []


def evaluate(cx: sqlite3.Connection, device: str, snap: Dict[str, Any], prev: Optional[Dict[str, Any]], prev_ts: Optional[str],
             baseline: Dict[str, set], learning: bool, now: datetime) -> Tuple[List[Dict[str, Any]], Dict[str, List[str]]]:
    """(detections, baseline keys to absorb by kind). snap is the validated snapshot; prev/prev_ts the previous one stored."""
    cx.executescript(SCHEMA)
    cov = snap.get("coverage") or {}
    dets: List[Dict[str, Any]] = []
    absorb: Dict[str, List[str]] = {"net": [], "usb": [], "accounts": []}

    if snap.get("files"):
        store_windows(cx, device, snap["files"], now)
    dets += _ransomware(cx, device, now)          # judged every time: a burst ingested a minute late still counts
    if cov.get("events"):
        dets += _events(cx, device, snap, now)
    if cov.get("posture2"):
        dets += posture.findings(snap)

    gap = None
    if prev_ts:
        pe = _epoch(prev_ts)
        gap = (now.timestamp() - pe) if pe is not None else None
    if cov.get("net") and snap.get("net"):
        nd, na = netwatch.evaluate(snap["net"], (prev or {}).get("net"), gap, baseline.get("net", set()), learning)
        dets += nd
        absorb["net"] += na
    if cov.get("usb"):
        ud, ua = _usb(cx, device, snap, baseline, learning, now)
        dets += ud
        absorb["usb"] += ua
    if cov.get("accounts"):
        ad, aa = _accounts(snap, prev, baseline, learning)
        dets += ad
        absorb["accounts"] += aa
    return dets, absorb


def purge(cx: sqlite3.Connection, now: datetime) -> None:
    cx.executescript(SCHEMA)
    cx.execute("DELETE FROM security_file_windows WHERE start < ?", (_iso(now - timedelta(hours=FILE_RETAIN_H)),))
    cx.execute("DELETE FROM security_usb WHERE last_seen < ?", (_iso(now - timedelta(days=90)),))
    cx.execute("DELETE FROM security_event_log WHERE event_ts < ?", (int((now - timedelta(days=30)).timestamp()),))


def erase(cx: sqlite3.Connection, device: str) -> Dict[str, int]:
    cx.executescript(SCHEMA)
    return {"file_windows": cx.execute("DELETE FROM security_file_windows WHERE device_id=?", (device,)).rowcount,
            "usb": cx.execute("DELETE FROM security_usb WHERE device_id=?", (device,)).rowcount,
            "event_log": cx.execute("DELETE FROM security_event_log WHERE device_id=?", (device,)).rowcount}
