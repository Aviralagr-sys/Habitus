"""
src/telemetry/monitor.py — real-time watcher: thresholds -> cause (existing triage cascade) -> advice -> notify.

Reads telemetry.db read-only. Writes only the `advisories` table (enum columns, no free text) and,
for security verdicts, the existing AlertStore so /api/alerts and the triage panel show them.
It collects nothing itself, so it needs no consent; the cause is only as good as the context data
the (consent-gated) collectors have already stored.

Run:  python -m telemetry.monitor --db server_data/telemetry.db --context-db server_data/telemetry_context.db
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
import logging
import os
from pathlib import Path
import sqlite3
import subprocess
import threading
import time
from typing import Any, Callable, Dict, List, Optional

from telemetry.advisor import LEVEL_RANK, OFFLINE_METRIC, RULES, Rule, cause_of, cleared, compose, evaluate, offline_message
from telemetry.alerts import AlertStore

logger = logging.getLogger(__name__)

STALE_S = 120          # a device silent for longer than this is skipped: no news is not an alert
RENOTIFY_S = 7200      # remind about a still-open advisory every 2 h
WINDOW_S = 300         # window handed to the triage cascade
HISTORY = 64           # samples read per device per tick (~16 min)
EXPIRE_S = 900         # an alert that nothing has confirmed for this long is over (or the laptop is asleep): it moves to History
OFFLINE_S = 600        # a device that reported while the monitor was awake and then went silent this long gets an advisory
ANOMALY_LOOKBACK_S = 6 * 3600   # statistical anomaly windows older than this are history, not alerts

SCHEMA = """
CREATE TABLE IF NOT EXISTS advisories (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL,
    metric TEXT NOT NULL,
    level TEXT NOT NULL,
    state TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    value REAL,
    cause TEXT NOT NULL,
    verdict TEXT,
    count INTEGER NOT NULL DEFAULT 1,
    notified_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_adv_open ON advisories (device_id, metric, state);
CREATE TABLE IF NOT EXISTS monitor_status (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    last_tick TEXT NOT NULL,
    interval_s REAL NOT NULL,
    devices INTEGER NOT NULL
);
"""

# Static script; the message travels in environment variables so no data is ever spliced into code.
_TOAST_PS = (
    "[void][Windows.UI.Notifications.ToastNotificationManager,Windows.UI.Notifications,ContentType=WindowsRuntime];"
    "$x=[Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent('ToastText02');"
    "$t=$x.GetElementsByTagName('text');"
    "[void]$t.Item(0).AppendChild($x.CreateTextNode($env:TM_TITLE));"
    "[void]$t.Item(1).AppendChild($x.CreateTextNode($env:TM_BODY));"
    "$n=[Windows.UI.Notifications.ToastNotification]::new($x);"
    "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier("
    "'{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe').Show($n)"
)


def toast(title: str, body: str) -> None:
    """Windows toast notification; elsewhere just print (the console line is always logged too)."""
    if os.name != "nt":
        return
    subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", _TOAST_PS],
        env={**os.environ, "TM_TITLE": title, "TM_BODY": body[:250]},
        timeout=15, check=False, capture_output=True,
    )


def _parse(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _live_devices(db: Path, now: datetime) -> List[str]:
    if not Path(db).exists():      # a fresh deployment has no database until the first agent reports
        return []
    with sqlite3.connect(f"file:{Path(db).resolve().as_posix()}?mode=ro", uri=True) as c:
        rows = c.execute("SELECT device_id, MAX(ts) FROM samples WHERE ts<=? GROUP BY device_id", (now.isoformat(),)).fetchall()
    return [d for d, ts in rows if (now - _parse(ts)).total_seconds() <= STALE_S]


def _recent(db: Path, device: str, now: datetime) -> List[Dict[str, Any]]:
    with sqlite3.connect(f"file:{Path(db).resolve().as_posix()}?mode=ro", uri=True) as c:
        rows = c.execute(
            "SELECT ts, metrics FROM samples WHERE device_id=? AND ts<=? ORDER BY ts DESC LIMIT ?",
            (device, now.isoformat(), HISTORY)
        ).fetchall()
    out = []
    for ts, m in reversed(rows):
        try:
            out.append({"ts": ts, "metrics": json.loads(m)})
        except ValueError:
            continue
    return out


def _top_processes(context_db: Path, device: str, rule: Rule, now: datetime) -> tuple:
    """Names (never paths or command lines) of the biggest users in the window, plus the top one's category."""
    col = "memory_mb" if rule.key.startswith(("mem", "swap")) else "cpu_pct"
    try:
        with sqlite3.connect(str(context_db)) as c:
            rows = c.execute(
                f"SELECT name, category, AVG({col}) a FROM process_samples "
                "WHERE device_id=? AND ts>=? AND ts<=? GROUP BY name ORDER BY a DESC LIMIT 3",
                (device, _iso(now - timedelta(seconds=WINDOW_S)), _iso(now)),
            ).fetchall()
    except sqlite3.Error:
        return [], None
    return [r[0] for r in rows], (rows[0][1] if rows else None)


# Which metrics Activity awareness can explain, and by what: RAM/swap by memory use, CPU/heat by CPU use.
ACTIVITY_METRIC = {"mem.percent": "mem", "swap.percent": "mem", "cpu.percent_total": "cpu", "sys.temp_max_c": "cpu", "gpu.temp_c": "cpu"}
MIN_ACTIVITY_SAMPLES = 3


def activity_view(context_db: Path, device: str, rule: Rule, end: datetime) -> Optional[Dict[str, Any]]:
    """
    What the person was doing and which programs caused this metric, over the WINDOW_S before `end`.
    None when the person hasn't allowed Activity awareness, nothing was sampled, or nothing is measurable.
    Turning consent off stops this immediately even though older rows may still be on disk.
    """
    metric = ACTIVITY_METRIC.get(rule.key)
    if metric is None:
        return None
    try:
        from telemetry import activity, activity_store
        if not activity_store.get_consent(context_db, device)["accepted"]:
            return None
        snap = activity_store.window_snapshot(context_db, device, end - timedelta(seconds=WINDOW_S), end)
        if not snap or snap["samples"] < MIN_ACTIVITY_SAMPLES:
            return None
        cat = activity.load_catalog()
        att = activity.attribute(snap, metric, cat)
        if att["cause"] is None:
            return None
        return {**att, "activity": activity.classify(snap, cat), "samples": snap["samples"]}
    except Exception:
        logger.exception("activity attribution failed for %s/%s", device, rule.key)
        return None


def _investigate(rule: Rule, device: str, now: datetime, context_db: Path,
                 triage_fn: Optional[Callable[..., Dict[str, Any]]]) -> tuple:
    """-> (cause, verdict). Steady conditions (disk full, battery) skip triage; any failure -> unknown.
    When triage can't say (no process telemetry) the person's own Activity awareness data is asked next."""
    if not rule.triage_metric and rule.key not in ACTIVITY_METRIC:
        return "static", None
    cause, verdict = "static", None
    if rule.triage_metric:
        try:
            if triage_fn is None:
                from telemetry.triage import triage as triage_fn
            res = triage_fn(
                device_id=device, window_start=_iso(now - timedelta(seconds=WINDOW_S)), window_end=_iso(now),
                fired_metrics=[rule.triage_metric], context_db_path=context_db,
            )
        except Exception:
            logger.exception("triage failed for %s/%s", device, rule.key)
            res = None
        if res is None:
            cause = "unknown"
        else:
            verdict = res.get("verdict")
            cause = cause_of(verdict)
            if cause == "threat":
                AlertStore(context_db).record_alert(device_id=device, triage_result=res, ts=_iso(now))
    if cause in ("unknown", "static"):
        act = activity_view(context_db, device, rule, now)
        if act:
            return act["cause"], "activity_" + act["cause"]
    return cause, verdict


def tick(db: Path, context_db: Path, now: Optional[datetime] = None,
         notify: Callable[[str, str], None] = toast,
         triage_fn: Optional[Callable[..., Dict[str, Any]]] = None,
         rules=RULES, interval_s: float = 30.0) -> List[Dict[str, Any]]:
    """One pass over every live device. Returns the notifications it raised."""
    replay = now is not None
    now = now or datetime.now(timezone.utc)
    context_db = Path(context_db)
    if not context_db.exists():
        from telemetry.triage import init_context_db  # triage only initialises a DB that doesn't exist yet
        init_context_db(context_db)
    events: List[Dict[str, Any]] = []
    with sqlite3.connect(str(context_db)) as cx:
        cx.executescript(SCHEMA)
        from telemetry.activity_store import SCHEMA as ACTIVITY_SCHEMA
        cx.executescript(ACTIVITY_SCHEMA)  # so reading consent inside a tick never creates tables under our own write lock
        from telemetry import spike_runner
        cx.executescript(spike_runner.SCHEMA)
        cx.row_factory = sqlite3.Row
        devices = _live_devices(db, now)
        if not replay:  # heartbeat: lets the dashboard tell "monitor is watching" from "monitor is not running"
            cx.execute(
                "INSERT INTO monitor_status (id, last_tick, interval_s, devices) VALUES (1,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET last_tick=excluded.last_tick, interval_s=excluded.interval_s, devices=excluded.devices",
                (_iso(now), interval_s, len(devices)),
            )
        for device in devices:
            samples = _recent(db, device, now)
            for rule in rules:
                found = evaluate(rule, samples)
                row = cx.execute(
                    "SELECT * FROM advisories WHERE device_id=? AND metric=? AND state='open'", (device, rule.key)
                ).fetchone()
                if found is None:
                    if row and cleared(rule, samples):
                        cx.execute("UPDATE advisories SET state='resolved', last_seen=? WHERE id=?", (_iso(now), row["id"]))
                    elif row and samples and samples[-1]["metrics"].get(rule.key) is not None:
                        # Still open but briefly under the sustain bar: show today's reading, not a stale peak.
                        cx.execute("UPDATE advisories SET value=? WHERE id=?", (samples[-1]["metrics"][rule.key], row["id"]))
                    continue
                escalated = bool(row) and LEVEL_RANK[found["level"]] > LEVEL_RANK[row["level"]]
                if row is None or escalated:
                    cx.commit()  # triage/AlertStore write through their own connections
                    cause, verdict = _investigate(rule, device, now, context_db, triage_fn)
                else:
                    cause, verdict = row["cause"], row["verdict"]
                    if cause in ("unknown", "static") and rule.key in ACTIVITY_METRIC:  # consent may have just been given
                        act = activity_view(context_db, device, rule, now)
                        if act:
                            cause, verdict = act["cause"], "activity_" + act["cause"]
                remind = bool(row) and row["notified_at"] is not None and \
                    (now - _parse(row["notified_at"])).total_seconds() >= RENOTIFY_S
                fire = row is None or escalated or remind
                if row is None:
                    cx.execute(
                        "INSERT INTO advisories (device_id, metric, level, state, first_seen, last_seen, value, cause, verdict, notified_at) "
                        "VALUES (?,?,?,?,?,?,?,?,?,?)",
                        (device, rule.key, found["level"], "open", _iso(_parse(found["since"])), _iso(now),
                         found["value"], cause, verdict, _iso(now)),
                    )
                else:
                    cx.execute(
                        "UPDATE advisories SET level=?, last_seen=?, value=?, cause=?, verdict=?, count=count+1, notified_at=? WHERE id=?",
                        (found["level"] if escalated else row["level"], _iso(now), found["value"], cause, verdict,
                         _iso(now) if fire else row["notified_at"], row["id"]),
                    )
                if not fire:
                    continue
                top, category = _top_processes(context_db, device, rule, now)
                act = activity_view(context_db, device, rule, now)
                msg = compose(rule, found["level"], found["value"], cause, top, category,
                              consumers=act["consumers"] if act else None, activity=act["activity"] if act else None,
                              reasons=act["reasons"] if act else None)
                events.append({"device": device, "metric": rule.key, "level": found["level"], "cause": cause,
                               "escalated": escalated, **msg})
                logger.warning("%s | %s | %s", device, msg["title"], msg["summary"])
                try:
                    notify(msg["title"], f"{msg['summary']} {msg['steps'][0] if msg['steps'] else ''}".strip())
                except Exception:
                    logger.exception("notification failed")
        # Resolving needs fresh samples well clear of the limit, so a reading that hovers just under it, or a laptop that went to sleep
        # mid-alert, would otherwise keep the alert Active for days. last_seen only moves while the breach is confirmed.
        cx.execute("UPDATE advisories SET state='resolved' WHERE state='open' AND metric NOT LIKE 'spike.%' AND metric<>? AND last_seen<?",
                   (OFFLINE_METRIC, _iso(now - timedelta(seconds=EXPIRE_S))))
        for device in devices:   # spikes: far outside this device's own normal, whether or not any fixed limit is crossed
            try:
                events.extend(spike_runner.run_device(db, context_db, cx, device, now, notify, triage_fn))
            except Exception:
                logger.exception("spike detection failed for %s; continuing", device)
        if not replay:
            events.extend(_offline_alerts(cx, db, now, _awake_since(now, interval_s), notify))
            spike_runner.purge(cx, now)
    events.extend(_security_alerts(context_db, notify))
    return events


_awake: Dict[str, Optional[datetime]] = {"since": None, "last": None}


def _awake_since(now: datetime, interval_s: float) -> datetime:
    """When the monitor's current unbroken run of ticks began. A gap (sleep, shutdown) starts a new run, so the
    silence of a sleeping laptop is never reported as a dead agent."""
    last = _awake["last"]
    if last is None or (now - last).total_seconds() > max(3 * interval_s, 90):
        _awake["since"] = now
    _awake["last"] = now
    return _awake["since"]  # type: ignore[return-value]


def _offline_alerts(cx: sqlite3.Connection, db: Path, now: datetime, awake_since: datetime,
                    notify: Callable[[str, str], None]) -> List[Dict[str, Any]]:
    """Open an advisory for a device whose agent went silent while we were watching; resolve it when data returns."""
    out: List[Dict[str, Any]] = []
    if not Path(db).exists():
        return out
    with sqlite3.connect(f"file:{Path(db).resolve().as_posix()}?mode=ro", uri=True) as c:
        rows = c.execute("SELECT device_id, MAX(ts) FROM samples WHERE ts<=? GROUP BY device_id", (now.isoformat(),)).fetchall()
    for device, ts in rows:
        last = _parse(ts)
        silent = (now - last).total_seconds()
        row = cx.execute("SELECT * FROM advisories WHERE device_id=? AND metric=? AND state='open'",
                         (device, OFFLINE_METRIC)).fetchone()
        if silent <= STALE_S:
            if row:
                cx.execute("UPDATE advisories SET state='resolved', last_seen=? WHERE id=?", (_iso(now), row["id"]))
            continue
        if row:
            cx.execute("UPDATE advisories SET last_seen=?, value=? WHERE id=?", (_iso(now), round(silent / 60, 1), row["id"]))
            continue
        if silent < OFFLINE_S or last < awake_since:
            continue   # not long enough, or it went quiet before we were watching (sleep, an old device)
        cx.execute(
            "INSERT INTO advisories (device_id, metric, level, state, first_seen, last_seen, value, cause, verdict, notified_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (device, OFFLINE_METRIC, "warn", "open", _iso(last), _iso(now), round(silent / 60, 1), "unknown", None, _iso(now)),
        )
        msg = offline_message(device, silent / 60)
        out.append({"device": device, "metric": OFFLINE_METRIC, "level": "warn", "cause": "unknown", "escalated": False, **msg})
        logger.warning("%s | %s | %s", device, msg["title"], msg["summary"])
        try:
            notify(msg["title"], f"{msg['summary']} {msg['steps'][0]}")
        except Exception:
            logger.exception("notification failed")
    return out


def triage_anomalies(context_db: Path, proc_dir: Path, now: Optional[datetime] = None, source: Any = None) -> Dict[str, Any]:
    """Second alert path: windows the statistical model (STL/SARIMA scores) flagged go through the same triage
    cascade, and anything triage calls a threat lands in /api/alerts next to the threshold monitor's.
    Idempotent: a window already triaged is skipped. Only recent windows, so a first run doesn't replay history."""
    from telemetry.triage_runner import DetectionSource, ParquetDetectionSource, run_pending
    now = now or datetime.now(timezone.utc)
    since = _iso(now - timedelta(seconds=ANOMALY_LOOKBACK_S))
    inner = source or ParquetDetectionSource(proc_dir, min_tier="alert")

    class _Recent(DetectionSource):
        def list_windows(self) -> List[Dict[str, Any]]:
            return [w for w in inner.list_windows() if str(w.get("window_end", "")) >= since]

    return run_pending(_Recent(), context_db, AlertStore(context_db))


def _security_alerts(context_db: Path, notify: Callable[[str, str], None]) -> List[Dict[str, Any]]:
    """High/critical Security findings nobody has been told about yet (only for devices that allowed monitoring)."""
    out: List[Dict[str, Any]] = []
    try:
        from telemetry import security_store
        for f in security_store.pending_notifications(context_db):
            logger.warning("%s | security | %s | %s", f["device"], f["title"], f["summary"])
            out.append({"device": f["device"], "metric": "security." + f["rule"], "level": f["severity"], "cause": "threat",
                        "escalated": False, "title": f["title"], "summary": f["summary"], "steps": f["steps"]})
            try:
                notify("Security: " + f["title"], f"{f['summary']} {f['steps'][0] if f['steps'] else ''}".strip())
            except Exception:
                logger.exception("notification failed")
        from telemetry import incidents
        from telemetry import response
        pairs = incidents.correlate_pairs(context_db)    # forms spike-led incidents too; findings correlate as they arrive
        response.preserve_many(context_db, pairs)
        for inc in incidents.pending_notifications(context_db):
            logger.warning("%s | security incident | %s", inc["device"], inc["title"])
            out.append({"device": inc["device"], "metric": "security.incident", "level": inc["severity"], "cause": "threat", "escalated": False,
                        "title": inc["title"], "summary": f"Several signs add up (severity {inc['severity']}, confidence {inc['confidence']}).", "steps": []})
            try:
                notify("Security incident: " + inc["title"], f"Several signs add up (severity {inc['severity']}, confidence {inc['confidence']}). Open Security > Incidents.")
            except Exception:
                logger.exception("notification failed")
    except Exception:
        logger.exception("security alerts failed")   # never let this stop the threshold alerts
    return out


_last_attempt = {"t": 0.0}  # a failing rebuild must not retry every tick
_RAM_CRIT = next(r.crit for r in RULES if r.key == "mem.percent")


def refresh_analytics(db: Path, proc_dir: Path, every_s: float, now: Optional[datetime] = None) -> bool:
    """Rebuild the STL/SARIMA artifacts when they are older than `every_s`. Skipped while RAM is critical
    so the monitor never adds load to the very condition it is reporting."""
    if every_s <= 0:
        return False
    now = now or datetime.now(timezone.utc)
    manifest = Path(proc_dir) / "run_manifest.json"
    if manifest.exists() and now.timestamp() - manifest.stat().st_mtime < every_s:
        return False
    if _last_attempt["t"] and time.monotonic() - _last_attempt["t"] < every_s:
        return False
    for device in _live_devices(db, now):
        last = _recent(db, device, now)[-1:]
        # Only at the critical level: a laptop that always runs at 91-96% must still get a fresh model.
        if last and (last[0]["metrics"].get("mem.percent") or 0) >= _RAM_CRIT:
            return False
    if not Path(db).exists():      # nothing to analyse until the first agent has reported
        return False
    _last_attempt["t"] = time.monotonic()
    from telemetry.pipeline_runner import run_pipeline_for_all_devices
    res = run_pipeline_for_all_devices(str(db), str(proc_dir))
    logger.info("analytics refresh: %s", "ok" if res.get("success") else res.get("error", "failed"))
    return bool(res.get("success"))


_refresh_thread: Dict[str, Optional[threading.Thread]] = {"t": None}


def _refresh_and_triage(db: Path, context_db: Path, proc_dir: Path, every_s: float) -> None:
    try:
        if refresh_analytics(db, proc_dir, every_s):
            res = triage_anomalies(context_db, proc_dir)
            logger.info("anomaly triage: %d new windows, %d errors", res["processed"], res["errors"])
    except Exception:
        logger.exception("analytics refresh failed; continuing")


def kick_refresh(db: Path, context_db: Path, proc_dir: Path, every_s: float) -> bool:
    """Run the analytics rebuild beside the tick loop. It takes minutes, and doing it inline stopped the heartbeat,
    so the dashboard said the monitor was not running and no alerts were evaluated meanwhile. One at a time."""
    t = _refresh_thread["t"]
    if t is not None and t.is_alive():
        return False
    _refresh_thread["t"] = threading.Thread(target=_refresh_and_triage, args=(db, context_db, proc_dir, every_s), daemon=True)
    _refresh_thread["t"].start()
    return True


_users_thread: Dict[str, Any] = {"t": None, "tried": {}, "purged": {}}


def _refresh_users(users_dir: Path, every_s: float, keep_days: float) -> None:
    """Multi-user mode: each user's folder gets its own sample retention and its own analytics models."""
    from telemetry.retention import purge_old_samples
    mono = time.monotonic()
    for db in sorted(Path(users_dir).glob("*/telemetry.db")):
        d = db.parent
        try:
            if mono - _users_thread["purged"].get(d, -1e9) > 86400:
                _users_thread["purged"][d] = mono
                purge_old_samples(db, keep_days)
            manifest = d / "processed" / "run_manifest.json"
            fresh = manifest.exists() and time.time() - manifest.stat().st_mtime < every_s
            if every_s <= 0 or fresh or mono - _users_thread["tried"].get(d, -1e9) < every_s or not _live_devices(db, datetime.now(timezone.utc)):
                continue
            _users_thread["tried"][d] = mono
            from telemetry.pipeline_runner import run_pipeline_for_all_devices
            res = run_pipeline_for_all_devices(str(db), str(d / "processed"))
            if res.get("success"):
                triage_anomalies(d / "telemetry_context.db", d / "processed")
        except Exception:
            logger.exception("per-user maintenance failed for %s; continuing", d.name)


def kick_users(users_dir: Path, every_s: float, keep_days: float) -> bool:
    t = _users_thread["t"]
    if t is not None and t.is_alive():
        return False
    _users_thread["t"] = threading.Thread(target=_refresh_users, args=(users_dir, every_s, keep_days), daemon=True)
    _users_thread["t"].start()
    return True


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Real-time telemetry monitor: threshold alerts with advice.")
    ap.add_argument("--db", default="server_data/telemetry.db")
    ap.add_argument("--context-db", default="server_data/telemetry_context.db")
    ap.add_argument("--users-dir", default="server_data/users", help="per-user data folders (multi-user mode): each is watched too")
    ap.add_argument("--keep-days", type=float, default=90.0, help="delete samples older than this (0 = keep everything)")
    ap.add_argument("--interval", type=float, default=30.0)
    ap.add_argument("--proc-dir", default="data/processed")
    ap.add_argument("--refresh-min", type=float, default=20.0,
                    help="rebuild analytics artifacts when older than this many minutes (0 = never)")
    ap.add_argument("--once", action="store_true", help="run a single pass and exit")
    ap.add_argument("--no-toast", action="store_true", help="console only, no desktop notification")
    ap.add_argument("--now", help="ISO time to evaluate at (replay/testing)")
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    notify = (lambda t, b: None) if a.no_toast else toast
    now = _parse(a.now) if a.now else None
    while True:
        try:
            for e in tick(Path(a.db), Path(a.context_db), now=now, notify=notify, interval_s=a.interval):
                print(f"\n[{e['level'].upper()}] {e['device']}: {e['title']}\n  {e['summary']}")
                for i, s in enumerate(e["steps"], 1):
                    print(f"  {i}. {s}")
            for d in sorted(Path(a.users_dir).glob("*/telemetry.db")):   # other users' devices: alerts stored, no desktop toast
                try:
                    tick(d, d.with_name("telemetry_context.db"), now=now, notify=lambda t, b: None, interval_s=a.interval)
                except Exception:
                    logger.exception("monitor tick failed for %s; continuing", d.parent.name)
            if not a.once and now is None:
                from telemetry.retention import maybe_purge
                maybe_purge(Path(a.db), a.keep_days)
                kick_users(Path(a.users_dir), a.refresh_min * 60, a.keep_days)
                kick_refresh(Path(a.db), Path(a.context_db), Path(a.proc_dir), a.refresh_min * 60)
        except Exception:
            logger.exception("monitor tick failed; continuing")
        if a.once:
            return 0
        time.sleep(a.interval)


if __name__ == "__main__":
    raise SystemExit(main())
