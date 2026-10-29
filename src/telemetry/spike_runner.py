"""
src/telemetry/spike_runner.py: the monitor-side state machine for resource spikes (spikes.py does the maths).

For each live device, each monitor tick:
  1. read the newest ~6 h of samples from telemetry.db (read-only) and build one series per spike rule;
  2. open a spike when detect() says so, update it while it lasts, and resolve it when cleared() says it is over;
  3. mirror it into the `advisories` table as metric "spike.<key>", so the Alerts page, the sound/popup notifier and
     the desktop toast all pick spikes up with no extra plumbing;
  4. ask the existing cause cascade (Activity awareness + triage) whether it is explained.

Tables (telemetry_context.db, created here): spike_events holds the evidence (baseline, threshold, z-score), so the
alert can say WHY it fired. Numbers and enums only; no free text, no process names, no paths.

Rules of the road:
  * a spike alerts on its own: it does not wait for a browser, a connection or a second rule;
  * a spike that returns within COOLDOWN_S of resolving re-opens the same record instead of alerting again;
  * the baseline is frozen when a spike opens, and the spike's interval is kept out of later baselines, so a long
    spike can never turn itself into "normal";
  * stale or gappy data neither opens nor closes anything.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import logging
from pathlib import Path
import sqlite3
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from telemetry import spikes
from telemetry.spikes import BY_KEY, METRIC_PREFIX, RULES, SpikeRule

logger = logging.getLogger(__name__)

HISTORY_ROWS = 1500          # ~6.25 h of 15 s samples
RETENTION_DAYS = 30          # resolved spike records older than this are deleted
KEEP_NOTIFIED = {"user", "app", "os"}   # explained spikes are recorded and shown, but only critical ones interrupt

SCHEMA = """
CREATE TABLE IF NOT EXISTS spike_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    advisory_id INTEGER,
    device_id TEXT NOT NULL, metric TEXT NOT NULL,
    level TEXT NOT NULL, kind TEXT NOT NULL, cold INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, resolved_at TEXT,
    value REAL, peak REAL, median REAL, scale REAL, threshold REAL, z REAL, ratio REAL, n_base INTEGER,
    count INTEGER NOT NULL DEFAULT 1, recurrences INTEGER NOT NULL DEFAULT 0, cause TEXT, verdict TEXT,
    suppressed INTEGER NOT NULL DEFAULT 0     -- 1: the threshold advisor already alerts on this metric; kept as evidence only
);
CREATE INDEX IF NOT EXISTS idx_spike_open ON spike_events (device_id, metric, state);
"""


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _epoch(ts: str) -> float:
    return spikes.parse_ts(ts) or 0.0


def load_rows(db: Path, device: str, now: datetime) -> List[Dict[str, Any]]:
    """Newest samples for a device, oldest first, as [{ts, interval_s, m}] (read-only; one JSON parse per row)."""
    with sqlite3.connect(f"file:{Path(db).resolve().as_posix()}?mode=ro", uri=True) as c:
        raw = c.execute("SELECT ts, interval_s, metrics FROM samples WHERE device_id=? AND ts<=? ORDER BY ts DESC LIMIT ?",
                        (device, now.isoformat(), HISTORY_ROWS)).fetchall()
    out = []
    for ts, iv, m in reversed(raw):
        try:
            out.append({"ts": ts, "interval_s": iv, "m": json.loads(m)})
        except ValueError:
            continue
    return out


def series_for(rule: SpikeRule, rows: Sequence[Dict[str, Any]], now: float) -> List[Tuple[float, float]]:
    return spikes.build_series(rule, ({"ts": r["ts"], "interval_s": (r["m"].get("interval_s") or r["interval_s"]),
                                       "value": r["m"].get(rule.key)} for r in rows), now)


def _advisor_rule(rule: SpikeRule):
    """The monitor's cause cascade is written around advisor.Rule; give it one that carries our triage metric."""
    from telemetry.advisor import Rule
    return Rule(rule.key, rule.label, warn=0, crit=0, unit=rule.unit, triage_metric=rule.triage_metric)


def _exclusions(cx: sqlite3.Connection, device: str, key: str, now: float) -> List[Tuple[float, float]]:
    out = []
    for r in cx.execute("SELECT first_seen, last_seen, resolved_at, state FROM spike_events WHERE device_id=? AND metric=? "
                        "AND last_seen>=?", (device, key, _iso(datetime.fromtimestamp(now - spikes.BASELINE_S, tz=timezone.utc)))):
        end = now if r["state"] == "open" else _epoch(r["resolved_at"] or r["last_seen"])
        out.append((_epoch(r["first_seen"]) - 2 * spikes.NOMINAL_INTERVAL_S, end + 2 * spikes.NOMINAL_INTERVAL_S))
    return out


def run_device(db: Path, context_db: Path, cx: sqlite3.Connection, device: str, now: datetime,
               notify: Callable[[str, str], None], triage_fn: Optional[Callable[..., Dict[str, Any]]] = None,
               rules: Sequence[SpikeRule] = RULES) -> List[Dict[str, Any]]:
    """One pass for one device. `cx` is the monitor's open write connection to telemetry_context.db (Row factory)."""
    events: List[Dict[str, Any]] = []
    rows = load_rows(db, device, now)
    if not rows:
        return events
    t_now = now.timestamp()
    for rule in rules:
        series = series_for(rule, rows, t_now)
        if not series:
            continue
        open_ev = cx.execute("SELECT * FROM spike_events WHERE device_id=? AND metric=? AND state='open'",
                             (device, rule.key)).fetchone()
        # The threshold advisor (advisor.py) alerts on cpu/mem/swap too. One underlying episode must be one alert, so a
        # spike on a metric whose threshold advisory is open is kept as evidence only.
        covered = cx.execute("SELECT 1 FROM advisories WHERE device_id=? AND metric=? AND state='open'", (device, rule.key)).fetchone() is not None
        found = spikes.detect(rule, series, t_now, _exclusions(cx, device, rule.key, t_now))
        if open_ev is not None:
            if covered and not open_ev["suppressed"]:
                _merge(cx, open_ev)
            if found:
                _update(cx, open_ev, found, now)
                escalated = found["level"] == "crit" and open_ev["level"] != "crit" and not covered and not open_ev["suppressed"]
                if escalated:
                    events.extend(_announce(cx, db, context_db, rule, open_ev["id"], found, now, notify, triage_fn, escalated=True))
            elif spikes.cleared(rule, series, t_now, open_ev["median"] or 0.0, open_ev["threshold"] or 0.0):
                events.extend(_resolve(cx, rule, open_ev, now, notify))
            elif series and t_now - series[-1][0] <= spikes.STALE_S:
                cx.execute("UPDATE spike_events SET value=? WHERE id=?", (series[-1][1], open_ev["id"]))
                if open_ev["advisory_id"]:
                    cx.execute("UPDATE advisories SET value=? WHERE id=?", (series[-1][1], open_ev["advisory_id"]))
            continue
        if not found:
            continue
        recent = cx.execute("SELECT * FROM spike_events WHERE device_id=? AND metric=? AND state='resolved' AND resolved_at>=? "
                            "ORDER BY id DESC LIMIT 1", (device, rule.key, _iso(now - timedelta(seconds=spikes.COOLDOWN_S)))).fetchone()
        if recent is not None:     # it came back inside the cooldown: same record, no second alert
            _reopen(cx, recent, found, now)
            continue
        ev_id = _open(cx, device, rule, found, now, suppressed=covered)
        if not covered:
            events.extend(_announce(cx, db, context_db, rule, ev_id, found, now, notify, triage_fn, escalated=False))
    return events


# ----------------------------------------------------------------------- writes

def _open(cx: sqlite3.Connection, device: str, rule: SpikeRule, f: Dict[str, Any], now: datetime, suppressed: bool = False) -> int:
    ts = _iso(now)
    adv = None
    if not suppressed:
        adv = cx.execute(
            "INSERT INTO advisories (device_id, metric, level, state, first_seen, last_seen, value, cause, verdict, notified_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,NULL)", (device, METRIC_PREFIX + rule.key, f["level"], "open", f["since"], ts, f["value"], "unknown", None)).lastrowid
    cur = cx.execute(
        "INSERT INTO spike_events (advisory_id, device_id, metric, level, kind, cold, state, first_seen, last_seen, value, peak, median, "
        "scale, threshold, z, ratio, n_base, cause, suppressed) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (adv, device, rule.key, f["level"], f["kind"], 1 if f["cold"] else 0, "open", f["since"], ts, f["value"], f["peak"],
         f["median"], f["scale"], f["threshold"], f["z"], f["ratio"], f["n_base"], "unknown", 1 if suppressed else 0))
    return cur.lastrowid


def _merge(cx: sqlite3.Connection, ev: sqlite3.Row) -> None:
    """The threshold advisory opened for the same metric after this spike did: show one alert, keep this as its evidence."""
    if ev["advisory_id"]:
        cx.execute("UPDATE advisories SET state='resolved' WHERE id=?", (ev["advisory_id"],))
    cx.execute("UPDATE spike_events SET suppressed=1 WHERE id=?", (ev["id"],))


def _update(cx: sqlite3.Connection, ev: sqlite3.Row, f: Dict[str, Any], now: datetime) -> None:
    ts = _iso(now)
    level = "crit" if "crit" in (f["level"], ev["level"]) else "warn"
    cx.execute("UPDATE spike_events SET level=?, last_seen=?, value=?, peak=MAX(COALESCE(peak,0),?), count=count+1 WHERE id=?",
               (level, ts, f["value"], f["peak"], ev["id"]))
    if ev["advisory_id"]:
        cx.execute("UPDATE advisories SET level=?, last_seen=?, value=?, count=count+1 WHERE id=?", (level, ts, f["value"], ev["advisory_id"]))


def _reopen(cx: sqlite3.Connection, ev: sqlite3.Row, f: Dict[str, Any], now: datetime) -> None:
    ts = _iso(now)
    cx.execute("UPDATE spike_events SET state='open', resolved_at=NULL, last_seen=?, value=?, peak=MAX(COALESCE(peak,0),?), "
               "recurrences=recurrences+1, count=count+1 WHERE id=?", (ts, f["value"], f["peak"], ev["id"]))
    if ev["advisory_id"] and not ev["suppressed"]:
        cx.execute("UPDATE advisories SET state='open', last_seen=?, value=?, count=count+1 WHERE id=?", (ts, f["value"], ev["advisory_id"]))


def _resolve(cx: sqlite3.Connection, rule: SpikeRule, ev: sqlite3.Row, now: datetime, notify: Callable[[str, str], None]) -> List[Dict[str, Any]]:
    ts = _iso(now)
    cx.execute("UPDATE spike_events SET state='resolved', resolved_at=?, last_seen=? WHERE id=?", (ts, ts, ev["id"]))
    if ev["advisory_id"]:
        cx.execute("UPDATE advisories SET state='resolved', last_seen=? WHERE id=?", (ts, ev["advisory_id"]))
    adv = cx.execute("SELECT notified_at FROM advisories WHERE id=?", (ev["advisory_id"],)).fetchone() if ev["advisory_id"] else None
    if ev["suppressed"] or not adv or adv["notified_at"] is None:
        return []        # the person was never interrupted, so there is nothing to "recover" from
    title = f"Recovered: {rule.label.lower()} is back to normal"
    body = f"{rule.label} spiked to {spikes.fmt(rule, ev['peak'])} and has settled."
    logger.info("%s | %s | %s", ev["device_id"], title, body)
    try:
        notify(title, body)
    except Exception:
        logger.exception("notification failed")
    return [{"device": ev["device_id"], "metric": METRIC_PREFIX + rule.key, "level": "warn", "cause": ev["cause"] or "unknown",
             "escalated": False, "recovered": True, "title": title, "summary": body, "steps": []}]


def _announce(cx: sqlite3.Connection, db: Path, context_db: Path, rule: SpikeRule, ev_id: int, f: Dict[str, Any], now: datetime,
              notify: Callable[[str, str], None], triage_fn, escalated: bool) -> List[Dict[str, Any]]:
    """Find out whether the spike is explained, store that, and interrupt the person if it deserves it."""
    from telemetry import monitor
    ev = cx.execute("SELECT * FROM spike_events WHERE id=?", (ev_id,)).fetchone()
    cx.commit()    # the cause cascade writes through its own connections
    cause, verdict = "unknown", None
    try:
        cause, verdict = monitor._investigate(_advisor_rule(rule), ev["device_id"], now, Path(context_db), triage_fn)
    except Exception:
        logger.exception("cause lookup failed for %s/%s", ev["device_id"], rule.key)
    if cause == "static":
        cause = "unknown"
    cx.execute("UPDATE spike_events SET cause=?, verdict=? WHERE id=?", (cause, verdict, ev_id))
    cx.execute("UPDATE advisories SET cause=?, verdict=? WHERE id=?", (cause, verdict, ev["advisory_id"]))
    top, _cat = monitor._top_processes(Path(context_db), ev["device_id"], _advisor_rule(rule), now) if rule.group in ("cpu", "memory", "paging") else ([], None)
    msg = spikes.compose(rule, f["level"], f, cause, top)
    interrupts = f["level"] == "crit" or cause not in KEEP_NOTIFIED
    if interrupts:
        cx.execute("UPDATE advisories SET notified_at=? WHERE id=?", (_iso(now), ev["advisory_id"]))
        logger.warning("%s | %s | %s", ev["device_id"], msg["title"], msg["summary"])
        try:
            notify(msg["title"], f"{msg['summary']} {msg['steps'][0] if msg['steps'] else ''}".strip())
        except Exception:
            logger.exception("notification failed")
    return [{"device": ev["device_id"], "metric": METRIC_PREFIX + rule.key, "level": f["level"], "cause": cause,
             "escalated": escalated, "title": msg["title"], "summary": msg["summary"], "steps": msg["steps"]}]


# ----------------------------------------------------------------------- read side (API)

def purge(cx: sqlite3.Connection, now: Optional[datetime] = None) -> None:
    cutoff = _iso((now or datetime.now(timezone.utc)) - timedelta(days=RETENTION_DAYS))
    cx.execute("DELETE FROM spike_events WHERE state='resolved' AND COALESCE(resolved_at,last_seen)<?", (cutoff,))


def event_view(r: sqlite3.Row) -> Dict[str, Any]:
    rule = BY_KEY.get(r["metric"])
    ev = {k: r[k] for k in ("level", "kind", "value", "peak", "median", "scale", "threshold", "z", "ratio", "n_base")}
    ev["cold"] = bool(r["cold"])
    if r["state"] == "resolved" and r["peak"] is not None:
        ev["value"] = r["peak"]     # a finished spike is named for its peak, not for the quiet reading it ended on
    out = {k: r[k] for k in r.keys()}
    if rule is None:
        return out
    msg = spikes.compose(rule, r["level"], ev, r["cause"] or "unknown")
    return {**out, "label": rule.label, "group": rule.group, "unit": rule.unit, "cold": ev["cold"],
            "display": {"value": spikes.fmt(rule, r["value"]), "peak": spikes.fmt(rule, r["peak"]),
                        "normal": None if ev["cold"] else spikes.fmt(rule, r["median"]), "trigger": spikes.fmt(rule, r["threshold"])},
            **msg}


def list_events(context_db: Path, device: Optional[str] = None, state: str = "all", limit: int = 100) -> List[Dict[str, Any]]:
    limit = max(1, min(500, limit))
    where, args = [], []
    if device:
        where.append("device_id=?")
        args.append(device)
    if state in ("open", "resolved"):
        where.append("state=?")
        args.append(state)
    sql = "SELECT * FROM spike_events" + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    p = Path(context_db)
    if not p.exists():
        return []
    with sqlite3.connect(str(p)) as cx:
        cx.row_factory = sqlite3.Row
        cx.executescript(SCHEMA)
        return [event_view(r) for r in cx.execute(sql, args).fetchall()]


def baseline_view(db: Path, device: str, now: Optional[datetime] = None) -> List[Dict[str, Any]]:
    """What 'normal' currently is for each watched metric on this device, and the level that would count as a spike."""
    now = now or datetime.now(timezone.utc)
    rows = load_rows(db, device, now)
    out = []
    for rule in RULES:
        s = series_for(rule, rows, now.timestamp())
        st = spikes.baseline_stats([v for _, v in s])
        cold = st is None or st["n"] < spikes.MIN_BASELINE
        item: Dict[str, Any] = {"metric": rule.key, "label": rule.label, "group": rule.group, "unit": rule.unit, "samples": len(s),
                                "learning": cold, "sustain_samples": rule.sustain, "single_sample_alert": bool(rule.strong_abs != float("inf"))}
        if st and not cold:
            scale = max(rule.scale_floor, spikes.MAD_K * st["mad"])
            item.update(normal=spikes.fmt(rule, st["median"]), trigger=spikes.fmt(rule, spikes.threshold_for(rule, st["median"], scale)))
        out.append(item)
    return out
