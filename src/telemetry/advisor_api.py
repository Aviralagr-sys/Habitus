"""
src/telemetry/advisor_api.py — read-only HTTP view of what the monitor decided.

  GET /api/advisories?state=open|resolved|all&device=&limit=   threshold advisories with advice text
  GET /api/monitor/status                                      heartbeat + the thresholds in force

Reads the `advisories` / `monitor_status` tables written by telemetry.monitor. Advice text is composed
here at render time from enums and process names, so the database never stores free text.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from typing import Any, Callable, Dict, List, Optional

from fastapi import APIRouter, Depends, Query

from telemetry.advisor import NOMINAL_INTERVAL_S, OFFLINE_METRIC, RULES, compose, offline_message
from telemetry.monitor import SCHEMA, _parse, _top_processes, activity_view

_BY_KEY = {r.key: r for r in RULES}
_MISSED_TICKS = 3  # the monitor writes a heartbeat every `interval_s`; three misses means it is not running


def _rows(db: Path, sql: str, args: tuple = ()) -> List[sqlite3.Row]:
    if not db.exists():
        return []
    with sqlite3.connect(str(db)) as cx:
        cx.row_factory = sqlite3.Row
        cx.executescript(SCHEMA)  # idempotent; lets the API answer before the monitor's first run
        return cx.execute(sql, args).fetchall()


def _spike_advisory(db: Path, row: sqlite3.Row, out: Dict[str, Any]) -> Dict[str, Any]:
    """An advisory mirrored from a resource spike (spike_runner): the evidence lives in spike_events."""
    from telemetry import spike_runner
    with sqlite3.connect(str(db)) as cx:
        cx.row_factory = sqlite3.Row
        cx.executescript(spike_runner.SCHEMA)
        ev = cx.execute("SELECT * FROM spike_events WHERE advisory_id=?", (row["id"],)).fetchone()
    if ev is None:
        return out
    v = spike_runner.event_view(ev)
    return {**out, "label": v["label"], "unit": v["unit"], "top_processes": [], "consumers": [], "cause_reasons": [], "activity": None,
            "title": v["title"], "summary": v["summary"], "steps": v["steps"], "why": v["why"], "spike": v["display"], "spike_kind": v["kind"]}


def _advisory(db: Path, row: sqlite3.Row) -> Dict[str, Any]:
    rule = _BY_KEY.get(row["metric"])
    out = {k: row[k] for k in row.keys()}
    if str(row["metric"]).startswith("spike."):
        return _spike_advisory(db, row, out)
    if row["metric"] == OFFLINE_METRIC:
        return {**out, "label": "Agent heartbeat", "unit": " min", "top_processes": [], "consumers": [], "cause_reasons": [],
                "activity": None, **offline_message(row["device_id"], row["value"] or 0)}
    if rule is None or row["value"] is None:
        return out
    end = _parse(row["last_seen"])
    top, category = _top_processes(db, row["device_id"], rule, end)
    act = activity_view(db, row["device_id"], rule, end)
    cause = row["cause"]
    if act and cause in ("unknown", "static"):
        cause = out["cause"] = act["cause"]
    out.update(label=rule.label, unit=rule.unit, top_processes=top,
               activity=act["activity"] if act else None, consumers=act["consumers"] if act else [],
               cause_reasons=act["reasons"] if act else [],
               **compose(rule, row["level"], row["value"], cause, top, category,
                         consumers=act["consumers"] if act else None, activity=act["activity"] if act else None,
                         reasons=act["reasons"] if act else None))
    return out


def create_advisor_router(context_db_path: Path | str, auth_dep: Optional[Callable] = None) -> APIRouter:
    router = APIRouter()
    db = Path(context_db_path)
    deps = [Depends(auth_dep)] if auth_dep else []

    @router.get("/api/advisories", dependencies=deps)
    def list_advisories(state: str = Query("open", pattern="^(open|resolved|all)$"),
                        device: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
        where, args = [], []
        if state != "all":
            where.append("state=?")
            args.append(state)
        if device:
            where.append("device_id=?")
            args.append(device)
        sql = "SELECT * FROM advisories" + (" WHERE " + " AND ".join(where) if where else "") + \
              " ORDER BY CASE level WHEN 'crit' THEN 0 ELSE 1 END, last_seen DESC LIMIT ?"
        args.append(max(1, min(200, limit)))
        return [_advisory(db, r) for r in _rows(db, sql, tuple(args))]

    @router.get("/api/monitor/status", dependencies=deps)
    def monitor_status() -> Dict[str, Any]:
        hb = _rows(db, "SELECT * FROM monitor_status WHERE id=1")
        open_n = _rows(db, "SELECT COUNT(*) n FROM advisories WHERE state='open'")[0]["n"] if db.exists() else 0
        status: Dict[str, Any] = {"running": False, "last_tick": None, "age_s": None, "interval_s": None,
                                  "devices": 0, "open_advisories": open_n}
        if hb:
            age = (datetime.now(timezone.utc) - _parse(hb[0]["last_tick"])).total_seconds()
            status.update(last_tick=hb[0]["last_tick"], age_s=round(age, 1), interval_s=hb[0]["interval_s"],
                          devices=hb[0]["devices"], running=age <= hb[0]["interval_s"] * _MISSED_TICKS + 15)
        status["rules"] = [
            {"key": r.key, "label": r.label, "warn": r.warn, "crit": r.crit, "unit": r.unit,
             "below": r.below, "sustain": r.sustain, "sustain_s": r.sustain * NOMINAL_INTERVAL_S}
            for r in RULES
        ]
        return status

    return router
