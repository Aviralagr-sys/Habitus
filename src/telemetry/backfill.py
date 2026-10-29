"""
Analyse what is already stored. The monitor only looks at the last few hours, so the days of samples saved before it ran the spike
detector would otherwise never show up under Security > Resource anomalies. This replays the detector over those saved samples.

    python -m telemetry.backfill --data-dir server_data [--days 14] [--step-min 3]

Runs once: it records that it did in `backfill_runs` and a second run does nothing. It only reads telemetry.db and only writes the
spike and advisory records, marked as already notified, so replaying history never pops up an alert. Safe beside the monitor.
Incidents need no replay: the monitor builds them from findings and spikes as soon as the person has allowed monitoring.
"""

from __future__ import annotations

import argparse
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
import sqlite3
import sys
from typing import Callable, Dict, Optional

from telemetry import monitor, spike_runner, spikes

MARK = "CREATE TABLE IF NOT EXISTS backfill_runs (name TEXT PRIMARY KEY, done_at TEXT NOT NULL, detail TEXT)"
MIN_SAMPLES = 2 * spikes.MIN_BASELINE


def _utc(ts: str) -> datetime:
    t = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    return t if t.tzinfo else t.replace(tzinfo=timezone.utc)


def replay_spikes(db: Path, context_db: Path, days: int = 14, step_min: int = 3, say: Callable[[str], None] = print,
                  now: Optional[datetime] = None) -> Dict[str, int]:
    """-> {device: spike records that exist for it afterwards}; {} when it already ran."""
    db, context_db = Path(db), Path(context_db)
    if not db.exists():
        say("no telemetry.db here: nothing to analyse")
        return {}
    with closing(sqlite3.connect(f"file:{db.resolve().as_posix()}?mode=ro", uri=True)) as t:
        spans = t.execute("SELECT device_id, COUNT(*), MIN(ts), MAX(ts) FROM samples GROUP BY device_id").fetchall()
    if not context_db.exists():
        from telemetry.triage import init_context_db
        init_context_db(context_db)
    out: Dict[str, int] = {}
    with closing(sqlite3.connect(str(context_db), timeout=60)) as cx:
        cx.row_factory = sqlite3.Row
        for s in (monitor.SCHEMA, spike_runner.SCHEMA, MARK):
            cx.executescript(s)
        if cx.execute("SELECT 1 FROM backfill_runs WHERE name='spikes'").fetchone():
            say("already done earlier: nothing to do")
            return {}
        cx.commit()
        step = timedelta(minutes=max(1, step_min))
        nothing = lambda *_a: None      # noqa: E731  (history must never raise a desktop alert)
        no_triage = lambda **_kw: None  # noqa: E731  (and never record a threat alert for a past moment)
        for dev, n, first, last in spans:
            if n < MIN_SAMPLES:
                say(f"{dev}: only {n} samples, skipped")
                continue
            end = _utc(last)
            t = max(_utc(first) + timedelta(seconds=spikes.MIN_BASELINE * spikes.NOMINAL_INTERVAL_S), end - timedelta(days=days))
            steps = 0
            while t <= end:
                spike_runner.run_device(db, context_db, cx, dev, t, nothing, no_triage)
                cx.commit()
                t += step
                steps += 1
            spike_runner.run_device(db, context_db, cx, dev, end, nothing, no_triage)
            cx.commit()
            out[dev] = cx.execute("SELECT COUNT(*) FROM spike_events WHERE device_id=?", (dev,)).fetchone()[0]
            say(f"{dev}: replayed {steps} steps over {days} days at most; {out[dev]} spike records")
        cx.execute("INSERT OR REPLACE INTO backfill_runs VALUES ('spikes', ?, ?)",
                   ((now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ"), str(out)))
        cx.commit()
    return out


def main(argv: Optional[list] = None) -> int:
    ap = argparse.ArgumentParser(description="Replay the resource-spike detector over saved samples (once).")
    ap.add_argument("--data-dir", type=Path, default=Path("server_data"))
    ap.add_argument("--days", type=int, default=14)
    ap.add_argument("--step-min", type=int, default=3)
    a = ap.parse_args(argv)
    d = a.data_dir
    replay_spikes(d / "telemetry.db", d / "telemetry_context.db", a.days, a.step_min, say=lambda m: print(m, flush=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
