"""Keep the raw sample table from growing without bound (about 25 MB a day at one reading every 15 s).

Only rows older than `keep_days` are removed, in small batches so the server's writes are never blocked for long.
The file does not shrink (SQLite reuses the freed pages); it simply stops growing. 0 days means keep everything.
"""
from __future__ import annotations

import logging
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Optional

logger = logging.getLogger("telemetry.retention")

DEFAULT_KEEP_DAYS = 90.0
_state: Dict[str, float] = {"last": 0.0}


def purge_old_samples(db: Path, keep_days: float, now: Optional[datetime] = None, batch: int = 5000) -> int:
    """Delete samples older than keep_days. Returns how many rows were removed."""
    if keep_days <= 0 or not Path(db).exists():
        return 0
    cutoff = ((now or datetime.now(timezone.utc)) - timedelta(days=keep_days)).isoformat()
    removed = 0
    with sqlite3.connect(str(db), timeout=30) as c:
        while True:
            rows = c.execute("SELECT device_id, ts FROM samples WHERE ts < ? LIMIT ?", (cutoff, batch)).fetchall()
            if not rows:
                return removed
            c.executemany("DELETE FROM samples WHERE device_id=? AND ts=?", rows)
            c.commit()
            removed += len(rows)
            time.sleep(0.05)   # let the server's writer in between batches


def maybe_purge(db: Path, keep_days: float, every_s: float = 86400.0) -> int:
    """Run the purge at most once per `every_s` while the monitor is up. Never raises."""
    if time.monotonic() - _state["last"] < every_s and _state["last"]:
        return 0
    _state["last"] = time.monotonic()
    try:
        n = purge_old_samples(db, keep_days)
        if n:
            logger.info("retention: removed %d samples older than %g days", n, keep_days)
        return n
    except Exception:
        logger.exception("retention purge failed; will retry tomorrow")
        return 0
