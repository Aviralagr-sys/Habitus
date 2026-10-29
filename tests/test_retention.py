import sqlite3
from datetime import datetime, timedelta, timezone

from telemetry import retention

NOW = datetime(2026, 10, 26, tzinfo=timezone.utc)


def _db(tmp_path, ages_days):
    p = tmp_path / "t.db"
    with sqlite3.connect(p) as c:
        c.execute("CREATE TABLE samples(device_id TEXT, ts TEXT, interval_s REAL, metrics TEXT, PRIMARY KEY(device_id, ts)) WITHOUT ROWID")
        for i, d in enumerate(ages_days):
            c.execute("INSERT INTO samples VALUES (?,?,?,?)", ("dev", (NOW - timedelta(days=d, seconds=i)).isoformat(), 15, "{}"))
    return p


def test_removes_only_old_rows_in_batches(tmp_path):
    p = _db(tmp_path, [1, 5, 89, 91, 120, 200])
    assert retention.purge_old_samples(p, 90, now=NOW, batch=2) == 3
    left = sqlite3.connect(p).execute("SELECT COUNT(*) FROM samples").fetchone()[0]
    assert left == 3


def test_zero_days_keeps_everything_and_missing_db_is_fine(tmp_path):
    p = _db(tmp_path, [500])
    assert retention.purge_old_samples(p, 0, now=NOW) == 0
    assert retention.purge_old_samples(tmp_path / "nope.db", 90, now=NOW) == 0


def test_maybe_purge_runs_once_a_day_and_never_raises(tmp_path):
    retention._state["last"] = 0.0
    p = _db(tmp_path, [1])
    retention.maybe_purge(p, 90)
    assert retention.maybe_purge(tmp_path / "x.db", 90) == 0        # within a day: skipped
    retention._state["last"] = 0.0
    bad = tmp_path / "bad.db"
    bad.write_bytes(b"not a database")
    assert retention.maybe_purge(bad, 90) == 0                       # corrupt file: logged, not raised
