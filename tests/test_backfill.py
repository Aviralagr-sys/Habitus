"""Backfill: saved samples are replayed through the spike detector once, quietly, and the result shows up where the dashboard reads it."""
from datetime import datetime, timedelta, timezone
import json
import random
import sqlite3

from telemetry import backfill, spike_runner

T0 = datetime(2026, 10, 20, 6, 0, 0, tzinfo=timezone.utc)


def _history(db, dev="laptop", quiet_before=400, hot=6, quiet_after=200):
    rng = random.Random(3)
    rows = [rng.gauss(10, 2.5) for _ in range(quiet_before)] + [80 + rng.uniform(-2, 2) for _ in range(hot)] + [rng.gauss(10, 2.5) for _ in range(quiet_after)]
    with sqlite3.connect(db) as c:
        c.execute("CREATE TABLE IF NOT EXISTS samples (device_id TEXT, ts TEXT, interval_s REAL, metrics TEXT, PRIMARY KEY (device_id, ts))")
        for i, cpu in enumerate(rows):
            c.execute("INSERT INTO samples VALUES (?,?,?,?)", (dev, (T0 + timedelta(seconds=15 * i)).isoformat(), 15,
                                                               json.dumps({"interval_s": 15, "cpu.percent_total": max(0, cpu), "mem.percent": 52})))


def test_past_spike_is_found_once_and_never_alerts(tmp_path):
    db, ctx = tmp_path / "telemetry.db", tmp_path / "telemetry_context.db"
    _history(db)
    said = []
    out = backfill.replay_spikes(db, ctx, days=2, step_min=1, say=said.append)
    assert out == {"laptop": 1}, said
    with sqlite3.connect(ctx) as c:
        c.row_factory = sqlite3.Row
        ev = c.execute("SELECT * FROM spike_events").fetchall()
        assert [(e["metric"], e["state"]) for e in ev] == [("cpu.percent_total", "resolved")]
        assert ev[0]["first_seen"] < ev[0]["resolved_at"] <= (T0 + timedelta(seconds=15 * 606)).strftime("%Y-%m-%dT%H:%M:%SZ")
        assert c.execute("SELECT COUNT(*) FROM advisories WHERE notified_at IS NOT NULL AND state='open'").fetchone()[0] == 0
    assert backfill.replay_spikes(db, ctx, days=2, step_min=1, say=said.append) == {}      # second run: nothing changes
    assert [e["metric"] for e in spike_runner.list_events(ctx, "laptop")] == ["cpu.percent_total"]


def test_a_device_with_too_few_samples_is_skipped(tmp_path):
    db, ctx = tmp_path / "telemetry.db", tmp_path / "telemetry_context.db"
    _history(db, dev="tiny", quiet_before=10, hot=0, quiet_after=5)
    said = []
    assert backfill.replay_spikes(db, ctx, say=said.append) == {}
    assert any("skipped" in s for s in said)


def test_no_database_is_not_an_error(tmp_path):
    assert backfill.replay_spikes(tmp_path / "missing.db", tmp_path / "ctx.db", say=lambda s: None) == {}
