"""The 'agent stopped reporting' advisory and the statistical-anomaly -> triage -> alerts path."""
from datetime import datetime, timedelta, timezone
import json
import sqlite3

from fastapi.testclient import TestClient

from telemetry import monitor
from telemetry.advisor_api import create_advisor_router
from telemetry.triage_runner import FakeDetectionSource

T0 = datetime(2026, 10, 23, 12, 0, 0, tzinfo=timezone.utc)


def db_with_last_sample(path, last, device="laptop"):
    with sqlite3.connect(path) as c:
        c.execute("CREATE TABLE IF NOT EXISTS samples (device_id TEXT, ts TEXT, interval_s REAL, metrics TEXT, PRIMARY KEY (device_id, ts))")
        c.execute("INSERT OR REPLACE INTO samples VALUES (?,?,?,?)", (device, last.isoformat(), 15, json.dumps({"cpu.percent_total": 5})))


def run(db, ctx, now, awake_since, shown):
    with sqlite3.connect(ctx) as cx:
        cx.executescript(monitor.SCHEMA)
        cx.row_factory = sqlite3.Row
        return monitor._offline_alerts(cx, db, now, awake_since, lambda t, b: shown.append(t))


def test_a_silent_agent_raises_one_advisory_and_clears_when_data_returns(tmp_path):
    db, ctx, shown = tmp_path / "t.db", tmp_path / "c.db", []
    db_with_last_sample(db, T0)
    assert run(db, ctx, T0 + timedelta(minutes=5), T0 - timedelta(hours=1), shown) == []        # not long enough
    ev = run(db, ctx, T0 + timedelta(minutes=11), T0 - timedelta(hours=1), shown)
    assert [e["title"] for e in ev] == ["laptop stopped reporting"] and shown == ["laptop stopped reporting"]
    assert run(db, ctx, T0 + timedelta(minutes=30), T0 - timedelta(hours=1), shown) == []       # no repeat toast
    with sqlite3.connect(ctx) as c:
        assert c.execute("SELECT state, value FROM advisories").fetchone() == ("open", 30.0)
    db_with_last_sample(db, T0 + timedelta(minutes=31))
    run(db, ctx, T0 + timedelta(minutes=31, seconds=20), T0 - timedelta(hours=1), shown)
    with sqlite3.connect(ctx) as c:
        assert c.execute("SELECT state FROM advisories").fetchone() == ("resolved",)


def test_silence_that_began_before_the_monitor_was_awake_is_not_an_alert(tmp_path):
    db, ctx, shown = tmp_path / "t.db", tmp_path / "c.db", []
    db_with_last_sample(db, T0)                          # laptop slept at T0 ...
    woke = T0 + timedelta(hours=3)                       # ... and the monitor woke 3 h later, before the agent
    assert run(db, ctx, woke + timedelta(minutes=12), woke, shown) == [] and shown == []


def test_awake_tracking_restarts_after_a_gap():
    monitor._awake.update(since=None, last=None)
    assert monitor._awake_since(T0, 30) == T0
    assert monitor._awake_since(T0 + timedelta(seconds=30), 30) == T0
    assert monitor._awake_since(T0 + timedelta(hours=2), 30) == T0 + timedelta(hours=2)   # slept: a new run begins


def test_the_api_renders_the_offline_advisory(tmp_path):
    db, ctx = tmp_path / "t.db", tmp_path / "c.db"
    db_with_last_sample(db, T0)
    run(db, ctx, T0 + timedelta(minutes=15), T0 - timedelta(hours=1), [])
    from fastapi import FastAPI
    app = FastAPI()
    app.include_router(create_advisor_router(ctx))
    a = TestClient(app).get("/api/advisories").json()[0]
    assert a["metric"] == "agent.offline" and a["title"] == "laptop stopped reporting" and "15 min" in a["summary"] and a["steps"]


def test_anomaly_windows_are_triaged_once_and_only_recent_ones(tmp_path, monkeypatch):
    ctx = tmp_path / "c.db"
    seen = []
    def fake_triage(**kw):
        seen.append(kw["window_end"])
        with sqlite3.connect(ctx) as c:   # the real triage persists each window; idempotency reads this table
            c.execute("CREATE TABLE IF NOT EXISTS triage_results (device_id TEXT, window_start TEXT, window_end TEXT)")
            c.execute("INSERT INTO triage_results VALUES (?,?,?)", (kw["device_id"], kw["window_start"], kw["window_end"]))
        return {"verdict": "nominal", "tier": "info", "evidence": {}}
    monkeypatch.setattr("telemetry.triage.triage", fake_triage)
    src = FakeDetectionSource()
    src.add_window("laptop", "2026-10-23T11:50:00Z", "2026-10-23T11:55:00Z", ["cpu.percent_total"])
    src.add_window("laptop", "2026-10-22T01:00:00Z", "2026-10-22T01:05:00Z", ["cpu.percent_total"])   # a day old
    r1 = monitor.triage_anomalies(ctx, tmp_path, now=T0, source=src)
    r2 = monitor.triage_anomalies(ctx, tmp_path, now=T0, source=src)
    assert seen == ["2026-10-23T11:55:00Z"] and r1["processed"] == 1 and r2["skipped_already_triaged"] == 1
