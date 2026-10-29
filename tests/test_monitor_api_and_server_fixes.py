"""Heartbeat, advisories API, analytics refresh, and the server fixes recorded in AMENDMENTS.md (Amendment 5)."""
from datetime import datetime, timedelta, timezone
import sqlite3

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.testclient import TestClient
import pytest

from telemetry import advisor, monitor
from telemetry.advisor_api import create_advisor_router
from telemetry.server import create_app
from tests.test_advisor_monitor import fake_triage, make_db

KEY = "unit-test-key"


def quiet(*_a):
    return None


def live_db(tmp_path, values, key="mem.percent"):
    db, ctx = tmp_path / "t.db", tmp_path / "c.db"
    make_db(db, values, key=key, end=datetime.now(timezone.utc))
    return db, ctx


def api(ctx):
    app = FastAPI()

    def auth(x_api_key: str = Header(default="")):
        if x_api_key != KEY:
            raise HTTPException(401, "bad api key")

    app.include_router(create_advisor_router(ctx, auth_dep=auth))
    return TestClient(app)


# ---- heartbeat + advisories API ------------------------------------------------------------

def test_heartbeat_only_on_live_ticks(tmp_path):
    db, ctx = live_db(tmp_path, [50] * 5)
    monitor.tick(db, ctx, notify=quiet, interval_s=30)
    with sqlite3.connect(ctx) as c:
        assert c.execute("SELECT devices, interval_s FROM monitor_status").fetchall() == [(1, 30.0)]
    with sqlite3.connect(ctx) as c:
        c.execute("DELETE FROM monitor_status")
    monitor.tick(db, ctx, now=datetime.now(timezone.utc), notify=quiet)  # replay: must not look like a live monitor
    with sqlite3.connect(ctx) as c:
        assert c.execute("SELECT COUNT(*) FROM monitor_status").fetchone()[0] == 0


def test_status_endpoint_running_and_stale(tmp_path):
    db, ctx = live_db(tmp_path, [50] * 5)
    client = api(ctx)
    assert client.get("/api/monitor/status").status_code == 401
    s = client.get("/api/monitor/status", headers={"x-api-key": KEY}).json()
    assert s["running"] is False and s["last_tick"] is None and len(s["rules"]) == len(advisor.RULES)
    monitor.tick(db, ctx, notify=quiet, interval_s=30)
    assert client.get("/api/monitor/status", headers={"x-api-key": KEY}).json()["running"] is True
    with sqlite3.connect(ctx) as c:
        c.execute("UPDATE monitor_status SET last_tick=?", ((datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat(),))
    assert client.get("/api/monitor/status", headers={"x-api-key": KEY}).json()["running"] is False


def test_advisories_endpoint_carries_advice(tmp_path):
    db, ctx = live_db(tmp_path, [98] * 24)
    monitor.tick(db, ctx, notify=quiet, triage_fn=fake_triage("explained_user"))
    items = api(ctx).get("/api/advisories", headers={"x-api-key": KEY}).json()
    assert len(items) == 1
    a = items[0]
    assert a["level"] == "crit" and a["cause"] == "user" and a["state"] == "open"
    assert a["title"].startswith("Critically high Memory") and a["steps"]
    assert api(ctx).get("/api/advisories?state=resolved", headers={"x-api-key": KEY}).json() == []
    assert api(ctx).get("/api/advisories?state=bogus", headers={"x-api-key": KEY}).status_code == 422


# ---- analytics refresh ---------------------------------------------------------------------

@pytest.fixture
def runner(monkeypatch):
    calls = []
    import telemetry.pipeline_runner as pr
    monkeypatch.setattr(pr, "run_pipeline_for_all_devices", lambda *a, **k: calls.append(a) or {"success": True})
    monitor._last_attempt["t"] = 0.0
    return calls


def test_refresh_runs_when_stale_and_not_under_memory_pressure(tmp_path, runner):
    db, _ = live_db(tmp_path, [50] * 5)
    proc = tmp_path / "proc"
    assert monitor.refresh_analytics(db, proc, 1200) is True and len(runner) == 1
    assert monitor.refresh_analytics(db, proc, 1200) is False and len(runner) == 1   # attempted just now


def test_refresh_skipped_when_fresh_or_ram_critical_or_disabled(tmp_path, runner):
    db, _ = live_db(tmp_path, [50] * 5)
    proc = tmp_path / "proc"
    proc.mkdir()
    (proc / "run_manifest.json").write_text("{}")
    assert monitor.refresh_analytics(db, proc, 1200) is False          # artifacts are fresh
    assert monitor.refresh_analytics(db, proc, 0) is False             # disabled
    (proc / "run_manifest.json").unlink()
    hot = tmp_path / "hot"
    hot.mkdir()
    db2 = hot / "t.db"
    make_db(db2, [98] * 5, end=datetime.now(timezone.utc))
    assert monitor.refresh_analytics(db2, proc, 1200) is False         # RAM critical: add no load
    assert runner == []
    warm = tmp_path / "warm"
    warm.mkdir()
    db3 = warm / "t.db"
    make_db(db3, [95] * 5, end=datetime.now(timezone.utc))
    assert monitor.refresh_analytics(db3, proc, 1200) is True          # chronically high (but not critical) RAM still refreshes


# ---- server fixes (Amendment 5) ------------------------------------------------------------

def batch(device, stamps):
    return {"device_id": device, "device": {}, "samples": [{"ts": t, "interval_s": 15, "metrics": {"mem.percent": 50}} for t in stamps]}


def test_empty_api_key_is_refused(tmp_path):
    with pytest.raises(ValueError):
        create_app(tmp_path, "")


def test_settings_report_real_valid_bins_not_a_constant(tmp_path):
    client = TestClient(create_app(tmp_path, KEY))
    base = datetime(2026, 10, 23, 8, 0, 0, tzinfo=timezone.utc)
    stamps = [(base + timedelta(minutes=5 * i)).isoformat() for i in range(3)] + [(base + timedelta(seconds=20)).isoformat()]
    assert client.post("/api/ingest", json=batch("laptop", stamps), headers={"x-api-key": KEY}).status_code == 200
    p = client.get("/api/settings", headers={"x-api-key": KEY}).json()["pipeline"]
    assert p["valid_bins"] == 3                                   # 4 samples, 3 distinct 5-min bins
    assert p["hours_until_seasonal_daily"] == round((576 - 3) * 300 / 3600, 2)
    assert p["state"] == "fallback_only"
    st = client.get("/api/analytics/status?device=laptop", headers={"x-api-key": KEY}).json()["pipeline"]
    assert st["valid_bins"] == 3


def test_peer_key_cannot_redirect_rows_with_device_override(tmp_path):
    client = TestClient(create_app(tmp_path, KEY))
    peer = client.post("/api/admin/peers", json={"username": "u", "device_id": "mine"}, headers={"x-api-key": KEY}).json()["device_key"]
    now = datetime.now(timezone.utc).isoformat()
    ok = client.post("/api/telemetry?device=mine", json=batch("mine", [now]), headers={"x-api-key": peer})
    assert ok.status_code == 200
    bad = client.post("/api/telemetry?device=mine", json=batch("victim", [now]), headers={"x-api-key": peer})
    assert bad.status_code == 403
    assert "victim" not in [d["device_id"] for d in client.get("/api/devices", headers={"x-api-key": KEY}).json()]
