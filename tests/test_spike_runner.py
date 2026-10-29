"""Spike detection wired into the monitor tick: alerts by itself, one alert per episode, recovery, cooldown,
dedupe against the threshold advisor, explained spikes stay quiet, and the API shows why it fired."""
from datetime import datetime, timedelta, timezone
import json
import random
import sqlite3

import pytest

from telemetry import monitor, spike_runner, spikes
from telemetry.spikes import MB

T0 = datetime(2026, 10, 28, 6, 0, 0, tzinfo=timezone.utc)
DEV = "laptop"


def at(i):
    return T0 + timedelta(seconds=15 * i)


class Env:
    def __init__(self, tmp_path):
        self.db = tmp_path / "telemetry.db"
        self.ctx = tmp_path / "telemetry_context.db"
        with sqlite3.connect(self.db) as c:
            c.execute("CREATE TABLE samples (device_id TEXT, ts TEXT, interval_s REAL, metrics TEXT, PRIMARY KEY (device_id, ts))")
        self.n = 0
        self.rng = random.Random(1)
        self.sent = []

    def add(self, metrics_list, device=DEV):
        with sqlite3.connect(self.db) as c:
            for m in metrics_list:
                c.execute("INSERT OR REPLACE INTO samples VALUES (?,?,?,?)", (device, at(self.n).isoformat(), 15, json.dumps({"interval_s": 15, **m})))
                self.n += 1

    def quiet(self, n, cpu=10, mem=52):
        self.add([{"cpu.percent_total": max(0, self.rng.gauss(cpu, 2.5)), "mem.percent": self.rng.gauss(mem, 0.8)} for _ in range(n)])

    def hot(self, n, cpu=80, **extra):
        self.add([{"cpu.percent_total": cpu + self.rng.uniform(-2, 2), "mem.percent": 52, **extra} for _ in range(n)])

    def tick(self, triage="explained_user", notify=True):
        verdict = lambda **kw: {"verdict": triage, "tier": "investigate", "evidence": {}, "persistence_k": 0,
                                "window_start": kw["window_start"], "window_end": kw["window_end"]}
        now = at(self.n - 1)
        return monitor.tick(self.db, self.ctx, now=now, notify=(lambda t, b: self.sent.append((t, b))) if notify else (lambda t, b: None),
                            triage_fn=verdict)

    def rows(self, sql, *args):
        with sqlite3.connect(self.ctx) as c:
            c.row_factory = sqlite3.Row
            return c.execute(sql, args).fetchall()


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path)


def spike_events(events):
    return [e for e in events if e["metric"].startswith("spike.")]


def test_spike_alerts_on_its_own_with_no_browser_or_network_activity(env):
    env.quiet(400)
    assert spike_events(env.tick(triage="unexplained_no_network")) == []
    env.hot(4)
    ev = spike_events(env.tick(triage="unexplained_no_network"))
    assert len(ev) == 1 and ev[0]["metric"] == "spike.cpu.percent_total"
    assert "spike" in ev[0]["title"] and "normally" in ev[0]["title"]
    assert len(env.sent) == 1                                   # the person was interrupted exactly once
    adv = env.rows("SELECT * FROM advisories WHERE metric='spike.cpu.percent_total'")
    assert len(adv) == 1 and adv[0]["state"] == "open" and adv[0]["notified_at"]
    se = env.rows("SELECT * FROM spike_events")[0]
    assert se["median"] == pytest.approx(10, abs=1.5) and se["state"] == "open" and not se["suppressed"] and se["advisory_id"] == adv[0]["id"]


def test_a_resolved_spike_is_titled_with_its_peak_not_the_reading_it_ended_on(env):
    env.quiet(400)
    env.hot(4)
    env.tick(triage="unexplained_no_network")
    env.quiet(6)
    env.tick(triage="unexplained_no_network")
    with sqlite3.connect(env.ctx) as c:         # the stored value follows the latest reading, which can sag before the spike ends
        c.execute("UPDATE spike_events SET value=peak/4")
    row = env.rows("SELECT * FROM spike_events")[0]
    assert row["state"] == "resolved" and row["value"] < row["peak"]
    title = spike_runner.event_view(row)["title"]
    assert spikes.fmt(spike_runner.BY_KEY[row["metric"]], row["peak"]) in title


def test_one_episode_is_one_alert(env):
    env.quiet(400)
    env.hot(4)
    env.tick(triage="unexplained_no_network")
    for _ in range(6):                      # the episode carries on for another 3 minutes of looks
        env.hot(2)
        assert spike_events(env.tick(triage="unexplained_no_network")) == []
    assert len(env.sent) == 1
    assert env.rows("SELECT count FROM spike_events")[0]["count"] >= 6
    assert len(env.rows("SELECT * FROM advisories WHERE metric LIKE 'spike.%'")) == 1


def test_recovery_is_announced_once_and_resolves_the_records(env):
    env.quiet(400)
    env.hot(4)
    env.tick(triage="unexplained_no_network")
    env.quiet(6)
    ev = spike_events(env.tick(triage="unexplained_no_network"))
    assert len(ev) == 1 and ev[0].get("recovered") and ev[0]["title"].startswith("Recovered")
    assert env.rows("SELECT state FROM spike_events")[0]["state"] == "resolved"
    assert env.rows("SELECT state FROM advisories WHERE metric='spike.cpu.percent_total'")[0]["state"] == "resolved"
    env.quiet(2)
    assert spike_events(env.tick()) == []


def test_a_spike_that_returns_inside_the_cooldown_reopens_the_same_record(env):
    env.quiet(400)
    env.hot(4)
    env.tick(triage="unexplained_no_network")
    env.quiet(6)
    env.tick(triage="unexplained_no_network")
    sent = len(env.sent)
    env.hot(4)
    assert spike_events(env.tick(triage="unexplained_no_network")) == []     # no second alert
    rows = env.rows("SELECT * FROM spike_events")
    assert len(rows) == 1 and rows[0]["state"] == "open" and rows[0]["recurrences"] == 1
    assert len(env.sent) == sent


def test_explained_spike_is_recorded_but_does_not_interrupt(env):
    env.quiet(400)
    env.hot(4)
    ev = spike_events(env.tick(triage="explained_user"))
    assert len(ev) == 1 and ev[0]["cause"] == "user"
    assert env.sent == []                                        # a game or a build: shown on the Alerts page, no popup
    assert env.rows("SELECT notified_at FROM advisories WHERE metric LIKE 'spike.%'")[0]["notified_at"] is None


def test_a_threat_verdict_interrupts_and_records_an_alert(env):
    env.quiet(400)
    env.hot(4)
    ev = spike_events(env.tick(triage="unexplained_threat"))
    assert ev[0]["cause"] == "threat" and len(env.sent) == 1
    assert any("Defender" in s for s in ev[0]["steps"])


def test_critical_spike_interrupts_even_when_explained(env):
    env.quiet(400)
    env.hot(4, cpu=99)
    ev = spike_events(env.tick(triage="explained_user"))
    assert ev and ev[0]["level"] == "crit" and len(env.sent) == 1


def test_spike_on_a_metric_the_threshold_advisor_already_covers_is_not_a_second_alert(env):
    env.quiet(400, mem=52)
    env.add([{"cpu.percent_total": 10, "mem.percent": 98.0} for _ in range(25)])        # advisor: 97 % for 20 samples = crit
    events = env.tick(triage="unexplained_no_network")
    mem = [e for e in events if e["metric"] in ("mem.percent", "spike.mem.percent")]
    assert [e["metric"] for e in mem] == ["mem.percent"]
    row = env.rows("SELECT * FROM spike_events WHERE metric='mem.percent'")[0]
    assert row["suppressed"] == 1 and row["advisory_id"] is None
    assert env.rows("SELECT * FROM advisories WHERE metric='spike.mem.percent'") == []


def test_threshold_advisory_that_opens_later_absorbs_the_spike_alert(env):
    env.quiet(400, mem=40)
    env.add([{"cpu.percent_total": 10, "mem.percent": 88.0} for _ in range(4)])         # spike first: not yet an advisor breach
    first = env.tick(triage="unexplained_no_network")
    assert [e["metric"] for e in first if e["metric"].startswith("spike.")] == ["spike.mem.percent"]
    env.add([{"cpu.percent_total": 10, "mem.percent": 98.0} for _ in range(22)])        # now it is a fixed-limit breach too
    env.tick(triage="unexplained_no_network")
    open_alerts = env.rows("SELECT metric FROM advisories WHERE state='open'")
    assert [r["metric"] for r in open_alerts] == ["mem.percent"]


def test_disk_write_spike_by_itself(env):
    env.quiet(400)
    env.add([{"cpu.percent_total": 10, "mem.percent": 52, "diskio.write_bytes_delta": 6 * MB} for _ in range(300)])
    env.add([{"cpu.percent_total": 12, "mem.percent": 52, "diskio.write_bytes_delta": 7e9}])
    ev = spike_events(env.tick(triage="unexplained_no_network"))
    assert [e["metric"] for e in ev] == ["spike.diskio.write_bytes_delta"]
    assert "Ransomware" in " ".join(ev[0]["steps"])


def test_stale_device_is_neither_alerted_nor_closed(env):
    env.quiet(400)
    env.hot(4)
    env.tick(triage="unexplained_no_network")
    later = monitor.tick(env.db, env.ctx, now=at(env.n + 60), notify=lambda t, b: None)      # 15 minutes of silence
    assert spike_events(later) == []
    assert env.rows("SELECT state FROM spike_events")[0]["state"] == "open"


def test_long_spike_never_becomes_normal(env):
    env.quiet(300)
    env.hot(4)
    env.tick(triage="unexplained_no_network")
    for _ in range(100):                     # 25 minutes of the same load
        env.hot(1)
    env.tick(triage="unexplained_no_network")
    se = env.rows("SELECT * FROM spike_events")[0]
    assert se["state"] == "open" and se["median"] < 15       # baseline stayed frozen at the quiet level


def test_cold_start_alerts_only_when_critical(env):
    env.quiet(15)
    env.hot(4, cpu=80)
    assert spike_events(env.tick()) == []
    env.hot(4, cpu=99)
    ev = spike_events(env.tick(triage="unexplained_no_network"))
    assert ev and "not watched this device long enough" in " ".join(ev[0]["steps"] + [ev[0]["summary"]]) or ev[0]["level"] == "crit"
    assert env.rows("SELECT cold FROM spike_events")[0]["cold"] == 1


def test_per_device_baselines_are_independent(env):
    env.quiet(400)
    env.hot(4)
    n = env.n
    env.n = 0
    env.add([{"cpu.percent_total": 80 + env.rng.uniform(-2, 2)} for _ in range(n)], device="gaming-pc")   # always busy there
    events = spike_events(env.tick(triage="unexplained_no_network"))
    assert {e["device"] for e in events} == {DEV}


def test_failure_inside_spike_detection_never_stops_the_other_alerts(env, monkeypatch):
    env.quiet(30)
    env.add([{"cpu.percent_total": 10, "mem.percent": 98.0} for _ in range(25)])
    monkeypatch.setattr(spike_runner, "run_device", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    events = env.tick(triage="unexplained_no_network")
    assert [e["metric"] for e in events] == ["mem.percent"]


def test_tick_overhead_for_six_hours_of_history(env):
    import time
    env.quiet(1450)
    t = time.perf_counter()
    env.tick()
    assert time.perf_counter() - t < 1.5


# ---- API -------------------------------------------------------------------------------------------

def test_event_view_explains_why(env):
    env.quiet(400)
    env.hot(4)
    env.tick(triage="unexplained_no_network")
    ev = spike_runner.list_events(env.ctx, DEV)[0]
    assert ev["label"] == "CPU" and ev["display"]["normal"].endswith("%") and ev["display"]["value"].endswith("%")
    assert any("learned from" in w for w in ev["why"]) and ev["title"] and ev["steps"]
    base = spike_runner.baseline_view(env.db, DEV, at(env.n - 1))
    cpu = next(b for b in base if b["metric"] == "cpu.percent_total")
    assert not cpu["learning"] and cpu["trigger"].endswith("%")


def test_alerts_api_renders_a_spike_with_its_reasons(env):
    from fastapi import FastAPI
    from fastapi.testclient import TestClient
    from telemetry.advisor_api import create_advisor_router
    env.quiet(400)
    env.hot(4)
    env.tick(triage="insufficient_context")
    app = FastAPI()
    app.include_router(create_advisor_router(env.ctx))
    items = TestClient(app).get("/api/advisories?state=open").json()
    spike = next(i for i in items if i["metric"] == "spike.cpu.percent_total")
    assert spike["cause"] == "unknown" and spike["label"] == "CPU" and spike["spike"]["normal"].endswith("%")
    assert spike["why"] and "learned from" in " ".join(spike["why"]) and spike["steps"]
