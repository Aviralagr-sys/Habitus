"""Tests for the threshold advisor and the real-time monitor loop (additive; no frozen file touched)."""
from datetime import datetime, timedelta, timezone
import json
import sqlite3
from unittest import mock

import pytest

from telemetry import advisor, monitor
from telemetry.alerts import AlertStore

NOW = datetime(2026, 10, 23, 12, 0, 0, tzinfo=timezone.utc)
MEM = advisor.RULES[0]
BATT = next(r for r in advisor.RULES if r.key == "sys.battery_percent")


def series(key, values, end=NOW, step=15, extra=None):
    n = len(values)
    return [{"ts": (end - timedelta(seconds=step * (n - 1 - i))).isoformat(),
             "metrics": {key: v, **(extra or {})}} for i, v in enumerate(values)]


def make_db(path, values, key="mem.percent", device="laptop", end=NOW):
    with sqlite3.connect(path) as c:
        c.execute("CREATE TABLE samples (device_id TEXT, ts TEXT, interval_s REAL, metrics TEXT, PRIMARY KEY (device_id, ts))")
        for s in series(key, values, end):
            c.execute("INSERT INTO samples VALUES (?,?,?,?)", (device, s["ts"], 15, json.dumps(s["metrics"])))


def fake_triage(verdict):
    return lambda **kw: {"verdict": verdict, "tier": "investigate", "evidence": {}, "persistence_k": 0,
                         "window_start": kw["window_start"], "window_end": kw["window_end"]}


# ---- advisor ----------------------------------------------------------------------------------

def test_sustained_levels():
    assert advisor.evaluate(MEM, series("mem.percent", [92] * 20))["level"] == "warn"
    assert advisor.evaluate(MEM, series("mem.percent", [98] * 20))["level"] == "crit"
    assert advisor.evaluate(MEM, series("mem.percent", [98] * 19 + [40])) is None   # one dip breaks it
    assert advisor.evaluate(MEM, series("mem.percent", [98] * 19)) is None          # too short to be sustained


def test_gap_and_missing_values_fail_closed():
    gappy = series("mem.percent", [98] * 20)
    for s in gappy[:10]:  # first half was before a 3 h sleep gap
        s["ts"] = (datetime.fromisoformat(s["ts"]) - timedelta(hours=3)).isoformat()
    assert advisor.evaluate(MEM, gappy) is None
    assert advisor.evaluate(MEM, series("mem.percent", [98] * 19 + [None])) is None


def test_battery_only_when_unplugged():
    unplugged = series("sys.battery_percent", [15, 15], extra={"sys.battery_plugged": 0})
    plugged = series("sys.battery_percent", [15, 15], extra={"sys.battery_plugged": 1})
    assert advisor.evaluate(BATT, unplugged)["level"] == "warn"
    assert advisor.evaluate(BATT, plugged) is None


def test_hysteresis():
    assert not advisor.cleared(MEM, series("mem.percent", [85] * 20))   # under 85 but inside the 5-point band
    assert advisor.cleared(MEM, series("mem.percent", [70] * 20))


def test_cause_mapping_fails_loud():
    assert advisor.cause_of("explained_user") == "user"
    assert advisor.cause_of("insufficient_context") == "unknown"
    assert advisor.cause_of("unexplained_threat") == "threat"
    assert advisor.cause_of("something_new") == "threat"


def test_compose_advice_per_cause():
    user = advisor.compose(MEM, "warn", 90, "user", ["chrome.exe"], "browser")
    assert "chrome.exe" in user["summary"] and any("tabs" in s for s in user["steps"])
    threat = advisor.compose(MEM, "crit", 97, "threat")
    assert "malware" in threat["summary"] and any("Defender" in s for s in threat["steps"])
    assert any("consent" in s for s in advisor.compose(MEM, "warn", 90, "unknown")["steps"])


# ---- monitor ----------------------------------------------------------------------------------

@pytest.fixture
def dbs(tmp_path):
    return tmp_path / "t.db", tmp_path / "ctx.db"


def test_new_spike_notifies_once_then_stays_quiet(dbs):
    db, ctx = dbs
    make_db(db, [98] * 24)
    sent = []
    ev = monitor.tick(db, ctx, NOW, lambda t, b: sent.append((t, b)), fake_triage("explained_user"))
    assert len(ev) == 1 and ev[0]["cause"] == "user" and ev[0]["level"] == "crit" and len(sent) == 1
    assert monitor.tick(db, ctx, NOW + timedelta(seconds=30), lambda t, b: sent.append(1), fake_triage("explained_user")) == []
    assert len(sent) == 1
    with sqlite3.connect(ctx) as c:
        assert c.execute("SELECT COUNT(*) FROM advisories WHERE state='open'").fetchone()[0] == 1


def test_reminder_after_cooldown_and_resolve_after_recovery(dbs):
    db, ctx = dbs
    make_db(db, [98] * 24)
    monitor.tick(db, ctx, NOW, lambda t, b: None, fake_triage("explained_user"))
    later = NOW + timedelta(seconds=monitor.RENOTIFY_S + 1)
    make_db(dbs[0].with_name("t2.db"), [98] * 24, end=later)
    assert len(monitor.tick(dbs[0].with_name("t2.db"), ctx, later, lambda t, b: None, fake_triage("explained_user"))) == 1
    ok = dbs[0].with_name("t3.db")
    make_db(ok, [50] * 24, end=later + timedelta(minutes=5))
    monitor.tick(ok, ctx, later + timedelta(minutes=5), lambda t, b: None, fake_triage("explained_user"))
    with sqlite3.connect(ctx) as c:
        assert c.execute("SELECT state FROM advisories").fetchone()[0] == "resolved"


def test_alert_hovering_under_the_limit_still_moves_to_history(dbs):
    db, ctx = dbs
    make_db(db, [93] * 24)
    monitor.tick(db, ctx, NOW, lambda t, b: None, fake_triage("explained_user"))
    for minutes, want in ((5, "open"), (monitor.EXPIRE_S // 60 + 1, "resolved")):
        t = NOW + timedelta(minutes=minutes)
        dbn = db.with_name(f"m{minutes}.db")
        make_db(dbn, [86] * 24, end=t)                    # below the 90 limit, above the 80 "clearly recovered" line
        monitor.tick(dbn, ctx, t, lambda t, b: None, fake_triage("explained_user"))
        with sqlite3.connect(ctx) as c:
            assert c.execute("SELECT state FROM advisories").fetchone()[0] == want


def test_alert_left_open_by_a_sleeping_laptop_moves_to_history(dbs):
    db, ctx = dbs
    make_db(db, [98] * 24)
    monitor.tick(db, ctx, NOW, lambda t, b: None, fake_triage("explained_user"))
    monitor.tick(db, ctx, NOW + timedelta(hours=20), lambda t, b: None, fake_triage("explained_user"))   # no new samples: asleep
    with sqlite3.connect(ctx) as c:
        assert c.execute("SELECT state FROM advisories").fetchone()[0] == "resolved"


def test_escalation_warn_to_crit_renotifies(dbs):
    db, ctx = dbs
    make_db(db, [92] * 24)
    assert monitor.tick(db, ctx, NOW, lambda t, b: None, fake_triage("explained_user"))[0]["level"] == "warn"
    db2 = db.with_name("t2.db")
    t2 = NOW + timedelta(minutes=4)
    make_db(db2, [99] * 24, end=t2)
    ev = monitor.tick(db2, ctx, t2, lambda t, b: None, fake_triage("explained_user"))
    assert len(ev) == 1 and ev[0]["escalated"] and ev[0]["level"] == "crit"


def test_threat_verdict_raises_security_alert(dbs):
    db, ctx = dbs
    make_db(db, [98] * 24)
    ev = monitor.tick(db, ctx, NOW, lambda t, b: None, fake_triage("unexplained_threat"))
    assert ev[0]["cause"] == "threat" and "malware" in ev[0]["summary"]
    alerts = AlertStore(ctx).list_alerts()
    assert len(alerts) == 1 and alerts[0]["severity"] == "high"


def test_explained_spike_gives_advice_not_a_security_alert(dbs):
    db, ctx = dbs
    make_db(db, [98] * 24)
    monitor.tick(db, ctx, NOW, lambda t, b: None, fake_triage("explained_os"))
    assert AlertStore(ctx).list_alerts() == []


def test_triage_failure_degrades_to_unknown_not_silence(dbs):
    db, ctx = dbs
    make_db(db, [98] * 24)

    def boom(**kw):
        raise RuntimeError("no context db")
    ev = monitor.tick(db, ctx, NOW, lambda t, b: None, boom)
    assert ev[0]["cause"] == "unknown" and ev[0]["steps"]


def test_static_condition_skips_triage(dbs):
    db, ctx = dbs
    make_db(db, [96], key="disk.usage_percent_max")
    never = mock.Mock(side_effect=AssertionError("triage must not run for disk space"))
    ev = monitor.tick(db, ctx, NOW, lambda t, b: None, never)
    assert ev[0]["cause"] == "static" and ev[0]["metric"] == "disk.usage_percent_max"


def test_silent_device_is_skipped(dbs):
    db, ctx = dbs
    make_db(db, [98] * 24, end=NOW - timedelta(hours=1))
    assert monitor.tick(db, ctx, NOW, lambda t, b: None, fake_triage("explained_user")) == []


def test_notify_failure_does_not_break_the_loop(dbs):
    db, ctx = dbs
    make_db(db, [98] * 24)

    def bad(t, b):
        raise OSError("toast unavailable")
    assert len(monitor.tick(db, ctx, NOW, bad, fake_triage("explained_user"))) == 1


def test_toast_script_is_static_and_data_travels_in_env():
    assert "{" not in monitor._TOAST_PS.replace("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}", "")
    with mock.patch("telemetry.monitor.os.name", "nt"), mock.patch("telemetry.monitor.subprocess.run") as run:
        monitor.toast('x"; calc; "', "body")
    args, kw = run.call_args
    assert "calc" not in " ".join(args[0]) and kw["env"]["TM_TITLE"] == 'x"; calc; "'


def test_monitor_never_reads_samples_from_the_future(dbs):
    db, ctx = dbs
    make_db(db, [98] * 24, end=NOW + timedelta(hours=1))
    assert monitor.tick(db, ctx, NOW, lambda t, b: None, fake_triage("explained_user")) == []


def test_open_advisory_is_not_downgraded_then_re_escalated(dbs):
    db, ctx = dbs
    make_db(db, [99] * 24)
    monitor.tick(db, ctx, NOW, lambda t, b: None, fake_triage("explained_user"))
    db2 = db.with_name("t2.db")
    t2 = NOW + timedelta(minutes=2)
    make_db(db2, [92] * 24, end=t2)                       # dips to warn: stays open at crit
    assert monitor.tick(db2, ctx, t2, lambda t, b: None, fake_triage("explained_user")) == []
    db3 = db.with_name("t3.db")
    t3 = NOW + timedelta(minutes=4)
    make_db(db3, [99] * 24, end=t3)                       # back to crit: no repeat notification
    assert monitor.tick(db3, ctx, t3, lambda t, b: None, fake_triage("explained_user")) == []


def test_open_advisory_shows_current_value_not_stale_peak(dbs):
    db, ctx = dbs
    make_db(db, [96] * 24)
    monitor.tick(db, ctx, NOW, lambda t, b: None, fake_triage("explained_user"))
    db2 = db.with_name("t2.db")
    t2 = NOW + timedelta(minutes=2)
    make_db(db2, [96] * 10 + [88] * 14, end=t2)           # dipped under the sustain bar but is not recovered
    monitor.tick(db2, ctx, t2, lambda t, b: None, fake_triage("explained_user"))
    with sqlite3.connect(ctx) as c:
        state, value = c.execute("SELECT state, value FROM advisories").fetchone()
    assert state == "open" and value == 88
