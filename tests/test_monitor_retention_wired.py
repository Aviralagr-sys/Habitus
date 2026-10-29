"""The monitor loop must actually purge old samples (the purge function alone is not enough)."""
import sqlite3
import sys
import types

from telemetry import monitor, retention


def test_main_loop_runs_purge_and_user_refresh(tmp_path, monkeypatch):
    calls = {}
    monkeypatch.setattr(monitor, "tick", lambda *a, **k: [])
    monkeypatch.setattr(monitor, "kick_refresh", lambda *a, **k: calls.setdefault("refresh", True))
    monkeypatch.setattr(monitor, "kick_users", lambda *a, **k: calls.setdefault("users", a))
    monkeypatch.setattr(retention, "maybe_purge", lambda db, keep, *a, **k: calls.setdefault("purge", (str(db), keep)))
    monkeypatch.setattr(monitor.time, "sleep", lambda s: (_ for _ in ()).throw(KeyboardInterrupt))
    try:
        monitor.main(["--db", str(tmp_path / "t.db"), "--context-db", str(tmp_path / "c.db"), "--users-dir", str(tmp_path / "u"),
                      "--keep-days", "30", "--no-toast"])
    except KeyboardInterrupt:
        pass
    assert calls["purge"][1] == 30.0 and "users" in calls and "refresh" in calls


def test_user_folder_samples_are_purged(tmp_path):
    from telemetry.server import init_db
    d = tmp_path / "u" / "abc"
    d.mkdir(parents=True)
    init_db(d / "telemetry.db")
    with sqlite3.connect(d / "telemetry.db") as c:
        c.execute("INSERT INTO devices(device_id,info,first_seen,last_seen) VALUES('x','{}','2020','2020')") if False else None
        cols = [r[1] for r in c.execute("PRAGMA table_info(samples)")]
        vals = {"device_id": "x", "ts": "2020-01-01T00:00:00+00:00", "metrics": "{}", "interval_s": None}
        use = [k for k in cols if k in vals]
        c.execute(f"INSERT INTO samples({','.join(use)}) VALUES({','.join('?' * len(use))})", [vals[k] for k in use])
    monitor._users_thread["purged"].clear()
    monitor._refresh_users(tmp_path / "u", 0, 30)
    assert sqlite3.connect(d / "telemetry.db").execute("SELECT COUNT(*) FROM samples").fetchone()[0] == 0
