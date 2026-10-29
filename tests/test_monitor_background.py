"""The analytics rebuild must not block the monitor's tick loop (it used to freeze the heartbeat for minutes)."""
import threading
import time
from pathlib import Path

from telemetry import monitor


def test_refresh_runs_beside_the_loop_one_at_a_time(monkeypatch):
    gate, started = threading.Event(), threading.Event()
    calls = []

    def slow_refresh(db, proc_dir, every_s, now=None):
        calls.append(1)
        started.set()
        gate.wait(5)
        return False

    monkeypatch.setattr(monitor, "refresh_analytics", slow_refresh)
    monitor._refresh_thread["t"] = None
    t0 = time.monotonic()
    assert monitor.kick_refresh(Path("a"), Path("b"), Path("c"), 60) is True
    assert time.monotonic() - t0 < 1            # returned at once, did not wait for the rebuild
    assert started.wait(2)
    assert monitor.kick_refresh(Path("a"), Path("b"), Path("c"), 60) is False   # still running: no second one
    gate.set()
    monitor._refresh_thread["t"].join(2)
    assert calls == [1]
    assert monitor.kick_refresh(Path("a"), Path("b"), Path("c"), 60) is True    # free again
    monitor._refresh_thread["t"].join(2)


def test_refresh_failure_does_not_escape(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("pipeline blew up")

    monkeypatch.setattr(monitor, "refresh_analytics", boom)
    monitor._refresh_thread["t"] = None
    assert monitor.kick_refresh(Path("a"), Path("b"), Path("c"), 60) is True
    monitor._refresh_thread["t"].join(2)         # thread ends cleanly, nothing raised into the loop
