"""Windowless supervisor: job detection, arguments (keep-awake is opt-in), single-instance locks, restart reasons."""
from __future__ import annotations

import json
import sys

import pytest

from telemetry import watchdog as w


def test_job_of_reads_new_and_legacy_command_lines():
    assert w.job_of(["pythonw.exe", "-m", "telemetry.watchdog", "run", "agent"]) == "agent"
    assert w.job_of(["python.exe", "-m", "telemetry.server", "--port", "8765"]) == "server"
    assert w.job_of(["python.exe", "-m", "telemetry.activity_sampler"]) == "activity_sampler"
    assert w.job_of(["pythonw.exe", r"C:\x y\tools\chronos_service.pyw", "watchdog"]) is None
    assert w.job_of(["python.exe", "-m", "uvicorn", "telemetry.server:app"]) is None
    assert w.job_of(None) is None


def test_keep_awake_is_off_unless_chosen(tmp_path):
    (tmp_path / "device_key.txt").write_text("k")
    cfg = w.load_config(tmp_path)
    assert "--keep-awake" not in w.job_args("agent", cfg, tmp_path)
    (tmp_path / "services.json").write_text("\ufeff" + json.dumps({"keep_awake": True, "device_id": "d1"}), encoding="utf-8")
    cfg = w.load_config(tmp_path)  # a PowerShell-written BOM must not break it
    args = w.job_args("agent", cfg, tmp_path)
    assert "--keep-awake" in args and args[args.index("--device-id") + 1] == "d1"
    assert "--keep-awake" not in w.job_args("activity_sampler", cfg, tmp_path)


def test_job_args_prefer_device_key_and_bind_host(tmp_path, monkeypatch):
    monkeypatch.delenv("TELEMETRY_BIND_HOST", raising=False)
    (tmp_path / "api_key.txt").write_text("a")
    cfg = w.load_config(tmp_path)
    assert str(tmp_path / "api_key.txt") in w.job_args("security_sampler", cfg, tmp_path)
    (tmp_path / "device_key.txt").write_text("d")
    assert str(tmp_path / "device_key.txt") in w.job_args("security_sampler", cfg, tmp_path)
    assert w.job_args("server", cfg, tmp_path)[:2] == ["--host", "127.0.0.1"]
    assert w.job_args("monitor", cfg, tmp_path) == []
    monkeypatch.setenv("TELEMETRY_BIND_HOST", "0.0.0.0")
    assert w.job_args("server", w.load_config(tmp_path), tmp_path)[1] == "0.0.0.0"


def test_lock_allows_one_holder(tmp_path):
    first = w.hold_lock(tmp_path / "locks" / "x.lock")
    assert first is not None
    assert w.hold_lock(tmp_path / "locks" / "x.lock") is None
    first.close()
    again = w.hold_lock(tmp_path / "locks" / "x.lock")
    assert again is not None
    again.close()


def test_run_job_exits_when_lock_is_held(tmp_path):
    held = w.hold_lock(tmp_path / "server_data" / "locks" / "agent.lock")
    assert w.run_job("agent", root=tmp_path) == w.LOCK_BUSY
    assert "already running" in (tmp_path / "server_data" / "agent.log").read_text(encoding="utf-8")
    held.close()


def test_old_utf16_log_is_moved_aside(tmp_path):
    p = tmp_path / "agent.log"
    p.write_text("old line", encoding="utf-16")
    w.open_log(p).close()
    assert (tmp_path / "agent.log.old").exists()
    assert p.read_bytes() == b""


def test_children_get_no_window_flag():
    assert w.add_no_window({})["creationflags"] & w.NO_WINDOW
    assert w.add_no_window({"creationflags": 0x200})["creationflags"] == 0x200 | w.NO_WINDOW


class FakeProc:
    def __init__(self, rc, pid=1):
        self.rc, self.pid = rc, pid

    def poll(self):
        return self.rc


def run_ticks(times_running, start_rc=0xC000013A):
    """times_running: list of (now, set_of_running_jobs). Returns (log lines, start counts)."""
    said, starts, state = [], {}, {}

    def start(job):
        starts[job] = starts.get(job, 0) + 1
        return FakeProc(start_rc, pid=100 + starts[job])

    for now, running in times_running:
        w.tick(state, running, now, start, said.append)
    return said, starts


def test_tick_starts_only_what_is_missing():
    said, starts = run_ticks([(0, {"server", "agent"})])
    assert set(starts) == {"monitor", "activity_sampler", "security_sampler"}
    assert all("no running process found" in m for m in said)


def test_tick_logs_why_and_backs_off_a_process_that_keeps_dying():
    # every start dies at once with "console closed" (0xC000013A)
    said, starts = run_ticks([(0, set()), (30, set()), (31, set()), (45, set()), (60, set())])
    exits = [m for m in said if m.startswith("server: exited")]
    assert "3221225786" in exits[0] and "console was closed" in exits[0]
    # 1st failure restarts at once, the 2nd waits 15 s: started at t=0, 30 and 60, not at 31 or 45
    assert starts["server"] == 3
    assert any(m.startswith("server") and "waiting 15s" in m for m in said)


def test_tick_treats_a_long_run_as_a_fresh_failure():
    said, starts = run_ticks([(0, set()), (1000, set())])
    assert starts["server"] == 2
    assert not any("waiting" in m for m in said)


def test_tick_does_not_double_start_a_live_child_the_scan_missed():
    state = {"server": {"proc": FakeProc(None), "t0": 0.0, "fails": 0, "wait_until": 0.0}}
    started = []
    w.tick(state, {j for j in w.JOBS if j != "server"}, 5.0, started.append, lambda m: None)
    assert started == []


def test_exit_hint_table_covers_console_close():
    assert 0xC000013A in w.EXIT_HINTS and w.LOCK_BUSY in w.EXIT_HINTS
    assert sys.version_info >= (3, 8)


def test_pipeline_lock_left_by_a_killed_run_is_cleared(tmp_path):
    from telemetry.pipeline_runner import PipelineLock, PipelineLockError

    lock = tmp_path / "pipeline.lock"
    lock.write_text("999999999:2026-10-25T18:22:30+00:00")  # no such process
    with PipelineLock(lock):
        assert lock.exists()
    assert not lock.exists()
    live = PipelineLock(lock)
    live.acquire()  # our own pid is alive, so a second taker must still be refused
    with pytest.raises(PipelineLockError):
        PipelineLock(lock).acquire(timeout=0.1)
    live.release()


def test_a_crash_loop_raises_one_alert_for_the_person():
    alerts, state, n = [], {}, [0]

    def start(job):
        n[0] += 1
        return FakeProc(1, pid=n[0])

    for now in (0, 30, 60, 100, 130, 200, 300, 400, 500):
        w.tick(state, set(), now, start, lambda m: None, alert=lambda t, b: alerts.append(t))
    server = [t for t in alerts if "server" in t]
    assert len(server) == 1 and "keeps stopping" in server[0]     # once, not on every further failure
