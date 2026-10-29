"""
acceptance_v6/test_k2_slow_pid.py — Tests for K2 slow PID caching and access-denied mitigation.

Ensures:
1. Slow PID read cadence: A pid whose cpu_percent read exceeds SLOW_CPU_READ_S (3ms)
   is re-read at ticks 1, 5, 9 and reused at ticks 2-4, 6-8.
2. Fast PID read cadence: A fast pid (< 3ms) is re-read every tick.
3. Pruning: If a slow pid disappears and returns with a new create_time, it is not
   treated as slow until measured again.
4. Schema & validation: The output sample on a reused tick has the identical schema
   and passes validate_sample.
5. Real Windows psutil: On the 3rd pass of collection, proc_info calls are <= 60.
6. Selftest output: selftest includes 'slow_pids_flagged' count in results and output.
"""

from __future__ import annotations

import cProfile
import pstats
import sys
from types import SimpleNamespace
import pytest

from telemetry.collectors_live import (
    SLOW_CPU_READ_S,
    SLOW_PID_EVERY_N_TICKS,
    LiveProcessCollector,
)
from tools.live_selftest import main, run_selftest


class TimedFakeProcess:
    def __init__(self, pid: int, name: str, create_time: float = 1000.0, read_delay: float = 0.0):
        self._pid = pid
        self._name = name
        self._create_time = create_time
        self._read_delay = read_delay
        self.cpu_read_count = 0
        self.current_cpu_val = 10.0
        self.clock_ref = None
        self.info = {
            "pid": pid,
            "create_time": create_time,
            "name": name,
            "memory_info": SimpleNamespace(rss=1024 * 1024),
            "io_counters": SimpleNamespace(read_bytes=100, write_bytes=100),
            "exe": "fake_path",
        }

    def cpu_percent(self):
        self.cpu_read_count += 1
        if self.clock_ref is not None and self._read_delay > 0:
            self.clock_ref[0] += self._read_delay
        return self.current_cpu_val

    def name(self):
        return self._name

    def create_time(self):
        return self._create_time

    def ppid(self):
        return 0

    def parent(self):
        return None


class FakePsutilIter:
    def __init__(self, procs_provider):
        self._procs_provider = procs_provider

    def process_iter(self, attrs=None, ad_value=None):
        procs = self._procs_provider() if callable(self._procs_provider) else self._procs_provider
        for p in procs:
            yield p

    def Process(self, pid: int):
        procs = self._procs_provider() if callable(self._procs_provider) else self._procs_provider
        for p in procs:
            if p._pid == pid:
                return p
        return TimedFakeProcess(pid, "unknown")

    def _ppid_map(self):
        procs = self._procs_provider() if callable(self._procs_provider) else self._procs_provider
        return {p._pid: 0 for p in procs}


def test_k2_slow_pid_re_read_ticks_1_5_9_and_reused_2_4_6_8(monkeypatch):
    """
    (a) Fake clock + fake processes: a pid whose cpu read is slow (read_delay 10ms > 3ms)
    is re-read at ticks 1, 5, 9 and reused at ticks 2-4, 6-8.
    """
    sim_time = [100.0]

    def fake_perf_counter():
        return sim_time[0]

    proc = TimedFakeProcess(pid=1001, name="slow_daemon.exe", create_time=1000.0, read_delay=0.010)
    proc.clock_ref = sim_time

    fake_psutil = FakePsutilIter([proc])
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    collector = LiveProcessCollector(hasher=None, perf_counter=fake_perf_counter)

    # Tick 1: Read (tick 1)
    proc.current_cpu_val = 15.0
    s1 = collector.collect()
    assert proc.cpu_read_count == 1, "Must read on tick 1"
    assert s1[0]["cpu_pct"] == 15.0

    # Ticks 2-4: Reused, cpu_percent must not be called
    for tick in range(2, 5):
        proc.current_cpu_val = float(tick * 10)
        s = collector.collect()
        assert proc.cpu_read_count == 1, f"Tick {tick} must reuse cached value without calling cpu_percent"
        assert s[0]["cpu_pct"] == 15.0, f"Tick {tick} must return reused value 15.0"

    # Tick 5: Re-read (1 + 4)
    proc.current_cpu_val = 55.0
    s5 = collector.collect()
    assert proc.cpu_read_count == 2, "Tick 5 must re-read cpu_percent"
    assert s5[0]["cpu_pct"] == 55.0

    # Ticks 6-8: Reused
    for tick in range(6, 9):
        proc.current_cpu_val = float(tick * 10)
        s = collector.collect()
        assert proc.cpu_read_count == 2, f"Tick {tick} must reuse cached value"
        assert s[0]["cpu_pct"] == 55.0, f"Tick {tick} must return reused value 55.0"

    # Tick 9: Re-read (5 + 4)
    proc.current_cpu_val = 99.0
    s9 = collector.collect()
    assert proc.cpu_read_count == 3, "Tick 9 must re-read cpu_percent"
    assert s9[0]["cpu_pct"] == 99.0


def test_k2_fast_pid_re_read_every_tick(monkeypatch):
    """
    (b) A fast pid (< 3ms) is re-read every tick.
    """
    sim_time = [100.0]

    def fake_perf_counter():
        return sim_time[0]

    proc = TimedFakeProcess(pid=1002, name="fast_app.exe", create_time=1000.0, read_delay=0.0001)
    proc.clock_ref = sim_time

    fake_psutil = FakePsutilIter([proc])
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    collector = LiveProcessCollector(hasher=None, perf_counter=fake_perf_counter)

    for tick in range(1, 6):
        proc.current_cpu_val = float(tick)
        s = collector.collect()
        assert proc.cpu_read_count == tick, f"Fast pid must be re-read on tick {tick}"
        assert s[0]["cpu_pct"] == float(tick)


def test_k2_pid_disappears_and_returns_new_create_time(monkeypatch):
    """
    (c) Pid disappears and returns with a new create_time -> not treated as slow
    until measured again.
    """
    sim_time = [100.0]

    def fake_perf_counter():
        return sim_time[0]

    proc_state = []

    def get_procs():
        return list(proc_state)

    fake_psutil = FakePsutilIter(get_procs)
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    collector = LiveProcessCollector(hasher=None, perf_counter=fake_perf_counter)

    # Tick 1: Slow process present
    p1 = TimedFakeProcess(pid=2001, name="worker.exe", create_time=1000.0, read_delay=0.010)
    p1.clock_ref = sim_time
    proc_state.append(p1)

    collector.collect()
    assert p1.cpu_read_count == 1

    # Tick 2: Process disappears
    proc_state.clear()
    s2 = collector.collect()
    assert len(s2) == 0

    # Tick 3: Process returns with new create_time
    p2 = TimedFakeProcess(pid=2001, name="worker.exe", create_time=2000.0, read_delay=0.0001)
    p2.clock_ref = sim_time
    proc_state.append(p2)

    collector.collect()
    # It must be read afresh (not reused from p1)
    assert p2.cpu_read_count == 1, "New process must be measured afresh"


def test_k2_reused_sample_schema_and_validation(monkeypatch):
    """
    (d) Output sample for a reused tick has the same schema and passes validate_sample.
    """
    sim_time = [100.0]

    def fake_perf_counter():
        return sim_time[0]

    proc = TimedFakeProcess(pid=3001, name="service.exe", create_time=1000.0, read_delay=0.010)
    proc.clock_ref = sim_time

    fake_psutil = FakePsutilIter([proc])
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    collector = LiveProcessCollector(hasher=None, perf_counter=fake_perf_counter)

    s1 = collector.collect()
    assert len(s1) == 1
    sample1 = s1[0]

    # Tick 2: Reused
    s2 = collector.collect()
    assert len(s2) == 1
    sample2 = s2[0]

    assert set(sample2.keys()) == set(sample1.keys()), "Schema keys must be identical on reused tick"
    validated = collector.validate_sample(sample2)
    assert validated is not None, "Reused sample must pass validate_sample"
    assert collector.validation_errors == 0


@pytest.mark.skipif(not sys.platform.startswith("win"), reason="Windows only test")
def test_k2_real_psutil_proc_info_bounded_on_pass_3():
    """
    (e) REAL psutil, Windows only: run 3 passes of one collector with the profiler
    on the 3rd pass and assert the ncalls of any profiled function whose name
    contains 'proc_info' is <= 60 on that pass.
    Must fail on K1 commit.
    """
    collector = LiveProcessCollector(hasher=None)
    collector.collect()
    collector.collect()

    pr = cProfile.Profile()
    pr.enable()
    s3 = collector.collect()
    pr.disable()

    assert len(s3) > 0, "Pass 3 must yield samples"

    ps = pstats.Stats(pr)
    proc_info_calls = sum(v[1] for k, v in ps.stats.items() if "proc_info" in str(k))
    assert proc_info_calls <= 60, (
        f"Expected proc_info calls <= 60 on pass 3, got {proc_info_calls}"
    )


def test_k2_selftest_prints_slow_pids_flagged(capsys, monkeypatch):
    """
    Also print slow_pids_flagged (count only) in the selftest.
    """
    sim_time = [100.0]

    def fake_perf_counter():
        return sim_time[0]

    p1 = TimedFakeProcess(pid=4001, name="slow1.exe", create_time=1000.0, read_delay=0.010)
    p1.clock_ref = sim_time
    p2 = TimedFakeProcess(pid=4002, name="slow2.exe", create_time=1000.0, read_delay=0.010)
    p2.clock_ref = sim_time
    p3 = TimedFakeProcess(pid=4003, name="fast.exe", create_time=1000.0, read_delay=0.0001)
    p3.clock_ref = sim_time

    fake_psutil = FakePsutilIter([p1, p2, p3])
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    collector = LiveProcessCollector(hasher=None, perf_counter=fake_perf_counter)
    res = run_selftest(
        process_collector=collector,
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
    )

    assert "slow_pids_flagged" in res, "run_selftest result must contain 'slow_pids_flagged'"
    assert res["slow_pids_flagged"] == 2

    rc = main(
        argv=["--local-selftest", "--no-hash"],
        process_collector=collector,
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "slow_pids_flagged: 2" in out
