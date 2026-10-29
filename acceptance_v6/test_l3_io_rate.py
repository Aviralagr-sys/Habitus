"""
acceptance_v6/test_l3_io_rate.py — Tests for I/O rate correctness for cached pids.

Required behaviour:
- read_bytes_rate / write_bytes_rate for a slow pid must equal
  delta_counter / (time between the two real reads) at refresh.
- On reused ticks, must carry forward the last computed rate (not 0, not inflated).
- Fake clock, fake process with constant true I/O of 1000 B/s, slow pid, n=4, tick_interval 15s:
  the rate in every emitted sample across 12 ticks is within 5% of 1000 once the second real read has happened.
- A test with a non-slow pid giving the same (within 5% of 1000 once second real read has happened).
"""

from __future__ import annotations

import sys
from types import SimpleNamespace
import pytest

from telemetry.collectors_live import LiveProcessCollector


class DynamicIOProcess:
    def __init__(self, pid: int, name: str, read_delay: float = 0.0, create_time: float = 500.0, io_rate_bps: float = 1000.0):
        self.pid = pid
        self._name = name
        self.read_delay = read_delay
        self.create_time_val = create_time
        self.io_rate_bps = io_rate_bps
        self.clock_ref = None
        self.cpu_reads = 0

    def cpu_percent(self, interval=None):
        self.cpu_reads += 1
        if self.clock_ref is not None and self.read_delay > 0:
            self.clock_ref[0] += self.read_delay
        return 2.5

    def as_dict(self, attrs=None, ad_value=None):
        t = self.clock_ref[0] if self.clock_ref is not None else 0.0
        bytes_val = int(self.io_rate_bps * t)
        return {
            "pid": self.pid,
            "create_time": self.create_time_val,
            "name": self._name,
            "memory_info": SimpleNamespace(rss=1024 * 1024),
            "io_counters": SimpleNamespace(read_bytes=bytes_val, write_bytes=bytes_val),
            "exe": "C:\\Windows\\System32\\mock_io.exe",
            "cmdline": ["mock_io.exe"],
            "username": "SYSTEM",
        }

    def name(self):
        return self._name

    def create_time(self):
        return self.create_time_val

    def ppid(self):
        return 0


class FakePsutilIter:
    def __init__(self, procs):
        self.procs = procs

    def process_iter(self, attrs=None, ad_value=None):
        for p in self.procs:
            yield p

    def Process(self, pid: int):
        for p in self.procs:
            if p.pid == pid:
                return p
        raise KeyError(pid)


def test_l3_slow_pid_io_rate_constant_and_carried_forward(monkeypatch):
    """
    Fake clock, fake process with constant true I/O of 1000 B/s, slow pid, n=4, tick_interval 15s:
    the rate in every emitted sample across 12 ticks is within 5% of 1000 once the second
    real read has happened.
    """
    sim_time = [1000.0]

    def fake_perf_counter():
        return sim_time[0]

    # Slow pid with read_delay 10ms > 3ms threshold
    proc = DynamicIOProcess(pid=4001, name="slow_worker.exe", read_delay=0.010, io_rate_bps=1000.0)
    proc.clock_ref = sim_time

    fake_psutil = FakePsutilIter([proc])
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    collector = LiveProcessCollector(
        hasher=None,
        perf_counter=fake_perf_counter,
        tick_interval_s=15.0,
        slow_pid_every_n_ticks=4,
    )

    rates_per_tick = []
    # Collect 12 ticks, advancing clock by 15s each tick
    for tick in range(1, 13):
        samples = collector.collect()
        assert len(samples) == 1, f"Expected 1 sample at tick {tick}"
        s = samples[0]
        rates_per_tick.append((tick, s["read_bytes_rate"], s["write_bytes_rate"]))
        sim_time[0] += 15.0

    # With n=4 and phase 3 (first PID), real reads occur at tick 1 and tick 5.
    # Second real read happens at tick 5.
    # From tick 5 through tick 12, every emitted sample must have rate within 5% of 1000.
    for tick, r_rate, w_rate in rates_per_tick:
        if tick >= 5:
            assert 950.0 <= r_rate <= 1050.0, (
                f"Tick {tick} read_bytes_rate {r_rate} not within 5% of 1000.0 (all rates: {rates_per_tick})"
            )
            assert 950.0 <= w_rate <= 1050.0, (
                f"Tick {tick} write_bytes_rate {w_rate} not within 5% of 1000.0 (all rates: {rates_per_tick})"
            )


def test_l3_non_slow_pid_io_rate_constant(monkeypatch):
    """
    Test with a non-slow pid giving the same: constant true I/O of 1000 B/s,
    rate in every emitted sample is within 5% of 1000 once second real read has happened.
    """
    sim_time = [1000.0]

    def fake_perf_counter():
        return sim_time[0]

    # Non-slow pid with read_delay 0.0ms < 3ms threshold
    proc = DynamicIOProcess(pid=4002, name="fast_worker.exe", read_delay=0.0, io_rate_bps=1000.0)
    proc.clock_ref = sim_time

    fake_psutil = FakePsutilIter([proc])
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    collector = LiveProcessCollector(
        hasher=None,
        perf_counter=fake_perf_counter,
        tick_interval_s=15.0,
        slow_pid_every_n_ticks=4,
    )

    rates_per_tick = []
    for tick in range(1, 13):
        samples = collector.collect()
        assert len(samples) == 1, f"Expected 1 sample at tick {tick}"
        s = samples[0]
        rates_per_tick.append((tick, s["read_bytes_rate"], s["write_bytes_rate"]))
        sim_time[0] += 15.0

    # For non-slow process, second real read is at tick 2.
    # From tick 2 through tick 12, every sample must be within 5% of 1000.
    for tick, r_rate, w_rate in rates_per_tick:
        if tick >= 2:
            assert 950.0 <= r_rate <= 1050.0, (
                f"Tick {tick} read_bytes_rate {r_rate} not within 5% of 1000.0 (all rates: {rates_per_tick})"
            )
            assert 950.0 <= w_rate <= 1050.0, (
                f"Tick {tick} write_bytes_rate {w_rate} not within 5% of 1000.0 (all rates: {rates_per_tick})"
            )
