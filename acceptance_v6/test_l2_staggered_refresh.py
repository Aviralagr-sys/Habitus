"""
acceptance_v6/test_l2_staggered_refresh.py — Tests for L2 staggered refresh of slow PIDs.

Ensures:
(a) With 160 slow pids and n=4, each tick refreshes 40 +/- 1 of them (not 0 and 160).
(b) Every slow pid is refreshed exactly once in any window of n consecutive ticks.
(c) A pid's refresh ticks are periodic with period n.
(d) A pid that stops being slow (fast read) leaves the slow set and is read every tick afterwards.
(e) REAL psutil, Windows only: 6 passes, profile passes 4, 5, 6 separately; ncalls of functions
    containing 'proc_info' differ by at most 2x between the max and min of those three passes.
"""

from __future__ import annotations

import cProfile
import pstats
import sys
from types import SimpleNamespace
from typing import Any, Dict, List
import pytest

from telemetry.collectors_live import LiveProcessCollector


class TimedSlowFastProcess:
    def __init__(self, pid: int, read_delay: float = 0.010, clock_ref: list | None = None):
        self._pid = pid
        self.read_delay = read_delay
        self.read_count = 0
        self.clock_ref = clock_ref
        self.info = {
            "pid": pid,
            "create_time": 1000.0,
            "name": f"proc_{pid}.exe",
            "memory_info": SimpleNamespace(rss=10 * 1024 * 1024),
            "io_counters": SimpleNamespace(read_bytes=100, write_bytes=100),
            "exe": f"C:\\bin\\proc_{pid}.exe",
        }

    def cpu_percent(self):
        self.read_count += 1
        if self.clock_ref is not None and self.read_delay > 0:
            self.clock_ref[0] += self.read_delay
        return 1.0

    def name(self):
        return f"proc_{self._pid}.exe"

    def create_time(self):
        return 1000.0

    def parent(self):
        return None


class FakePsutilForL2:
    def __init__(self, procs: List[TimedSlowFastProcess]):
        self._procs = procs

    def process_iter(self, attrs=None, ad_value=None):
        for p in self._procs:
            yield p

    def Process(self, pid: int):
        for p in self._procs:
            if p._pid == pid:
                return p
        return TimedSlowFastProcess(pid)

    def _ppid_map(self):
        return {p._pid: 0 for p in self._procs}


def test_l2_staggered_refresh_spread_and_periodic(monkeypatch):
    """
    (a) with 160 slow pids and n=4, each tick refreshes 40 +/- 1 of them (not 0 and 160);
    (b) every slow pid is refreshed exactly once in any window of n consecutive ticks;
    (c) a pid's refresh ticks are periodic with period n.
    """
    clock_ref = [100.0]
    procs = [TimedSlowFastProcess(1000 + i, read_delay=0.010, clock_ref=clock_ref) for i in range(160)]
    fake_psutil = FakePsutilForL2(procs)

    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    collector = LiveProcessCollector(
        slow_pid_every_n_ticks=4,
        slow_cpu_read_s=0.003,
        perf_counter=lambda: clock_ref[0],
    )

    # Pass 1: Initial pass, all 160 are measured and marked slow
    collector.collect()
    assert collector.slow_pids_count == 160

    # Reset read counts to measure refresh per tick
    for p in procs:
        p.read_count = 0

    # Ticks 2..9 (8 ticks = 2 full cycles of n=4)
    refreshes_per_tick = []
    pid_refresh_ticks: Dict[int, List[int]] = {p._pid: [] for p in procs}

    for tick in range(2, 10):
        # Record read_count before collect
        counts_before = {p._pid: p.read_count for p in procs}
        collector.collect()
        refreshed_this_tick = 0
        for p in procs:
            if p.read_count > counts_before[p._pid]:
                refreshed_this_tick += 1
                pid_refresh_ticks[p._pid].append(tick)
        refreshes_per_tick.append(refreshed_this_tick)

    # (a) Each tick refreshes 40 +/- 1 of them (not 0 and 160)
    for idx, count in enumerate(refreshes_per_tick):
        tick_num = idx + 2
        assert 39 <= count <= 41, (
            f"Tick {tick_num} refreshed {count} slow PIDs; expected 40 +/- 1 (staggered), got {refreshes_per_tick}"
        )

    # (b) Every slow pid is refreshed exactly once in any window of n=4 consecutive ticks
    # Check window [2..5] and window [6..9]
    for w_start in [2, 6]:
        for pid in pid_refresh_ticks:
            in_window = [t for t in pid_refresh_ticks[pid] if w_start <= t < w_start + 4]
            assert len(in_window) == 1, (
                f"PID {pid} refreshed {len(in_window)} times in window [{w_start}..{w_start+3}], expected exactly 1"
            )

    # (c) A pid's refresh ticks are periodic with period n=4
    for pid, ticks in pid_refresh_ticks.items():
        assert len(ticks) == 2, f"PID {pid} had {len(ticks)} refresh ticks: {ticks}"
        assert ticks[1] - ticks[0] == 4, f"PID {pid} period is {ticks[1] - ticks[0]}, expected 4"


def test_l2_pid_stops_being_slow(monkeypatch):
    """
    (d) A pid that stops being slow (fast read) leaves the slow set and is read every tick afterwards.
    """
    clock_ref = [100.0]
    proc = TimedSlowFastProcess(2001, read_delay=0.010, clock_ref=clock_ref)
    fake_psutil = FakePsutilForL2([proc])

    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    collector = LiveProcessCollector(
        slow_pid_every_n_ticks=4,
        slow_cpu_read_s=0.003,
        perf_counter=lambda: clock_ref[0],
    )

    # Pass 1: Measured slow (>3ms)
    collector.collect()
    assert collector.slow_pids_count == 1
    assert proc.read_count == 1

    # Change read_delay to fast (<3ms)
    proc.read_delay = 0.0005

    # Run up to 4 more passes until refreshed
    refreshed = False
    for _ in range(4):
        c_before = proc.read_count
        collector.collect()
        if proc.read_count > c_before:
            refreshed = True
            break
    assert refreshed, "Process should have refreshed within 4 ticks"

    # Now it should have left the slow set
    assert collector.slow_pids_count == 0, "Fast process must leave _slow_procs"

    # In every subsequent tick, it should be read
    for _ in range(3):
        c_before = proc.read_count
        collector.collect()
        assert proc.read_count == c_before + 1, "Non-slow process must be read every tick"


@pytest.mark.skipif(not sys.platform.startswith("win"), reason="Windows only")
def test_l2_real_psutil_proc_info_flat_no_spike():
    """
    (e) REAL psutil, Windows only:
    Collect 6 passes, profile passes 4, 5, 6 separately with cProfile.
    Assert ncalls of functions containing 'proc_info' differ by at most 2x
    between the max and the min of those three passes (flat, no spike).
    """
    collector = LiveProcessCollector(slow_pid_every_n_ticks=4)

    # Warm-up passes 1, 2, 3
    for _ in range(3):
        collector.collect()

    proc_info_calls = []
    for _ in range(3):  # Passes 4, 5, 6
        pr = cProfile.Profile()
        pr.enable()
        collector.collect()
        pr.disable()

        st = pstats.Stats(pr)
        total_calls = 0
        for func_tuple, stat_val in st.stats.items():
            func_name = func_tuple[2]
            if "proc_info" in func_name:
                total_calls += stat_val[0]
        proc_info_calls.append(total_calls)

    max_c = max(proc_info_calls)
    min_c = min(proc_info_calls)

    # Staggered refresh: max and min differ by at most 2x
    # If base had a spike (e.g. 0, ~338, 0), ratio would be huge and this fails
    ratio = max_c / max(1, min_c)
    assert ratio <= 2.0, (
        f"Calls to proc_info across passes 4, 5, 6 spiked: {proc_info_calls} (ratio {ratio:.2f} > 2.0x)"
    )
