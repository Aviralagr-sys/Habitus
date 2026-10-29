"""
acceptance_v6/test_f2_spawn_user_active.py — Tests for spawn_user_active provenance.

Tests the conservative attribution rule for spawn_user_active:
- LiveContextCollector keeps last_sample and last_collected_mono.
- LiveProcessCollector accepts context_source and tick_interval_s (default 15).
- On first sight of (pid, create_time):
  spawn_user_active = 1 ONLY if:
  (a) not the collector's first collect pass,
  (b) process age (now - create_time) <= 2 * tick_interval_s,
  (c) context_source.last_sample has is_user_active == 1,
  (d) context sample is at most 2 * tick_interval_s old.
  Otherwise 0.
- Remember flag per (pid, create_time) and prune when process disappears.
- create_live_collector_manager wires context_source.
"""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional
from unittest.mock import MagicMock, patch
import pytest

from telemetry.collectors_live import LiveProcessCollector, LiveContextCollector
from telemetry.context_runner import create_live_collector_manager


class FakeContextSource:
    def __init__(self, sample: Optional[Dict[str, Any]] = None, mono_offset: float = 0.0):
        self.last_sample = sample
        self.last_collected_mono = time.monotonic() - mono_offset


class MockPsutilProc:
    def __init__(self, pid: int, ctime: float, name: str = "worker.exe"):
        self._pid = pid
        self._ctime = ctime
        self._name = name
        self.info = {
            "pid": pid,
            "name": name,
            "create_time": ctime,
            "cpu_percent": 1.0,
            "memory_info": {"rss": 10 * 1024 * 1024},
            "io_counters": {"read_bytes": 0, "write_bytes": 0},
            "exe": "C:\\Program Files\\app\\worker.exe",
        }

    def parent(self):
        return None


def test_f2_live_context_collector_records_last_sample_and_mono():
    """LiveContextCollector keeps last_sample and last_collected_mono on collect()."""
    ctx = LiveContextCollector(user32=object(), kernel32=object())
    with patch.object(ctx, "_resolve_win32", return_value=(None, None)):
        t_before = time.monotonic()
        sample = ctx.collect()
        t_after = time.monotonic()

    assert ctx.last_sample == sample
    assert ctx.last_collected_mono is not None
    assert t_before <= ctx.last_collected_mono <= t_after


def test_f2_first_pass_is_all_zero():
    """First collect pass on LiveProcessCollector must always yield spawn_user_active == 0."""
    ctx_source = FakeContextSource(sample={"is_user_active": 1}, mono_offset=1.0)
    proc_coll = LiveProcessCollector(
        own_pid=99999,
        context_source=ctx_source,
        tick_interval_s=15.0,
    )

    now = time.time()
    mock_p1 = MockPsutilProc(pid=1001, ctime=now - 2.0)

    with patch("psutil.process_iter", return_value=[mock_p1]):
        samples = proc_coll.collect()

    assert len(samples) == 1
    assert samples[0]["spawn_user_active"] == 0
    assert proc_coll._spawn_user_active[(1001, mock_p1._ctime)] == 0


def test_f2_new_process_with_active_context_is_one_and_stays_one():
    """A new process appearing after pass 1 with active context is 1 and stays 1."""
    ctx_source = FakeContextSource(sample={"is_user_active": 1}, mono_offset=2.0)
    proc_coll = LiveProcessCollector(
        own_pid=99999,
        context_source=ctx_source,
        tick_interval_s=15.0,
    )

    # Pass 1: empty / initial process
    p_initial = MockPsutilProc(pid=1001, ctime=time.time() - 30.0)
    with patch("psutil.process_iter", return_value=[p_initial]):
        s1 = proc_coll.collect()
    assert s1[0]["spawn_user_active"] == 0

    # Pass 2: new process created 3 seconds ago (age <= 2 * 15s) while context is active
    now2 = time.time()
    p_new = MockPsutilProc(pid=1002, ctime=now2 - 3.0)
    with patch("psutil.process_iter", return_value=[p_initial, p_new]):
        s2 = proc_coll.collect()

    s2_map = {s["pid"]: s["spawn_user_active"] for s in s2}
    assert s2_map[1001] == 0
    assert s2_map[1002] == 1
    assert proc_coll._spawn_user_active[(1002, p_new._ctime)] == 1

    # Pass 3: context becomes inactive (is_user_active = 0)
    ctx_source.last_sample = {"is_user_active": 0}
    with patch("psutil.process_iter", return_value=[p_initial, p_new]):
        s3 = proc_coll.collect()

    s3_map = {s["pid"]: s["spawn_user_active"] for s in s3}
    # Process 1002 stays 1 because it was spawned when user was active
    assert s3_map[1002] == 1


def test_f2_stale_context_gives_zero():
    """A fresh process whose active context sample is stale (> 2 * tick_interval_s) gives 0."""
    # Stale context: collected 35 seconds ago (> 2 * 15s = 30s)
    ctx_source = FakeContextSource(sample={"is_user_active": 1}, mono_offset=35.0)
    proc_coll = LiveProcessCollector(
        own_pid=99999,
        context_source=ctx_source,
        tick_interval_s=15.0,
    )

    # Pass 1
    p1 = MockPsutilProc(pid=1001, ctime=time.time() - 50.0)
    with patch("psutil.process_iter", return_value=[p1]):
        _ = proc_coll.collect()

    # Pass 2: brand new process
    p_new = MockPsutilProc(pid=1002, ctime=time.time() - 1.0)
    with patch("psutil.process_iter", return_value=[p1, p_new]):
        s2 = proc_coll.collect()

    s2_map = {s["pid"]: s["spawn_user_active"] for s in s2}
    assert s2_map[1002] == 0


def test_f2_process_created_long_before_first_sight_gives_zero():
    """A process whose age is > 2 * tick_interval_s on first sight gives 0."""
    ctx_source = FakeContextSource(sample={"is_user_active": 1}, mono_offset=1.0)
    proc_coll = LiveProcessCollector(
        own_pid=99999,
        context_source=ctx_source,
        tick_interval_s=15.0,
    )

    # Pass 1
    p1 = MockPsutilProc(pid=1001, ctime=time.time() - 50.0)
    with patch("psutil.process_iter", return_value=[p1]):
        _ = proc_coll.collect()

    # Pass 2: process created 60 seconds ago (> 2 * 15s = 30s)
    p_old = MockPsutilProc(pid=1002, ctime=time.time() - 60.0)
    with patch("psutil.process_iter", return_value=[p1, p_old]):
        s2 = proc_coll.collect()

    s2_map = {s["pid"]: s["spawn_user_active"] for s in s2}
    assert s2_map[1002] == 0


def test_f2_flag_is_pruned_when_process_disappears():
    """The spawn_user_active flag state is pruned when the process terminates."""
    ctx_source = FakeContextSource(sample={"is_user_active": 1}, mono_offset=1.0)
    proc_coll = LiveProcessCollector(
        own_pid=99999,
        context_source=ctx_source,
        tick_interval_s=15.0,
    )

    # Pass 1
    p1 = MockPsutilProc(pid=1001, ctime=time.time() - 50.0)
    with patch("psutil.process_iter", return_value=[p1]):
        _ = proc_coll.collect()

    # Pass 2: new process
    p2 = MockPsutilProc(pid=1002, ctime=time.time() - 2.0)
    with patch("psutil.process_iter", return_value=[p1, p2]):
        _ = proc_coll.collect()
    assert (1002, p2._ctime) in proc_coll._spawn_user_active

    # Pass 3: process 1002 terminates (only p1 remains)
    with patch("psutil.process_iter", return_value=[p1]):
        _ = proc_coll.collect()
    assert (1002, p2._ctime) not in proc_coll._spawn_user_active


def test_f2_no_context_source_behaves_as_before_all_zero():
    """LiveProcessCollector with no context_source defaults to all 0."""
    proc_coll = LiveProcessCollector(own_pid=99999, context_source=None)

    p1 = MockPsutilProc(pid=1001, ctime=time.time() - 2.0)
    with patch("psutil.process_iter", return_value=[p1]):
        s1 = proc_coll.collect()
    assert s1[0]["spawn_user_active"] == 0

    p2 = MockPsutilProc(pid=1002, ctime=time.time() - 1.0)
    with patch("psutil.process_iter", return_value=[p1, p2]):
        s2 = proc_coll.collect()
    for s in s2:
        assert s["spawn_user_active"] == 0


def test_f2_create_live_collector_manager_wires_context_source():
    """create_live_collector_manager must wire LiveContextCollector into LiveProcessCollector."""
    manager = create_live_collector_manager()
    assert manager.process_collector.context_source is manager.context_collector
