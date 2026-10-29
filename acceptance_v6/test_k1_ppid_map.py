"""
acceptance_v6/test_k1_ppid_map.py — Tests for K1 bulk ppid map per pass.

Ensures:
1. Parity: On the I2 process tree plus a fixture where a pid is absent from the bulk map
   (process died mid-pass), ancestor_interactive values match the reference implementation
   (returning None for the absent process, identical to a missing parent).
2. Fallback: When the bulk helper (psutil._ppid_map) is present, per-process ppid() calls
   are 0. When it is absent (AttributeError), per-process ppid() calls fall back to exactly N.
3. Real psutil on Windows: cProfile of collector.collect() shows <= 3 calls to functions
   containing "ppid_map" (O(1) instead of O(N^2)).
"""

from __future__ import annotations

import cProfile
import pstats
import sys
from types import SimpleNamespace
import pytest

from telemetry.collectors_live import (
    INTERACTIVE_ANCESTORS,
    NON_INTERACTIVE_ROOTS,
    LiveProcessCollector,
)
from acceptance_v6.test_i2_snapshot_ancestry import (
    CountingFakeProcess,
    _build_test_tree,
    old_get_ancestor_interactive,
)


class CountingPpidProcess:
    total_ppid_calls = 0

    @classmethod
    def reset(cls):
        cls.total_ppid_calls = 0

    def __init__(self, pid: int, name: str, ppid: int = 0):
        self._pid = pid
        self._name = name
        self._ppid = ppid
        self.info = {
            "pid": pid,
            "create_time": 1000.0,
            "name": name,
            "cpu_percent": 1.0,
            "memory_info": SimpleNamespace(rss=1024 * 1024),
            "io_counters": SimpleNamespace(read_bytes=100, write_bytes=100),
            "exe": "fake_path",
        }

    def ppid(self):
        CountingPpidProcess.total_ppid_calls += 1
        return self._ppid

    def name(self):
        return self._name

    def create_time(self):
        return 1000.0

    def parent(self):
        return None


class FakePsutilWithBulkMap:
    def __init__(self, procs: list, bulk_map: dict | None = None, provide_helper: bool = True):
        self._procs = procs
        self._bulk_map = bulk_map if bulk_map is not None else {p._pid: getattr(p, "_ppid", 0) for p in procs}
        self._provide_helper = provide_helper

    def process_iter(self, attrs=None, ad_value=None):
        for p in self._procs:
            yield p

    def Process(self, pid: int):
        for p in self._procs:
            if p._pid == pid:
                return p
        return CountingPpidProcess(pid, "unknown")

    def _ppid_map(self):
        if not self._provide_helper:
            raise AttributeError("module 'psutil' has no attribute '_ppid_map'")
        return dict(self._bulk_map)


def test_k1_parity_with_i2_fixtures_and_absent_bulk_pid(monkeypatch):
    """
    (a) Parity with I2 fixtures plus a fixture where a pid is absent from the bulk map
    (process died mid-pass) -> same result as old code gave for a missing parent.
    """
    procs = _build_test_tree()
    # Add a process that died mid-pass (present in process list but missing from bulk map)
    p_absent = CountingFakeProcess(500, "dying_proc.exe", ppid=1, create_time=1400.0)
    procs.append(p_absent)

    # Build bulk map with all procs except p_absent
    bulk_map = {p._pid: p._ppid for p in procs if p._pid != 500}

    fake_psutil = FakePsutilWithBulkMap(procs, bulk_map=bulk_map, provide_helper=True)
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    collector = LiveProcessCollector(hasher=None)
    samples = collector.collect()
    by_pid = {s["pid"]: s for s in samples}

    # Verify parity on original I2 processes
    for p in procs:
        if p._pid == 500:
            continue
        expected = old_get_ancestor_interactive(p)
        actual = by_pid[p._pid]["ancestor_interactive"]
        assert actual == expected, f"Mismatch for pid={p._pid} ({p._name}): actual={actual}, expected={expected}"

    # Verify p_absent got None (missing parent behavior)
    assert by_pid[500]["ancestor_interactive"] is None


def test_k1_ppid_calls_zero_with_bulk_helper_and_n_on_fallback(monkeypatch):
    """
    (b) Fake psutil where ppid() is counted:
    - ppid() calls per pass must be 0 when the bulk helper exists.
    - exactly N when it is absent (fallback).
    """
    N = 10
    procs = [CountingPpidProcess(pid=100 + i, name=f"proc_{i}.exe", ppid=1) for i in range(N)]

    # Case 1: Bulk helper exists
    CountingPpidProcess.reset()
    fake_psutil_bulk = FakePsutilWithBulkMap(procs, provide_helper=True)
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil_bulk)

    collector = LiveProcessCollector(hasher=None)
    collector.collect()
    assert CountingPpidProcess.total_ppid_calls == 0, (
        f"Expected 0 per-process ppid() calls when _ppid_map exists, got {CountingPpidProcess.total_ppid_calls}"
    )

    # Case 2: Bulk helper absent (fallback)
    CountingPpidProcess.reset()
    # Create fake without _ppid_map
    class FakePsutilNoHelper:
        def process_iter(self, attrs=None, ad_value=None):
            for p in procs:
                yield p

        def Process(self, pid: int):
            for p in procs:
                if p._pid == pid:
                    return p
            return CountingPpidProcess(pid, "unknown")

    fake_psutil_fallback = FakePsutilNoHelper()
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil_fallback)

    collector_fallback = LiveProcessCollector(hasher=None)
    collector_fallback.collect()
    assert CountingPpidProcess.total_ppid_calls == N, (
        f"Expected {N} per-process ppid() calls on fallback, got {CountingPpidProcess.total_ppid_calls}"
    )


@pytest.mark.skipif(not sys.platform.startswith("win"), reason="Windows only test")
def test_k1_real_psutil_ppid_map_calls_bounded():
    """
    (c) REAL psutil, only on Windows: run one collector.collect() under cProfile
    and assert the ncalls of any profiled function whose name contains 'ppid_map' is <= 3.
    This test must fail on base 6148adc.
    """
    collector = LiveProcessCollector(hasher=None)
    pr = cProfile.Profile()
    pr.enable()
    samples = collector.collect()
    pr.disable()

    assert len(samples) > 0, "Real collection must yield at least 1 sample"

    ps = pstats.Stats(pr)
    ppid_map_calls = sum(v[1] for k, v in ps.stats.items() if "ppid_map" in str(k))
    assert ppid_map_calls <= 3, (
        f"Expected ppid_map calls <= 3 on real psutil, got {ppid_map_calls} (O(N^2) hotspot)"
    )
