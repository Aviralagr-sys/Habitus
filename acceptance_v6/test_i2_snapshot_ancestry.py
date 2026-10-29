"""
acceptance_v6/test_i2_snapshot_ancestry.py — Tests for I2 snapshot ancestry.

Ensures:
1. Parity: On a fixed fake process tree, the new ancestor_interactive values
   equal the old ones for every pid, including:
   - cycles
   - missing parents
   - pid reuse (same pid with a different create_time)
   - depth over 8
   - depth exactly 8
   - interactive ancestors (explorer.exe, cmd.exe, etc.)
   - non-interactive roots (services.exe, svchost.exe, etc.)
2. Call count: For N fake processes, the number of psutil parent/name lookups
   is O(N), counted with a fake that records calls, and asserted <= 2*N.
"""

from __future__ import annotations

import sys
from types import SimpleNamespace
import pytest

from telemetry.collectors_live import (
    INTERACTIVE_ANCESTORS,
    NON_INTERACTIVE_ROOTS,
    LiveProcessCollector,
)


class CountingFakeProcess:
    total_parent_calls = 0
    total_name_calls = 0

    @classmethod
    def reset_counts(cls):
        cls.total_parent_calls = 0
        cls.total_name_calls = 0

    def __init__(
        self,
        pid: int,
        name: str,
        ppid: int | None = None,
        create_time: float = 1000.0,
        parent_proc: CountingFakeProcess | None = None,
    ):
        self._pid = pid
        self._name = name
        self._ppid = ppid
        self._create_time = create_time
        self._parent_proc = parent_proc
        self.info = {
            "pid": pid,
            "ppid": ppid,
            "create_time": create_time,
            "name": name,
            "cpu_percent": 1.0,
            "memory_info": SimpleNamespace(rss=1024 * 1024),
            "io_counters": SimpleNamespace(read_bytes=100, write_bytes=100),
            "exe": "fake_path",
        }

    def parent(self):
        CountingFakeProcess.total_parent_calls += 1
        if self._parent_proc is not None:
            # psutil semantics: parent must be created before or at child creation time.
            # If parent create_time > child create_time, it is PID reuse and psutil returns None.
            if self._parent_proc._create_time > self._create_time:
                return None
            return self._parent_proc
        return None

    def ppid(self):
        return self._ppid

    def name(self):
        CountingFakeProcess.total_name_calls += 1
        return self._name

    def create_time(self):
        return self._create_time


class FakePsutilTree:
    def __init__(self, procs: list[CountingFakeProcess]):
        self._procs = procs

    def process_iter(self, attrs=None, ad_value=None):
        for p in self._procs:
            yield p

    def Process(self, pid: int):
        for p in self._procs:
            if p._pid == pid:
                return p
        return CountingFakeProcess(pid, "unknown")


def old_get_ancestor_interactive(proc, max_depth=8):
    """Reference implementation of the old per-level ancestor walk."""
    curr = proc
    for _ in range(max_depth):
        try:
            parent = curr.parent() if hasattr(curr, "parent") else None
            if not parent:
                break
            p_name = parent.name() if hasattr(parent, "name") else None
            if p_name:
                p_lower = p_name.lower()
                if p_lower in INTERACTIVE_ANCESTORS:
                    return True
                if p_lower in NON_INTERACTIVE_ROOTS:
                    return False
            curr = parent
        except Exception:
            break
    return None


def _build_test_tree():
    """
    Builds a diverse test process tree covering:
    - interactive parent
    - non-interactive root
    - intermediate neutral ancestors
    - cycle (A -> B -> A)
    - missing parent
    - pid reuse (parent create_time > child create_time)
    - depth exactly 8
    - depth over 8
    """
    procs = []

    # 1. Root interactive
    p1 = CountingFakeProcess(1, "explorer.exe", ppid=0, create_time=500.0)
    # 2. Root non-interactive
    p2 = CountingFakeProcess(2, "services.exe", ppid=0, create_time=500.0)
    procs.extend([p1, p2])

    # 3. Direct interactive child
    p10 = CountingFakeProcess(10, "cmd.exe", ppid=1, create_time=600.0, parent_proc=p1)
    # 4. Direct non-interactive child
    p20 = CountingFakeProcess(20, "svchost.exe", ppid=2, create_time=600.0, parent_proc=p2)
    procs.extend([p10, p20])

    # 5. Intermediate neutral ancestor reaching interactive
    p31 = CountingFakeProcess(31, "neutral_agent.exe", ppid=1, create_time=700.0, parent_proc=p1)
    p30 = CountingFakeProcess(30, "worker.exe", ppid=31, create_time=800.0, parent_proc=p31)
    procs.extend([p31, p30])

    # 6. Cycle: p40 -> p41 -> p40
    p40 = CountingFakeProcess(40, "cycle_a.exe", ppid=41, create_time=900.0)
    p41 = CountingFakeProcess(41, "cycle_b.exe", ppid=40, create_time=900.0, parent_proc=p40)
    p40._parent_proc = p41
    procs.extend([p40, p41])

    # 7. Missing parent: p50 has ppid 999 which is not in the tree
    p50 = CountingFakeProcess(50, "orphan.exe", ppid=999, create_time=950.0, parent_proc=None)
    procs.append(p50)

    # 8. PID reuse: p60 (ctime 1000) has parent ppid 70.
    # But p70 in the tree has ctime 1500 (created AFTER p60, so reused PID).
    p70_reused = CountingFakeProcess(70, "reused_explorer.exe", ppid=1, create_time=1500.0, parent_proc=p1)
    p60 = CountingFakeProcess(60, "app.exe", ppid=70, create_time=1000.0, parent_proc=p70_reused)
    procs.extend([p70_reused, p60])

    # 9. Depth exactly 8 (levels 1..7 neutral, level 8 explorer)
    curr = p1
    for i in range(7, 0, -1):
        pid = 100 + i
        node = CountingFakeProcess(pid, f"chain_{i}.exe", ppid=curr._pid, create_time=1000.0 + i, parent_proc=curr)
        procs.append(node)
        curr = node
    p_depth_8 = CountingFakeProcess(190, "leaf_depth_8.exe", ppid=curr._pid, create_time=1100.0, parent_proc=curr)
    procs.append(p_depth_8)

    # 10. Depth over 8 (levels 1..8 neutral, level 9 explorer)
    curr2 = p1
    for j in range(8, 0, -1):
        pid = 200 + j
        node2 = CountingFakeProcess(pid, f"over_{j}.exe", ppid=curr2._pid, create_time=1200.0 + j, parent_proc=curr2)
        procs.append(node2)
        curr2 = node2
    p_depth_over_8 = CountingFakeProcess(290, "leaf_over_8.exe", ppid=curr2._pid, create_time=1300.0, parent_proc=curr2)
    procs.append(p_depth_over_8)

    return procs


def test_i2_parity_on_fixed_fake_process_tree(monkeypatch):
    """
    (a) Parity: on a fixed fake process tree the new ancestor_interactive
    values equal the old ones for every pid.
    """
    procs = _build_test_tree()
    fake_psutil = FakePsutilTree(procs)

    # Compute expected reference values using old per-level walk
    expected_values = {}
    for p in procs:
        expected_values[p._pid] = old_get_ancestor_interactive(p)

    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    collector = LiveProcessCollector(hasher=None)
    samples = collector.collect()

    collected_by_pid = {s["pid"]: s for s in samples}

    for p in procs:
        pid = p._pid
        assert pid in collected_by_pid, f"Process {pid} ({p._name}) was dropped or missing"
        actual = collected_by_pid[pid]["ancestor_interactive"]
        expected = expected_values[pid]
        assert actual == expected, (
            f"Parity mismatch for pid={pid} ({p._name}): got {actual}, expected {expected}"
        )


def test_i2_psutil_parent_name_lookups_bounded_by_2n(monkeypatch):
    """
    (b) Call count: for N fake processes, the number of psutil parent/name
    lookups is O(N), counted with a fake that records calls, and asserted <= 2*N.
    """
    procs = _build_test_tree()
    N = len(procs)

    fake_psutil = FakePsutilTree(procs)
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    CountingFakeProcess.reset_counts()

    collector = LiveProcessCollector(hasher=None)
    collector.collect()

    total_lookups = CountingFakeProcess.total_parent_calls + CountingFakeProcess.total_name_calls
    assert total_lookups <= 2 * N, (
        f"psutil parent/name lookups ({total_lookups}) exceeded 2*N ({2 * N}) for N={N} processes"
    )
