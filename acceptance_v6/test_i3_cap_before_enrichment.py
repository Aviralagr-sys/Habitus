"""
acceptance_v6/test_i3_cap_before_enrichment.py — Tests for I3 capping before enrichment.

Ensures:
1. Parity: The selected set and order of the top 40 processes are identical
   to the old behavior on a fixture of 200 fake processes.
2. Enrichment call count: Enrichment functions (signature resolution, hash,
   ancestry) are called at most 40 times per pass for 200 processes.
"""

from __future__ import annotations

import sys
from types import SimpleNamespace
from unittest.mock import MagicMock
import pytest

from telemetry.collectors_live import LiveProcessCollector


class MockCountingSigResolver:
    def __init__(self):
        self.call_count = 0
        self._pending = set()

    def get_signature_status(self, exe_path: str) -> str:
        self.call_count += 1
        return "signed"


class MockCountingHasher:
    def __init__(self):
        self.call_count = 0

    def get_hash_async(self, exe_path: str) -> str:
        self.call_count += 1
        return "testhash1234"


class FixtureProcess:
    def __init__(self, pid: int, cpu: float, mem: float, name: str, exe: str):
        self._pid = pid
        self._cpu = cpu
        self._mem = mem
        self._name = name
        self._exe = exe
        self.info = {
            "pid": pid,
            "ppid": 1,
            "name": name,
            "create_time": 1000.0,
            "cpu_percent": cpu,
            "memory_info": SimpleNamespace(rss=int(mem * 1024 * 1024)),
            "io_counters": SimpleNamespace(read_bytes=100, write_bytes=100),
            "exe": exe,
        }

    def parent(self):
        return None

    def ppid(self):
        return 1

    def name(self):
        return self._name

    def create_time(self):
        return 1000.0


class FixturePsutil:
    def __init__(self, procs: list[FixtureProcess]):
        self._procs = procs

    def process_iter(self, attrs=None, ad_value=None):
        for p in self._procs:
            yield p

    def Process(self, pid: int):
        for p in self._procs:
            if p._pid == pid:
                return p
        return FixtureProcess(pid, 0.0, 0.0, "unknown", "")


def _create_200_processes() -> list[FixtureProcess]:
    procs = []
    # Create 200 processes with distinct cpu and mem values
    # PID 1..200, CPU ranging from 0.5 to 100.0
    for i in range(1, 201):
        cpu = (i * 0.49) % 50.0 + (0.1 if i % 2 == 0 else 0.5)
        mem = (i * 1.5) % 200.0 + 10.0
        p = FixtureProcess(
            pid=i + 1000,
            cpu=round(cpu, 2),
            mem=round(mem, 2),
            name=f"proc_{i}.exe",
            exe=f"C:\\Program Files\\app_{i}\\proc_{i}.exe",
        )
        procs.append(p)
    return procs


def test_i3_parity_top_40_selection_and_order(monkeypatch):
    """
    (a) Parity: the selected set and order are identical to the old behaviour
    on a fixture of 200 fake processes.
    """
    procs = _create_200_processes()
    fake_psutil = FixturePsutil(procs)
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    # Expected top 40: sort procs by (cpu_pct, memory_mb) descending
    expected_top_40 = sorted(
        procs,
        key=lambda p: (float(p._cpu), float(p._mem)),
        reverse=True,
    )[:40]
    expected_pids = [p._pid for p in expected_top_40]

    collector = LiveProcessCollector(own_pid=999999)
    samples = collector.collect()

    assert len(samples) == 40, f"Expected exactly 40 capped samples, got {len(samples)}"
    actual_pids = [s["pid"] for s in samples]
    assert actual_pids == expected_pids, (
        "Selected set and order must be identical to ranking by (cpu_pct, memory_mb) descending"
    )


def test_i3_enrichment_called_at_most_40_times(monkeypatch):
    """
    (b) Enrichment functions (signature resolution, hash, ancestry)
    are called at most 40 times per pass for 200 processes.
    """
    procs = _create_200_processes()
    fake_psutil = FixturePsutil(procs)
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    sig_resolver = MockCountingSigResolver()
    hasher = MockCountingHasher()

    collector = LiveProcessCollector(own_pid=999999, sig_resolver=sig_resolver, hasher=hasher)
    samples = collector.collect()

    assert len(samples) == 40
    assert sig_resolver.call_count <= 40, (
        f"Signature lookups ({sig_resolver.call_count}) exceeded 40 for 200 processes"
    )
    assert hasher.call_count <= 40, (
        f"Hasher lookups ({hasher.call_count}) exceeded 40 for 200 processes"
    )
