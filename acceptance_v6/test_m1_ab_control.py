"""
acceptance_v6/test_m1_ab_control.py — Tests for M1: --ab-control in tools/live_selftest.py.

Verifies:
1. --ab-control runs two fresh collectors BOTH with slow_pid_every_n_ticks=1 for 4 passes back-to-back.
2. Prints kept_a, kept_b, kept_overlap, category and signature counts as --ab-slow-cache does.
3. Privacy: no process names or path separators in output.
4. Exit code 2 without --local-selftest.
"""

from __future__ import annotations

import sys
from types import SimpleNamespace
from typing import Any, Dict, List
import pytest

from tools.live_selftest import main, run_ab_control


class FakeProcessForM1:
    def __init__(self, pid: int, name: str, cpu: float = 10.0, exe: str = "fake.exe"):
        self._pid = pid
        self._name = name
        self._cpu = cpu
        self._exe = exe
        self.info = {
            "pid": pid,
            "create_time": 1000.0,
            "name": name,
            "cpu_percent": cpu,
            "memory_info": SimpleNamespace(rss=10 * 1024 * 1024),
            "io_counters": SimpleNamespace(read_bytes=500, write_bytes=500),
            "exe": exe,
        }

    def parent(self):
        return None

    def name(self):
        return self._name

    def create_time(self):
        return 1000.0

    def cpu_percent(self):
        return self._cpu


class FakePsutilForM1:
    def __init__(self, procs: list):
        self._procs = procs

    def process_iter(self, attrs=None, ad_value=None):
        for p in self._procs:
            yield p

    def Process(self, pid: int):
        for p in self._procs:
            if p._pid == pid:
                return p
        return FakeProcessForM1(pid, "unknown")

    def _ppid_map(self):
        return {p._pid: 0 for p in self._procs}


class TrackingCollectorForM1:
    def __init__(self, samples: List[Dict[str, Any]], slow_pid_every_n_ticks: int = 1):
        self.slow_pid_every_n_ticks = slow_pid_every_n_ticks
        self._samples = samples
        self.collect_count = 0

    def collect(self):
        self.collect_count += 1
        return list(self._samples)


def test_m1_ab_control_runs_both_with_slow_pid_every_n_ticks_1(capsys, monkeypatch):
    """
    --ab-control runs two fresh collectors BOTH with slow_pid_every_n_ticks=1.
    """
    from telemetry.collectors_live import LiveProcessCollector

    created_collectors = []
    orig_init = LiveProcessCollector.__init__

    def tracking_init(self, *args, **kwargs):
        orig_init(self, *args, **kwargs)
        created_collectors.append(self)

    monkeypatch.setattr(LiveProcessCollector, "__init__", tracking_init)

    p1 = FakeProcessForM1(101, "chrome.exe", cpu=15.0)
    p2 = FakeProcessForM1(102, "MsMpEng.exe", cpu=12.0)
    fake_psutil = FakePsutilForM1([p1, p2])
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    rc = main(
        argv=["--local-selftest", "--ab-control", "--no-hash"],
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
    )
    assert rc == 0
    assert len(created_collectors) == 2, "Expected exactly 2 collectors created"
    col_a, col_b = created_collectors[0], created_collectors[1]
    assert col_a.slow_pid_every_n_ticks == 1, "Collector A must have slow_pid_every_n_ticks=1"
    assert col_b.slow_pid_every_n_ticks == 1, "Collector B must have slow_pid_every_n_ticks=1"


def test_m1_ab_control_prints_metrics_and_respects_privacy(capsys, monkeypatch):
    """
    --ab-control prints kept_a, kept_b, kept_overlap, category and signature counts.
    Ensures privacy (no names, no path separators).
    """
    p1 = FakeProcessForM1(201, "chrome.exe", cpu=15.0)
    p2 = FakeProcessForM1(202, "MsMpEng.exe", cpu=12.0)
    p3 = FakeProcessForM1(203, "custom.exe", cpu=5.0)
    fake_psutil = FakePsutilForM1([p1, p2, p3])
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    rc = main(
        argv=["--local-selftest", "--ab-control", "--no-hash"],
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
    )
    assert rc == 0
    out = capsys.readouterr().out

    # Metrics output
    assert "kept_a: 3" in out
    assert "kept_b: 3" in out
    assert "kept_overlap: 3" in out
    assert "category_known_a: 2" in out
    assert "category_known_b: 2" in out
    assert "os_maintenance_a: 1" in out
    assert "os_maintenance_b: 1" in out
    assert "signatures_a: " in out
    assert "signatures_b: " in out

    # Privacy checks
    assert "chrome.exe" not in out
    assert "msmpeng.exe" not in out.lower()
    assert "custom.exe" not in out
    assert "/" not in out
    assert "\\" not in out


def test_m1_ab_control_exit_2_without_local_selftest():
    """Exit code 2 when --local-selftest is omitted."""
    with pytest.raises(SystemExit) as exc_info:
        main(argv=["--ab-control"])
    assert exc_info.value.code == 2
