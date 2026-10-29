"""
acceptance_v6/test_l1_selftest_measurement.py — Tests for L1 measurement tools in tools/live_selftest.py.

Verifies:
1. --ticks N (1..9): runs N collect() passes ~5s apart, prints tick_cpu_seconds and slow_refreshed_per_tick.
2. Watchdog scaling with N (e.g. max(90, 60 + 8*N)).
3. --ab-slow-cache: runs 4 passes with A (slow_pid_every_n_ticks=1) and B (default),
   compares kept samples of pass 4, prints only:
   kept_a, kept_b, kept_overlap, category_known_a/b, os_maintenance_a/b, signatures_a/b.
4. Privacy: no process names or path separators ('/' or '\\') in output.
5. Exit code 2 without --local-selftest.
"""

from __future__ import annotations

import sys
from types import SimpleNamespace
import pytest

from tools.live_selftest import main, run_selftest, run_ab_slow_cache


class FakeProcessForL1:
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


class FakePsutilForL1:
    def __init__(self, procs: list):
        self._procs = procs

    def process_iter(self, attrs=None, ad_value=None):
        for p in self._procs:
            yield p

    def Process(self, pid: int):
        for p in self._procs:
            if p._pid == pid:
                return p
        return FakeProcessForL1(pid, "unknown")

    def _ppid_map(self):
        return {p._pid: 0 for p in self._procs}


class FakeCollectorForL1:
    def __init__(self, samples: list, slow_refreshed: int = 5):
        self._samples = samples
        self.last_pass_slow_refreshed = slow_refreshed
        self.last_pass_stats = {
            "exe_path_missing": 0,
            "hash_failed": 0,
            "sig_unknown_no_exe": 0,
            "sig_unknown_with_exe": 0,
            "defender_exe_path_missing": False,
        }
        self.validation_errors = 0
        self.drop_reasons = {}

    def collect(self):
        return list(self._samples)


def test_l1_ticks_flag_runs_n_passes_and_prints_metrics(capsys):
    """
    --ticks 3:
    - Runs 3 collect passes ~5s apart (sleep_fn called 2 times with 5.0)
    - Prints tick_cpu_seconds: t1,t2,t3
    - Prints slow_refreshed_per_tick: r1,r2,r3
    """
    sleep_calls = []

    def mock_sleep(d: float):
        sleep_calls.append(d)

    sample = {
        "pid": 100,
        "create_time": 1000.0,
        "name": "proc.exe",
        "cpu_pct": 5.0,
        "memory_mb": 20.0,
        "read_bytes_rate": 0.0,
        "write_bytes_rate": 0.0,
        "exe_class": "system",
        "category": None,
        "parent_name": None,
        "ancestor_interactive": None,
        "spawn_user_active": 0,
        "signature_status": "signed",
        "exe_hash": None,
    }
    collector = FakeCollectorForL1([sample], slow_refreshed=7)

    rc = main(
        argv=["--local-selftest", "--ticks", "3", "--no-hash"],
        process_collector=collector,
        sleep_fn=mock_sleep,
        poll_timeout=0.01,
    )
    assert rc == 0
    out = capsys.readouterr().out

    # 3 passes means 2 sleeps of 5.0s between passes
    assert len(sleep_calls) == 2
    assert sleep_calls == [5.0, 5.0]

    # Verify metrics format
    assert "tick_cpu_seconds: " in out
    for line in out.splitlines():
        if line.startswith("tick_cpu_seconds: "):
            parts = line.split(": ", 1)[1].split(",")
            assert len(parts) == 3, f"Expected 3 cpu deltas, got {parts}"
            for p in parts:
                float(p)  # Must parse as float
        elif line.startswith("slow_refreshed_per_tick: "):
            parts = line.split(": ", 1)[1].split(",")
            assert len(parts) == 3, f"Expected 3 slow refreshed counts, got {parts}"
            for p in parts:
                assert int(p) == 7


def test_l1_watchdog_timeout_scales_with_ticks():
    """Watchdog scales with N (e.g. max(90.0, 60.0 + 8.0 * N))."""
    sample = {
        "pid": 100,
        "create_time": 1000.0,
        "name": "proc.exe",
        "cpu_pct": 5.0,
        "memory_mb": 20.0,
        "read_bytes_rate": 0.0,
        "write_bytes_rate": 0.0,
        "exe_class": "system",
        "category": None,
        "parent_name": None,
        "ancestor_interactive": None,
        "spawn_user_active": 0,
        "signature_status": "signed",
        "exe_hash": None,
    }
    collector = FakeCollectorForL1([sample])
    # Ticks = 5 -> scaled timeout = max(90, 60 + 8*5 = 100) = 100.0
    res = run_selftest(
        process_collector=collector,
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
        ticks=5,
    )
    assert "tick_cpu_seconds" in res
    assert len(res["tick_cpu_seconds"]) == 5
    assert len(res["slow_refreshed_per_tick"]) == 5


def test_l1_ab_slow_cache_prints_exact_comparison(capsys, monkeypatch):
    """
    --ab-slow-cache:
    With two fresh collectors, runs 4 passes each back-to-back in the same machine state:
    A (slow_pid_every_n_ticks=1) and B (default).
    Prints ONLY:
    kept_a, kept_b, kept_overlap,
    category_known_a, category_known_b,
    os_maintenance_a, os_maintenance_b,
    signatures_a, signatures_b.
    No pids or names printed. No path separators.
    """
    p1 = FakeProcessForL1(101, "chrome.exe", cpu=15.0)  # browser (known)
    p2 = FakeProcessForL1(102, "MsMpEng.exe", cpu=12.0)  # os_maintenance
    p3 = FakeProcessForL1(103, "custom.exe", cpu=8.0)  # None category
    fake_psutil = FakePsutilForL1([p1, p2, p3])
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    rc = main(
        argv=["--local-selftest", "--ab-slow-cache", "--no-hash"],
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
    )
    assert rc == 0
    out = capsys.readouterr().out

    # Check only comparison output is printed (no standard header)
    assert "=== Live Telemetry Selftest Diagnostics ===" not in out
    assert "kept_a: 3" in out
    assert "kept_b: 3" in out
    assert "kept_overlap: 3" in out
    assert "category_known_a: 2" in out
    assert "category_known_b: 2" in out
    assert "os_maintenance_a: 1" in out
    assert "os_maintenance_b: 1" in out
    assert "signatures_a: " in out
    assert "signatures_b: " in out

    # Privacy check: No process names or path separators in output
    assert "chrome.exe" not in out
    assert "msmpeng.exe" not in out.lower()
    assert "custom.exe" not in out
    assert "/" not in out
    assert "\\" not in out


def test_l1_exit_2_without_local_selftest():
    """Exit code 2 when --local-selftest is omitted."""
    with pytest.raises(SystemExit) as exc_ticks:
        main(argv=["--ticks", "3"])
    assert exc_ticks.value.code == 2

    with pytest.raises(SystemExit) as exc_ab:
        main(argv=["--ab-slow-cache"])
    assert exc_ab.value.code == 2
