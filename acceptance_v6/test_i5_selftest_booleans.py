"""
acceptance_v6/test_i5_selftest_booleans.py — Tests for I5 selftest booleans.

Adds to the selftest output:
- os_maintenance_category_count (how many kept samples have an OS-maintenance category)
- defender_process_kept (yes/no for whether any kept process is the Defender engine,
  matched by catalog category, not by printing process names).
"""

from __future__ import annotations

import sys
from types import SimpleNamespace
from unittest.mock import patch
import pytest

from tools.live_selftest import main, run_selftest


class FakeProcess:
    def __init__(self, pid: int, name: str, exe: str = "fake.exe"):
        self._pid = pid
        self._name = name
        self.info = {
            "pid": pid,
            "create_time": 1000.0,
            "name": name,
            "cpu_percent": 10.0,
            "memory_info": SimpleNamespace(rss=20 * 1024 * 1024),
            "io_counters": SimpleNamespace(read_bytes=1000, write_bytes=500),
            "exe": exe,
        }

    def parent(self):
        return None

    def name(self):
        return self._name

    def create_time(self):
        return 1000.0


class FakePsutil:
    class NoSuchProcess(Exception): pass
    class AccessDenied(Exception): pass
    class ZombieProcess(Exception): pass

    def __init__(self, procs: list[FakeProcess]):
        self._procs = procs

    def process_iter(self, attrs=None, ad_value=None):
        for p in self._procs:
            yield p

    def Process(self, pid: int):
        for p in self._procs:
            if p._pid == pid:
                return p
        return FakeProcess(pid, "unknown")


def test_i5_selftest_defender_present(capsys, monkeypatch):
    """
    When Defender engine (MsMpEng.exe) and TiWorker.exe are present:
    os_maintenance_category_count is 2, defender_process_kept is 'yes'.
    Process names must never be printed.
    """
    p1 = FakeProcess(101, "MsMpEng.exe")
    p2 = FakeProcess(102, "TiWorker.exe")
    p3 = FakeProcess(103, "chrome.exe")
    fake_psutil = FakePsutil([p1, p2, p3])

    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    rc = main(
        argv=["--local-selftest", "--no-hash"],
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
    )
    assert rc == 0
    out = capsys.readouterr().out

    assert "os_maintenance_category_count: 2" in out
    assert "defender_process_kept: yes" in out

    # Privacy rule: process names must not be printed in selftest output
    assert "MsMpEng.exe" not in out
    assert "msmpeng.exe" not in out
    assert "TiWorker.exe" not in out
    assert "chrome.exe" not in out


def test_i5_selftest_defender_absent_other_os_maintenance_present(capsys, monkeypatch):
    """
    When TiWorker.exe is present (os_maintenance) but Defender engine is not:
    os_maintenance_category_count is 1, defender_process_kept is 'no'.
    """
    p1 = FakeProcess(102, "TiWorker.exe")
    p2 = FakeProcess(103, "chrome.exe")
    fake_psutil = FakePsutil([p1, p2])

    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    rc = main(
        argv=["--local-selftest", "--no-hash"],
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
    )
    assert rc == 0
    out = capsys.readouterr().out

    assert "os_maintenance_category_count: 1" in out
    assert "defender_process_kept: no" in out


def test_i5_selftest_no_os_maintenance(capsys, monkeypatch):
    """
    When no OS-maintenance processes are present:
    os_maintenance_category_count is 0, defender_process_kept is 'no'.
    """
    p1 = FakeProcess(103, "chrome.exe")
    fake_psutil = FakePsutil([p1])

    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    rc = main(
        argv=["--local-selftest", "--no-hash"],
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
    )
    assert rc == 0
    out = capsys.readouterr().out

    assert "os_maintenance_category_count: 0" in out
    assert "defender_process_kept: no" in out


def test_i5_run_selftest_dict_keys(monkeypatch):
    """
    Verify run_selftest dictionary contains os_maintenance_category_count and defender_process_kept.
    """
    p1 = FakeProcess(101, "MsMpEng.exe")
    fake_psutil = FakePsutil([p1])

    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    res = run_selftest(
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
        no_hash=True,
    )

    assert "os_maintenance_category_count" in res
    assert res["os_maintenance_category_count"] == 1
    assert "defender_process_kept" in res
    assert res["defender_process_kept"] == "yes"
