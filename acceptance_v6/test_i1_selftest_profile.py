"""
acceptance_v6/test_i1_selftest_profile.py — Tests for I1 profiling in live_selftest.py.

Ensures:
1. --profile flag requires --local-selftest (exits code 2 if missing).
2. live_selftest with --profile wraps pass 1 in cProfile.
3. Top 15 entries by cumulative time are printed as 'module:function ncalls cumtime'.
4. Prints function names only, never file paths or process names (contains no path separators).
5. Wraps psutil functions the collector uses with counters and prints counts per pass.
"""

from __future__ import annotations

import io
import re
import sys
from types import SimpleNamespace
from unittest.mock import patch
import pytest

from tools.live_selftest import main


class FakeProcess:
    def __init__(self, pid: int, name: str, ppid: int | None = None, parent_proc=None):
        self._pid = pid
        self._name = name
        self._ppid = ppid
        self._parent_proc = parent_proc
        self.info = {
            "pid": pid,
            "create_time": 1000.0,
            "name": name,
            "cpu_percent": 1.5,
            "memory_info": SimpleNamespace(rss=10 * 1024 * 1024),
            "io_counters": SimpleNamespace(read_bytes=1000, write_bytes=500),
            "exe": "fake_exe",
        }

    def parent(self):
        return self._parent_proc

    def name(self):
        return self._name

    def create_time(self):
        return 1000.0


class FakePsutil:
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


def test_i1_profile_refuses_without_local_selftest():
    """--profile still requires --local-selftest and exits with code 2 if omitted."""
    with pytest.raises(SystemExit) as excinfo:
        main(argv=["--profile"])
    assert excinfo.value.code == 2


def test_i1_profile_output_headings_counts_and_no_path_separators(capsys, monkeypatch):
    """
    With a fake psutil, --profile output has expected headings,
    prints module:function ncalls cumtime without path separators,
    and prints psutil call counts per pass.
    """
    parent = FakeProcess(1, "system.exe")
    child = FakeProcess(10, "worker.exe", ppid=1, parent_proc=parent)
    fake_psutil = FakePsutil([child, parent])

    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    # Run main with --local-selftest and --profile
    rc = main(
        argv=["--local-selftest", "--profile", "--no-hash"],
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
    )
    assert rc == 0
    out = capsys.readouterr().out

    # 1. Expected headings
    assert "profile_top_15:" in out, "Must print profile_top_15: heading"
    assert "module:function ncalls cumtime" in out, "Must print column header 'module:function ncalls cumtime'"
    assert "psutil_calls:" in out, "Must print psutil_calls: heading"

    # 2. Extract profile lines
    profile_section = out.split("profile_top_15:")[1].split("psutil_calls:")[0]
    profile_lines = [
        line.strip()
        for line in profile_section.splitlines()
        if line.strip() and not line.strip().startswith("module:function")
    ]
    assert len(profile_lines) <= 15, f"Top entries must be at most 15, got {len(profile_lines)}"
    assert len(profile_lines) > 0, "Expected at least 1 profile entry"

    for pl in profile_lines:
        # Must match 'module:function ncalls cumtime'
        # e.g. collectors_live:collect 1 0.0012s
        assert "/" not in pl, f"Profile line must not contain forward slash: {pl}"
        assert "\\" not in pl, f"Profile line must not contain backslash: {pl}"
        # No process names leaked in function names
        assert "worker.exe" not in pl, f"Process name leaked in profile line: {pl}"
        assert "system.exe" not in pl, f"Process name leaked in profile line: {pl}"
        # Matches format: <mod>:<func> <ncalls> <cumtime>
        parts = pl.split()
        assert len(parts) >= 3, f"Profile line must have at least 3 parts (name ncalls cumtime): {pl}"
        assert ":" in parts[0], f"Profile entry must be module:function: {parts[0]}"

    # 3. Check psutil_calls
    psutil_section = out.split("psutil_calls:")[1].split("\n\n")[0]
    assert "process_iter:" in psutil_section, "Must count process_iter calls"
    assert "parent:" in psutil_section, "Must count parent calls"
    assert "name:" in psutil_section, "Must count name calls"
