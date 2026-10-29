"""
acceptance_v6/test_h2_drop_reasons.py — Tests for H2 LiveProcessCollector drop_reasons diagnostics.

Ensures:
1. LiveProcessCollector maintains a cumulative drop_reasons dict (reason -> count).
2. Field-level drop reasons are recorded using labels only (rejected:<field>, info_empty, exception:<Class>).
   Never records process names, paths, or values.
3. Kept/dropped behavior is strictly identical to before:
   - Processes with None memory_info or None exe (when other fields are valid) are kept.
   - Processes with None name, bad cpu, or protected-process style (None create_time) are dropped with proper reasons.
   - Exceptions (AccessDenied, NoSuchProcess, ZombieProcess) are recorded as exception:<Class>.
"""

from __future__ import annotations

import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from telemetry.collectors_live import LiveProcessCollector


class FakeProc:
    def __init__(self, info=None, exc=None):
        self.info = info
        self.exc = exc

    def as_dict(self, *args, **kwargs):
        if self.exc:
            raise self.exc
        return self.info


def test_h2_drop_reasons_attribute_exists_and_accumulates():
    """LiveProcessCollector must have a cumulative drop_reasons dictionary."""
    collector = LiveProcessCollector(own_pid=999999)
    assert hasattr(collector, "drop_reasons"), "LiveProcessCollector must have attribute 'drop_reasons'"
    assert isinstance(collector.drop_reasons, dict), "drop_reasons must be a dictionary"


def test_h2_drop_reasons_field_level_and_identical_kept_dropped_set():
    """
    H2: Feed fake processes with:
    - None memory_info (kept)
    - None exe (kept)
    - None name (dropped -> rejected:name)
    - bad cpu (dropped -> rejected:cpu_pct)
    - protected-process style: create_time=None (dropped -> rejected:create_time)
    - empty info (dropped -> info_empty)
    - psutil.AccessDenied (dropped -> exception:AccessDenied)
    - psutil.NoSuchProcess (dropped -> exception:NoSuchProcess)

    Assert:
    - Kept set is identical to before (valid, None memory_info, None exe are kept).
    - Dropped processes are correctly categorized in drop_reasons.
    - No process names, paths, or values are present in drop_reasons keys.
    """
    collector = LiveProcessCollector(own_pid=999999)

    class FakePsutil:
        class NoSuchProcess(Exception): pass
        class AccessDenied(Exception): pass
        class ZombieProcess(Exception): pass

    p_valid = FakeProc({
        "pid": 100,
        "name": "proc_valid.exe",
        "create_time": 1000.0,
        "cpu_percent": 10.0,
        "memory_info": SimpleNamespace(rss=1024 * 1024 * 10),
        "io_counters": SimpleNamespace(read_bytes=100, write_bytes=200),
        "exe": "C:\\Program Files\\App\\valid.exe",
    })
    p_mem_none = FakeProc({
        "pid": 101,
        "name": "proc_mem_none.exe",
        "create_time": 1000.0,
        "cpu_percent": 5.0,
        "memory_info": None,
        "io_counters": None,
        "exe": "C:\\Program Files\\App\\mem.exe",
    })
    p_exe_none = FakeProc({
        "pid": 102,
        "name": "proc_exe_none.exe",
        "create_time": 1000.0,
        "cpu_percent": 15.0,
        "memory_info": SimpleNamespace(rss=1024 * 1024 * 20),
        "io_counters": None,
        "exe": None,
    })
    p_name_none = FakeProc({
        "pid": 103,
        "name": None,
        "create_time": 1000.0,
        "cpu_percent": 2.0,
        "memory_info": SimpleNamespace(rss=1024 * 1024),
        "io_counters": None,
        "exe": "C:\\Windows\\tool.exe",
    })
    p_bad_cpu = FakeProc({
        "pid": 104,
        "name": "proc_bad_cpu.exe",
        "create_time": 1000.0,
        "cpu_percent": -10.0,
        "memory_info": SimpleNamespace(rss=1024 * 1024),
        "io_counters": None,
        "exe": "C:\\Windows\\tool.exe",
    })
    p_protected = FakeProc({
        "pid": 105,
        "name": "proc_protected.exe",
        "create_time": None,
        "cpu_percent": None,
        "memory_info": None,
        "io_counters": None,
        "exe": None,
    })
    p_empty_info = FakeProc(info=None)
    p_access_denied = FakeProc(exc=FakePsutil.AccessDenied("Access denied"))
    p_no_such = FakeProc(exc=FakePsutil.NoSuchProcess("Process not found"))

    all_procs = [
        p_valid,
        p_mem_none,
        p_exe_none,
        p_name_none,
        p_bad_cpu,
        p_protected,
        p_empty_info,
        p_access_denied,
        p_no_such,
    ]

    FakePsutil.process_iter = staticmethod(lambda attrs=None, ad_value=None: all_procs)

    with patch.dict(sys.modules, {"psutil": FakePsutil}):
        samples = collector.collect()

    # 1. Assert kept samples are exactly p_valid, p_mem_none, p_exe_none
    kept_pids = {s["pid"] for s in samples}
    assert kept_pids == {100, 101, 102}, f"Unexpected kept PIDs: {kept_pids}"

    # 2. Assert drop_reasons keys and counts
    dr = collector.drop_reasons
    assert dr.get("rejected:name") == 1, f"Expected rejected:name=1, got: {dr}"
    assert dr.get("rejected:cpu_pct") == 1, f"Expected rejected:cpu_pct=1, got: {dr}"
    assert dr.get("rejected:create_time") == 1, f"Expected rejected:create_time=1, got: {dr}"
    assert dr.get("info_empty") == 1, f"Expected info_empty=1, got: {dr}"
    assert dr.get("exception:AccessDenied") == 1, f"Expected exception:AccessDenied=1, got: {dr}"
    assert dr.get("exception:NoSuchProcess") == 1, f"Expected exception:NoSuchProcess=1, got: {dr}"

    # 3. Assert reasons are generic labels (no paths, process names, or numeric values in keys)
    for key in dr.keys():
        assert not any(p in key for p in (".exe", "\\", "/", ":\\")), (
            f"Drop reason '{key}' contains process path or name"
        )

    # 4. Assert cumulative behavior across a second collect pass
    with patch.dict(sys.modules, {"psutil": FakePsutil}):
        _ = collector.collect()

    assert collector.drop_reasons["rejected:name"] == 2
    assert collector.drop_reasons["rejected:cpu_pct"] == 2
    assert collector.drop_reasons["info_empty"] == 2
