"""
Acceptance tests for I4: psutil oneshot context.
Wrap per-process attribute reads in `with proc.oneshot():`.
A fake Process records that all attribute reads happen inside one oneshot context.
"""
import sys
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

from telemetry.collectors_live import LiveProcessCollector


class TrackingFakeProcess:
    def __init__(self, pid, name, ctime=100.0, ppid=None, has_info=True):
        self._pid = pid
        self._name = name
        self._ctime = ctime
        self._ppid = ppid
        self._has_info = has_info
        self.in_oneshot = False
        self.oneshot_count = 0
        self.reads_inside_oneshot = []
        self.reads_outside_oneshot = []
        self._attrs_dict = {
            "pid": pid,
            "name": name,
            "create_time": ctime,
            "ppid": ppid,
            "cpu_percent": 12.5,
            "memory_info": SimpleNamespace(rss=1024 * 1024 * 40),
            "io_counters": SimpleNamespace(read_bytes=1000, write_bytes=2000),
            "exe": "C:\\Windows\\System32\\test.exe",
        }

    def _record_read(self, attr_name):
        if self.in_oneshot:
            self.reads_inside_oneshot.append(attr_name)
        else:
            self.reads_outside_oneshot.append(attr_name)

    @contextmanager
    def oneshot(self):
        self.oneshot_count += 1
        self.in_oneshot = True
        try:
            yield
        finally:
            self.in_oneshot = False

    @property
    def info(self):
        self._record_read("info")
        if self._has_info:
            return self._attrs_dict
        return None

    def as_dict(self, attrs=None):
        self._record_read("as_dict")
        return self._attrs_dict

    def name(self):
        self._record_read("name")
        return self._name

    def create_time(self):
        self._record_read("create_time")
        return self._ctime

    def ppid(self):
        self._record_read("ppid")
        return self._ppid


class FakePsutil:
    class NoSuchProcess(Exception): pass
    class AccessDenied(Exception): pass
    class ZombieProcess(Exception): pass

    def __init__(self, procs):
        self._procs = procs

    def process_iter(self, attrs=None, ad_value=None):
        return self._procs


def test_i4_attribute_reads_inside_oneshot_context():
    """
    Test that a fake Process records that all attribute reads happen inside one oneshot context.
    """
    p1 = TrackingFakeProcess(pid=101, name="proc1.exe", ctime=100.0, ppid=1, has_info=True)
    p2 = TrackingFakeProcess(pid=102, name="proc2.exe", ctime=100.0, ppid=1, has_info=False)

    fake_psutil = FakePsutil([p1, p2])
    collector = LiveProcessCollector(own_pid=999999)

    with patch.dict(sys.modules, {"psutil": fake_psutil}):
        samples = collector.collect()

    assert len(samples) == 2

    for p in (p1, p2):
        assert p.oneshot_count == 1, f"Process {p._pid} oneshot was called {p.oneshot_count} times, expected exactly 1"
        assert not p.in_oneshot, f"Process {p._pid} oneshot context was not exited"
        assert len(p.reads_outside_oneshot) == 0, (
            f"Process {p._pid} had attribute reads outside oneshot: {p.reads_outside_oneshot}"
        )
        assert len(p.reads_inside_oneshot) > 0, (
            f"Process {p._pid} had no attribute reads inside oneshot"
        )


def test_i4_multiple_processes_each_in_own_oneshot():
    """
    Test that across multiple processes, each has exactly one oneshot context and no outside reads.
    """
    procs = [
        TrackingFakeProcess(pid=i, name=f"proc_{i}.exe", ctime=100.0 + i, ppid=1)
        for i in range(200, 210)
    ]

    fake_psutil = FakePsutil(procs)
    collector = LiveProcessCollector(own_pid=999999)

    with patch.dict(sys.modules, {"psutil": fake_psutil}):
        samples = collector.collect()

    assert len(samples) == 10

    for p in procs:
        assert p.oneshot_count == 1
        assert not p.in_oneshot
        assert len(p.reads_outside_oneshot) == 0
        assert len(p.reads_inside_oneshot) > 0
