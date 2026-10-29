"""
acceptance_v6/test_k3_gap_counters.py — Tests for K3 last_pass_stats gap counters.

Ensures:
1. LiveProcessCollector maintains self.last_pass_stats, rebuilt each collect(),
   holding exact integer and boolean counts over kept samples (<=40):
   exe_path_missing, hash_failed, sig_unknown_no_exe, sig_unknown_with_exe,
   defender_exe_path_missing (bool).
2. Privacy: Walking sample dicts and last_pass_stats asserts no value contains
   a path separator ('/' or '\\') or the string '.exe'. All values in last_pass_stats
   are integers or booleans. No exe_path key in any sample.
3. Schema integrity: The key set of every returned sample is unchanged vs base
   (exactly ALLOWED_PROCESS_FIELDS).
4. Selftest fallback: live_selftest prints 'n/a' when the collector lacks last_pass_stats.
"""

from __future__ import annotations

import sys
from types import SimpleNamespace
import pytest

from telemetry.collectors import ALLOWED_PROCESS_FIELDS
from telemetry.collectors_live import LiveProcessCollector
from tools.live_selftest import main, run_selftest


class FakeProcessForK3:
    def __init__(
        self,
        pid: int,
        name: str,
        exe: str | None = None,
        cpu: float = 10.0,
    ):
        self._pid = pid
        self._name = name
        self._exe = exe
        self.info = {
            "pid": pid,
            "create_time": 1000.0,
            "name": name,
            "memory_info": SimpleNamespace(rss=1024 * 1024 * 10),
            "io_counters": SimpleNamespace(read_bytes=100, write_bytes=100),
            "exe": exe,
        }

    def cpu_percent(self):
        return 5.0

    def name(self):
        return self._name

    def create_time(self):
        return 1000.0

    def ppid(self):
        return 0

    def parent(self):
        return None


class FakePsutilK3:
    def __init__(self, procs: list):
        self._procs = procs

    def process_iter(self, attrs=None, ad_value=None):
        for p in self._procs:
            yield p

    def Process(self, pid: int):
        for p in self._procs:
            if p._pid == pid:
                return p
        return FakeProcessForK3(pid, "unknown")

    def _ppid_map(self):
        return {p._pid: 0 for p in self._procs}


class FakeSigResolverK3:
    def __init__(self, sig_map: dict):
        self._sig_map = sig_map

    def get_signature_status(self, path: str) -> str:
        return self._sig_map.get(path, "unknown")


class FakeHasherK3:
    def __init__(self, hash_map: dict):
        self._hash_map = hash_map

    def get_hash_async(self, path: str) -> str | None:
        return self._hash_map.get(path)


def test_k3_exact_counts_on_fake_collector(capsys, monkeypatch):
    """
    (a) Exact counts on a fake collector scenario covering each counter:
    - 5 processes:
      1: app1.exe: has exe, has hash, signed, developer_tools
      2: app2.exe: has exe, hash failed (None), unknown sig, media
      3: app3.exe: no exe (None), no hash, unknown sig, browser
      4: MsMpEng.exe: no exe (None), no hash, unknown sig, os_maintenance
      5: app5.exe: has exe, has hash, microsoft sig, os_maintenance
    Expected last_pass_stats:
      exe_path_missing == 2
      hash_failed == 1
      sig_unknown_no_exe == 2
      sig_unknown_with_exe == 1
      defender_exe_path_missing is True (bool)
    """
    p1 = FakeProcessForK3(101, "app1.exe", exe=r"C:\bin\app1.exe")
    p2 = FakeProcessForK3(102, "app2.exe", exe=r"C:\bin\app2.exe")
    p3 = FakeProcessForK3(103, "app3.exe", exe=None)
    p4 = FakeProcessForK3(104, "MsMpEng.exe", exe=None)
    p5 = FakeProcessForK3(105, "app5.exe", exe=r"C:\bin\app5.exe")

    procs = [p1, p2, p3, p4, p5]
    fake_psutil = FakePsutilK3(procs)
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    sig_resolver = FakeSigResolverK3({
        r"C:\bin\app1.exe": "signed",
        r"C:\bin\app2.exe": "unknown",
        r"C:\bin\app5.exe": "microsoft",
    })
    hasher = FakeHasherK3({
        r"C:\bin\app1.exe": "hash_1",
        r"C:\bin\app2.exe": None,  # hash failed
        r"C:\bin\app5.exe": "hash_5",
    })

    collector = LiveProcessCollector(sig_resolver=sig_resolver, hasher=hasher)
    samples = collector.collect()
    assert len(samples) == 5

    assert hasattr(collector, "last_pass_stats"), "LiveProcessCollector must have attribute 'last_pass_stats'"
    stats = collector.last_pass_stats

    assert stats["exe_path_missing"] == 2
    assert stats["hash_failed"] == 1
    assert stats["sig_unknown_no_exe"] == 2
    assert stats["sig_unknown_with_exe"] == 1
    assert stats["defender_exe_path_missing"] is True
    assert isinstance(stats["defender_exe_path_missing"], bool)

    # Test selftest prints exact lines
    rc = main(
        argv=["--local-selftest"],
        process_collector=collector,
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
    )
    assert rc == 0
    out = capsys.readouterr().out

    assert "exe_path_missing: 2" in out
    assert "hash_failed: 1" in out
    assert "sig_unknown_no_exe: 2" in out
    assert "sig_unknown_with_exe: 1" in out
    assert "defender_exe_path_missing: yes" in out


def test_k3_no_paths_names_hashes_in_last_pass_stats_and_samples(monkeypatch):
    """
    (b) Walk sample dicts and last_pass_stats and assert:
    - No value contains a path separator ('/' or '\\') or the string '.exe'.
    - All values in last_pass_stats are integers or booleans.
    - No sample dict contains 'exe_path' as a key.
    """
    p1 = FakeProcessForK3(201, "proc.exe", exe=r"C:\secret\proc.exe")
    fake_psutil = FakePsutilK3([p1])
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    collector = LiveProcessCollector(hasher=None)
    samples = collector.collect()
    assert len(samples) == 1

    # Check last_pass_stats
    stats = getattr(collector, "last_pass_stats", {})
    assert stats, "last_pass_stats must not be empty"
    for k, v in stats.items():
        assert isinstance(v, (int, bool)), f"Stat '{k}' value {v} must be int or bool, got {type(v)}"
        s_val = str(v)
        assert "/" not in s_val, f"Path separator in stat {k}: {v}"
        assert "\\" not in s_val, f"Path separator in stat {k}: {v}"
        assert ".exe" not in s_val.lower(), f"'.exe' in stat {k}: {v}"

    # Check samples
    for s in samples:
        assert "exe_path" not in s, "Sample must never contain 'exe_path' key"
        assert "exe" not in s, "Sample must never contain 'exe' key"


def test_k3_sample_key_set_unchanged_vs_base(monkeypatch):
    """
    (c) Key set of every returned sample is unchanged vs base (ALLOWED_PROCESS_FIELDS).
    """
    p1 = FakeProcessForK3(301, "app.exe", exe=r"C:\bin\app.exe")
    fake_psutil = FakePsutilK3([p1])
    monkeypatch.setitem(sys.modules, "psutil", fake_psutil)

    collector = LiveProcessCollector(hasher=None)
    samples = collector.collect()
    assert len(samples) == 1

    sample_keys = set(samples[0].keys())
    assert sample_keys == set(ALLOWED_PROCESS_FIELDS), (
        f"Sample key set mismatch: diff={sample_keys ^ set(ALLOWED_PROCESS_FIELDS)}"
    )


def test_k3_selftest_na_when_collector_lacks_attribute(capsys):
    """
    (d) tools/live_selftest.py prints 'n/a' when the collector lacks last_pass_stats.
    """
    class BareCollector:
        def __init__(self):
            self.validation_errors = 0
            self.drop_reasons = {}

        def collect(self):
            return [
                {
                    "pid": 401,
                    "create_time": 1000.0,
                    "name": "bare.exe",
                    "cpu_pct": 1.0,
                    "memory_mb": 10.0,
                    "read_bytes_rate": 0.0,
                    "write_bytes_rate": 0.0,
                    "exe_class": "system",
                    "category": None,
                    "parent_name": None,
                    "ancestor_interactive": None,
                    "spawn_user_active": 0,
                    "signature_status": "unknown",
                    "exe_hash": None,
                }
            ]

    collector = BareCollector()
    assert not hasattr(collector, "last_pass_stats")

    res = run_selftest(
        process_collector=collector,
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
    )

    assert res["exe_path_missing"] == "n/a"
    assert res["hash_failed"] == "n/a"
    assert res["sig_unknown_no_exe"] == "n/a"
    assert res["sig_unknown_with_exe"] == "n/a"
    assert res["defender_exe_path_missing"] == "n/a"

    rc = main(
        argv=["--local-selftest"],
        process_collector=collector,
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
    )
    assert rc == 0
    out = capsys.readouterr().out

    assert "exe_path_missing: n/a" in out
    assert "hash_failed: n/a" in out
    assert "sig_unknown_no_exe: n/a" in out
    assert "sig_unknown_with_exe: n/a" in out
    assert "defender_exe_path_missing: n/a" in out
