"""
acceptance_v6/test_j2_explain_gaps.py — Tests for J2 selftest gap diagnostics.

J2 adds to the selftest output, counted over KEPT samples (<=40) only, no names printed:
  exe_path_missing: kept samples with no exe path (AccessDenied or None)
  hash_failed: kept samples with an exe path where hashing failed or was skipped for a reason other than --no-hash
  sig_unknown_no_exe: signature unknown AND exe path missing
  sig_unknown_with_exe: signature unknown AND exe path present
  defender_exe_path_missing: yes/no for the Defender engine, by catalog category not by name

Tests use fake collectors covering exact values, and verify that when the collector exposes
nothing, selftest prints "n/a" rather than crashing.
"""

from __future__ import annotations

import io
import sys
from typing import Any, Dict, List, Optional
import pytest

from tools.live_selftest import main, run_selftest


class FakeProcessCollectorWithPaths:
    """Fake collector returning samples that expose exe_path."""

    def __init__(self, samples: List[Dict[str, Any]], internal_records: Optional[Any] = None):
        self._samples = samples
        self.validation_errors = 0
        self.drop_reasons: Dict[str, int] = {}
        if internal_records is not None:
            self.internal_records = internal_records

    def collect(self) -> List[Dict[str, Any]]:
        return list(self._samples)


class FakeEmptyCollector:
    """Fake collector exposing samples without any exe path information."""

    def __init__(self, samples: List[Dict[str, Any]]):
        self._samples = samples
        self.validation_errors = 0
        self.drop_reasons: Dict[str, int] = {}

    def collect(self) -> List[Dict[str, Any]]:
        # Sanitized samples without exe_path or exe keys
        return [
            {
                "pid": s["pid"],
                "create_time": s.get("create_time", 1000.0),
                "name": s["name"],
                "cpu_pct": s.get("cpu_pct", 1.0),
                "memory_mb": s.get("memory_mb", 10.0),
                "read_bytes_rate": 0.0,
                "write_bytes_rate": 0.0,
                "exe_class": s.get("exe_class", "system"),
                "category": s.get("category"),
                "parent_name": None,
                "ancestor_interactive": None,
                "spawn_user_active": 0,
                "signature_status": s.get("signature_status", "unknown"),
                "exe_hash": s.get("exe_hash"),
            }
            for s in self._samples
        ]


def test_j2_exact_counts_with_fake_collector(capsys):
    """
    Test exact expected counts over kept samples with exposed exe paths:
    - 5 samples:
      1: app1.exe: has exe, has hash, signed
      2: app2.exe: has exe, no hash, unknown sig
      3: app3.exe: no exe (None), no hash, unknown sig
      4: MsMpEng.exe: no exe (None), no hash, unknown sig, os_maintenance
      5: app5.exe: has exe, has hash, microsoft sig, os_maintenance
    Expected:
      exe_path_missing: 2 (sample 3, sample 4)
      hash_failed: 1 (sample 2 has exe, but hash is None)
      sig_unknown_no_exe: 2 (sample 3, sample 4)
      sig_unknown_with_exe: 1 (sample 2)
      defender_exe_path_missing: yes (MsMpEng.exe in os_maintenance has no exe path)
    """
    samples = [
        {
            "pid": 101,
            "create_time": 1000.0,
            "name": "app1.exe",
            "exe_path": r"C:\bin\app1.exe",
            "cpu_pct": 10.0,
            "memory_mb": 50.0,
            "category": "developer_tools",
            "signature_status": "signed",
            "exe_hash": "hash_val_1",
        },
        {
            "pid": 102,
            "create_time": 1000.0,
            "name": "app2.exe",
            "exe_path": r"C:\bin\app2.exe",
            "cpu_pct": 8.0,
            "memory_mb": 40.0,
            "category": "media",
            "signature_status": "unknown",
            "exe_hash": None,
        },
        {
            "pid": 103,
            "create_time": 1000.0,
            "name": "app3.exe",
            "exe_path": None,
            "cpu_pct": 6.0,
            "memory_mb": 30.0,
            "category": "browser",
            "signature_status": "unknown",
            "exe_hash": None,
        },
        {
            "pid": 104,
            "create_time": 1000.0,
            "name": "MsMpEng.exe",
            "exe_path": None,
            "cpu_pct": 4.0,
            "memory_mb": 20.0,
            "category": "os_maintenance",
            "signature_status": "unknown",
            "exe_hash": None,
        },
        {
            "pid": 105,
            "create_time": 1000.0,
            "name": "app5.exe",
            "exe_path": r"C:\bin\app5.exe",
            "cpu_pct": 2.0,
            "memory_mb": 10.0,
            "category": "os_maintenance",
            "signature_status": "microsoft",
            "exe_hash": "hash_val_5",
        },
    ]

    collector = FakeProcessCollectorWithPaths(samples)
    res = run_selftest(
        process_collector=collector,
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
        no_hash=False,
    )

    assert res["exe_path_missing"] == 2
    assert res["hash_failed"] == 1
    assert res["sig_unknown_no_exe"] == 2
    assert res["sig_unknown_with_exe"] == 1
    assert res["defender_exe_path_missing"] == "yes"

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


def test_j2_no_hash_flag_skips_hash_failed(capsys):
    """
    When --no-hash is specified, hashing was skipped due to the flag,
    so hash_failed must be 0 (not failed for a reason other than --no-hash).
    """
    samples = [
        {
            "pid": 101,
            "create_time": 1000.0,
            "name": "app1.exe",
            "exe_path": r"C:\bin\app1.exe",
            "cpu_pct": 10.0,
            "memory_mb": 50.0,
            "category": "developer_tools",
            "signature_status": "signed",
            "exe_hash": None,
        },
        {
            "pid": 102,
            "create_time": 1000.0,
            "name": "app2.exe",
            "exe_path": r"C:\bin\app2.exe",
            "cpu_pct": 8.0,
            "memory_mb": 40.0,
            "category": "media",
            "signature_status": "unknown",
            "exe_hash": None,
        },
        {
            "pid": 103,
            "create_time": 1000.0,
            "name": "app3.exe",
            "exe_path": None,
            "cpu_pct": 6.0,
            "memory_mb": 30.0,
            "category": "browser",
            "signature_status": "unknown",
            "exe_hash": None,
        },
    ]

    collector = FakeProcessCollectorWithPaths(samples)
    res = run_selftest(
        process_collector=collector,
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
        no_hash=True,
    )

    assert res["hash_failed"] == 0
    assert res["exe_path_missing"] == 1
    assert res["sig_unknown_no_exe"] == 1
    assert res["sig_unknown_with_exe"] == 1
    assert res["defender_exe_path_missing"] == "no"

    rc = main(
        argv=["--local-selftest", "--no-hash"],
        process_collector=collector,
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "hash_failed: 0" in out
    assert "exe_path_missing: 1" in out


def test_j2_defender_present_with_exe_path(capsys):
    """
    When Defender engine is present and has an exe path:
    defender_exe_path_missing must be 'no'.
    """
    samples = [
        {
            "pid": 101,
            "create_time": 1000.0,
            "name": "MsMpEng.exe",
            "exe_path": r"C:\Program Files\Windows Defender\MsMpEng.exe",
            "cpu_pct": 10.0,
            "memory_mb": 50.0,
            "category": "os_maintenance",
            "signature_status": "microsoft",
            "exe_hash": "hash_defender",
        },
    ]

    collector = FakeProcessCollectorWithPaths(samples)
    res = run_selftest(
        process_collector=collector,
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
    )

    assert res["defender_exe_path_missing"] == "no"
    assert res["exe_path_missing"] == 0

    rc = main(
        argv=["--local-selftest"],
        process_collector=collector,
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
    )
    assert rc == 0
    out = capsys.readouterr().out
    assert "defender_exe_path_missing: no" in out


def test_j2_collector_exposes_nothing_prints_na(capsys):
    """
    When the collector exposes nothing (no exe_path or exe key on samples,
    and no internal_records/last_samples):
    Selftest must print 'n/a' for the gap metrics rather than crashing.
    """
    samples = [
        {
            "pid": 201,
            "name": "chrome.exe",
            "cpu_pct": 15.0,
            "memory_mb": 150.0,
            "category": "browser",
            "signature_status": "signed",
        },
        {
            "pid": 202,
            "name": "MsMpEng.exe",
            "cpu_pct": 5.0,
            "memory_mb": 80.0,
            "category": "os_maintenance",
            "signature_status": "unknown",
        },
    ]

    collector = FakeEmptyCollector(samples)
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


def test_j2_collector_internal_records_support(capsys):
    """
    When samples are sanitized (no exe_path in sample dict), but collector
    retains internal_records, selftest reads internal_records.
    """
    samples = [
        {
            "pid": 301,
            "name": "app_with_record.exe",
            "cpu_pct": 12.0,
            "memory_mb": 60.0,
            "category": "developer_tools",
            "signature_status": "signed",
            "exe_hash": "hash_record",
        },
        {
            "pid": 302,
            "name": "app_no_path.exe",
            "cpu_pct": 4.0,
            "memory_mb": 20.0,
            "category": None,
            "signature_status": "unknown",
            "exe_hash": None,
        },
    ]
    internal_records = {
        301: {"exe_path": r"C:\tools\app_with_record.exe"},
        302: {"exe_path": None},
    }

    collector = FakeEmptyCollector(samples)
    collector.internal_records = internal_records

    res = run_selftest(
        process_collector=collector,
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
    )

    assert res["exe_path_missing"] == 1
    assert res["hash_failed"] == 0
    assert res["sig_unknown_no_exe"] == 1
    assert res["sig_unknown_with_exe"] == 0
    assert res["defender_exe_path_missing"] == "no"


def test_j2_no_names_or_paths_in_output(capsys):
    """
    Selftest output must never contain process names or file paths.
    """
    secret_name = "SECRET_GAP_PROCESS.exe"
    secret_path = r"C:\sensitive\folder\SECRET_GAP_PROCESS.exe"

    samples = [
        {
            "pid": 555,
            "create_time": 1000.0,
            "name": secret_name,
            "exe_path": secret_path,
            "cpu_pct": 5.0,
            "memory_mb": 50.0,
            "category": "browser",
            "signature_status": "unknown",
            "exe_hash": None,
        }
    ]

    collector = FakeProcessCollectorWithPaths(samples)
    rc = main(
        argv=["--local-selftest"],
        process_collector=collector,
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
    )
    assert rc == 0
    out = capsys.readouterr().out

    assert secret_name not in out
    assert secret_name.lower() not in out
    assert secret_path not in out
    assert "sensitive" not in out


def test_j2_cap_at_40(capsys):
    """
    Gap metrics must be counted over kept samples (<=40) only.
    """
    samples = []
    # 50 samples; top 40 will be kept
    for i in range(50):
        samples.append({
            "pid": 1000 + i,
            "create_time": 1000.0,
            "name": f"proc_{i}.exe",
            "exe_path": None,  # all missing
            "cpu_pct": float(50 - i),  # higher i means lower cpu
            "memory_mb": 10.0,
            "category": None,
            "signature_status": "unknown",
            "exe_hash": None,
        })

    collector = FakeProcessCollectorWithPaths(samples[:40])
    res = run_selftest(
        process_collector=collector,
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
    )

    assert res["process_samples"] == 40
    assert res["exe_path_missing"] == 40
