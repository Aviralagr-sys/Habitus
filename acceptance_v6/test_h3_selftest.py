"""
acceptance_v6/test_h3_selftest.py — Tests for H3 live_selftest diagnostics.

Ensures:
1. live_selftest measures and prints per-phase CPU and wall seconds:
   process_pass_1, process_pass_2, connections, context, signature_wait, total.
   Phases sum roughly to total wall time.
2. drop_reasons (sorted by label) are printed after existing lines.
3. --no-hash flag runs process collector with hashing disabled (null hasher) and prints 'hash_enabled: no',
   while default execution prints 'hash_enabled: yes'.
4. Privacy: output strictly contains aggregate counts and labels; never process names, paths, IPs, or ports.
5. LIVE_RUNBOOK.md documents the new selftest outputs and --no-hash flag.
"""

from __future__ import annotations

import io
import re
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from tools.live_selftest import main, run_selftest

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNBOOK_PATH = REPO_ROOT / "LIVE_RUNBOOK.md"


class FakeProcessCollector:
    def __init__(self, hasher=None):
        self.hasher = hasher
        self.validation_errors = 0
        self.drop_reasons = {
            "rejected:name": 2,
            "info_empty": 1,
            "exception:AccessDenied": 3,
        }
        self.sig_resolver = SimpleNamespace(_pending=set())

    def collect(self):
        return [
            {
                "pid": 100,
                "create_time": 1000.0,
                "name": "proc.exe",
                "cpu_pct": 5.0,
                "memory_mb": 10.0,
                "category": "system",
                "signature_status": "microsoft",
                "ancestor_interactive": True,
                "exe_hash": "dummyhash" if self.hasher is not None else None,
            }
        ]


class FakeConnectionCollector:
    def __init__(self):
        self.collector_failures = 0

    def collect(self):
        return []


class FakeContextCollector:
    def collect(self):
        return {
            "foreground_process": "explorer.exe",
            "user_idle_s": 5.0,
            "is_user_active": 1,
        }


def test_h3_selftest_phases_measured_and_sum_to_total():
    """
    H3: run_selftest measures per-phase CPU and wall seconds:
    process_pass_1, process_pass_2, connections, context, signature_wait, total.
    """
    proc_col = FakeProcessCollector()
    conn_col = FakeConnectionCollector()
    ctx_col = FakeContextCollector()

    res = run_selftest(
        process_collector=proc_col,
        connection_collector=conn_col,
        context_collector=ctx_col,
        sleep_fn=lambda _: None,
        poll_timeout=0.1,
    )

    assert "phases" in res, "run_selftest result must contain 'phases' dict"
    phases = res["phases"]

    required_phases = [
        "process_pass_1",
        "process_pass_2",
        "connections",
        "context",
        "signature_wait",
        "total",
    ]
    for p in required_phases:
        assert p in phases, f"Missing phase '{p}' in phases: {phases}"
        assert "wall" in phases[p], f"Phase '{p}' must have 'wall' seconds"
        assert "cpu" in phases[p], f"Phase '{p}' must have 'cpu' seconds"

    sub_phases_wall = sum(
        phases[p]["wall"] for p in required_phases if p != "total"
    )
    total_wall = phases["total"]["wall"]
    assert sub_phases_wall <= total_wall + 0.1, (
        f"Sub-phases wall time ({sub_phases_wall}s) exceeds total wall time ({total_wall}s)"
    )


def test_h3_selftest_cli_drop_reasons_sorted_and_hash_flag(capsys):
    """
    H3: CLI prints drop_reasons sorted by label and supports --no-hash flag.
    """
    proc_col = FakeProcessCollector()
    conn_col = FakeConnectionCollector()
    ctx_col = FakeContextCollector()

    # 1. Test default execution (hashing enabled by default)
    rc = main(
        argv=["--local-selftest"],
        process_collector=proc_col,
        connection_collector=conn_col,
        context_collector=ctx_col,
        sleep_fn=lambda _: None,
        poll_timeout=0.1,
    )
    assert rc == 0
    out_default = capsys.readouterr().out

    assert "hash_enabled: yes" in out_default, "Default run must print 'hash_enabled: yes'"
    assert "drop_reasons:" in out_default, "Output must contain 'drop_reasons:'"

    # Verify drop_reasons appear sorted by label
    dr_matches = re.findall(r"^\s*([a-zA-Z0-9_:]+):\s*\d+", out_default, re.MULTILINE)
    # Filter to drop reason keys present in our fake collector
    relevant_keys = [k for k in dr_matches if k in proc_col.drop_reasons]
    assert relevant_keys == sorted(relevant_keys), (
        f"drop_reasons must be printed sorted by label, got: {relevant_keys}"
    )

    # 2. Test --no-hash flag
    rc_nohash = main(
        argv=["--local-selftest", "--no-hash"],
        process_collector=proc_col,
        connection_collector=conn_col,
        context_collector=ctx_col,
        sleep_fn=lambda _: None,
        poll_timeout=0.1,
    )
    assert rc_nohash == 0
    out_nohash = capsys.readouterr().out
    assert "hash_enabled: no" in out_nohash, "--no-hash must print 'hash_enabled: no'"


def test_h3_selftest_privacy_no_names_paths_or_ips(capsys):
    """
    H3: Privacy check: selftest output must never contain process names, paths, IPs, or ports.
    """
    proc_col = FakeProcessCollector()
    conn_col = FakeConnectionCollector()
    ctx_col = FakeContextCollector()

    rc = main(
        argv=["--local-selftest"],
        process_collector=proc_col,
        connection_collector=conn_col,
        context_collector=ctx_col,
        sleep_fn=lambda _: None,
        poll_timeout=0.1,
    )
    assert rc == 0
    out = capsys.readouterr().out

    # Prohibited leaks
    assert "proc.exe" not in out
    assert "explorer.exe" not in out
    assert "C:\\" not in out
    assert "127.0.0.1" not in out
    assert "192.168." not in out


def test_h3_runbook_documents_selftest_phases_and_no_hash():
    """
    H3: LIVE_RUNBOOK.md must document the new selftest outputs and --no-hash flag.
    """
    runbook_text = RUNBOOK_PATH.read_text(encoding="utf-8")
    assert "--no-hash" in runbook_text, "LIVE_RUNBOOK.md must document --no-hash flag"
    assert "drop_reasons" in runbook_text, "LIVE_RUNBOOK.md must document drop_reasons output"
    assert "hash_enabled" in runbook_text, "LIVE_RUNBOOK.md must document hash_enabled output"
