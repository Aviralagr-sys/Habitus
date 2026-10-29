"""
acceptance_v6/test_f1_live_selftest.py — Tests for tools/live_selftest.py diagnostic utility.

Tests run exclusively with fake collectors and offline injection.
No live host collection, no consent.json, no database writes, no network calls.
"""

from __future__ import annotations

import io
import os
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional
from unittest.mock import patch
import pytest


def test_f1_refusal_without_flag():
    """
    tools/live_selftest.py must refuse to run and exit with code 2
    unless explicitly called with --local-selftest.
    """
    from tools import live_selftest

    # In-process refusal test
    with pytest.raises(SystemExit) as excinfo:
        live_selftest.main([])
    assert excinfo.value.code == 2

    # Subprocess refusal test without flag
    res = subprocess.run(
        [sys.executable, "tools/live_selftest.py"],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert res.returncode == 2
    assert "refused" in res.stderr.lower() or "local-selftest" in res.stderr.lower()


def test_f1_no_names_paths_ips_in_output():
    """
    Output must contain ONLY aggregate counts.
    Never names, full paths, IP addresses, or ports.
    """
    from tools import live_selftest

    secret_name = "SUPER_SECRET_PROCESS_XYZ.exe"
    secret_path = "C:\\secret\\folder\\SUPER_SECRET_PROCESS_XYZ.exe"
    secret_ip = "198.51.100.88"
    secret_port = "54321"
    secret_fg = "SUPER_SECRET_FOREGROUND_ABC.exe"

    class FakeProcCollector:
        def __init__(self):
            self.validation_errors = 0
            self.sig_resolver = None

        def collect(self):
            return [
                {
                    "pid": 1234,
                    "create_time": 1000.0,
                    "name": secret_name,
                    "exe_path": secret_path,
                    "cpu_pct": 5.0,
                    "memory_mb": 50.0,
                    "read_bytes_rate": 0.0,
                    "write_bytes_rate": 0.0,
                    "exe_class": "temp",
                    "category": None,
                    "ancestor_interactive": None,
                    "signature_status": "unsigned",
                    "exe_hash": None,
                }
            ]

    class FakeConnCollector:
        def __init__(self):
            self.collector_failures = 0

        def collect(self):
            return [
                {
                    "pid": 1234,
                    "create_time": 1000.0,
                    "process_name": secret_name,
                    "remote_ip": secret_ip,
                    "remote_port": int(secret_port),
                    "proto": "tcp",
                    "local_port": 12345,
                }
            ]

    class FakeCtxCollector:
        def __init__(self):
            self.unavailable_count = 0

        def collect(self):
            return {
                "foreground_pid": 1234,
                "foreground_process": secret_fg,
                "user_idle_s": 5.0,
                "is_user_active": 1,
            }

    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()

    with patch("sys.stdout", stdout_buf), patch("sys.stderr", stderr_buf):
        exit_code = live_selftest.main(
            ["--local-selftest"],
            process_collector=FakeProcCollector(),
            connection_collector=FakeConnCollector(),
            context_collector=FakeCtxCollector(),
            sleep_fn=lambda _: None,
            poll_timeout=0.01,
            watchdog_timeout=5.0,
        )

    assert exit_code == 0
    full_output = stdout_buf.getvalue() + stderr_buf.getvalue()

    assert "SUPER_SECRET" not in full_output
    assert secret_name not in full_output
    assert secret_path not in full_output
    assert secret_ip not in full_output
    assert secret_port not in full_output
    assert secret_fg not in full_output


def test_f1_aggregate_counts_correct():
    """
    Assert that all required aggregates are accurately tallied:
    process_samples, validation_errors, category_known/none, signature_status counts,
    ancestor_interactive counts, exe_hash present count, connection events count and failures,
    context fields present, os_events unavailable, elapsed seconds, cpu seconds.
    """
    from tools import live_selftest

    class FakeProcCollector:
        def __init__(self):
            self.validation_errors = 2
            self.sig_resolver = None

        def collect(self):
            return [
                {
                    "pid": 101,
                    "name": "p1.exe",
                    "category": "browser",
                    "signature_status": "microsoft",
                    "ancestor_interactive": True,
                    "exe_hash": "hash1",
                },
                {
                    "pid": 102,
                    "name": "p2.exe",
                    "category": None,
                    "signature_status": "signed",
                    "ancestor_interactive": False,
                    "exe_hash": None,
                },
                {
                    "pid": 103,
                    "name": "p3.exe",
                    "category": "office",
                    "signature_status": "unsigned",
                    "ancestor_interactive": None,
                    "exe_hash": "hash2",
                },
                {
                    "pid": 104,
                    "name": "p4.exe",
                    "category": None,
                    "signature_status": "invalid",
                    "ancestor_interactive": None,
                    "exe_hash": None,
                },
                {
                    "pid": 105,
                    "name": "p5.exe",
                    "category": "system",
                    "signature_status": "unknown",
                    "ancestor_interactive": True,
                    "exe_hash": "hash3",
                },
            ]

    class FakeConnCollector:
        def __init__(self):
            self.collector_failures = 1

        def collect(self):
            return [{"remote_ip": "1.1.1.1"}, {"remote_ip": "2.2.2.2"}, {"remote_ip": "3.3.3.3"}]

    class FakeCtxCollector:
        def __init__(self):
            self.unavailable_count = 0

        def collect(self):
            return {
                "foreground_pid": 101,
                "foreground_process": "p1.exe",
                "user_idle_s": 2.5,
                "is_user_active": 1,
            }

    counts = live_selftest.run_selftest(
        process_collector=FakeProcCollector(),
        connection_collector=FakeConnCollector(),
        context_collector=FakeCtxCollector(),
        sleep_fn=lambda _: None,
        poll_timeout=0.01,
        watchdog_timeout=5.0,
    )

    assert counts["process_samples"] == 5
    assert counts["validation_errors"] == 2
    assert counts["category_known"] == 3
    assert counts["category_none"] == 2
    assert counts["signature_status"]["microsoft"] == 1
    assert counts["signature_status"]["signed"] == 1
    assert counts["signature_status"]["unsigned"] == 1
    assert counts["signature_status"]["invalid"] == 1
    assert counts["signature_status"]["unknown"] == 1
    assert counts["ancestor_interactive"]["true"] == 2
    assert counts["ancestor_interactive"]["false"] == 1
    assert counts["ancestor_interactive"]["none"] == 2
    assert counts["exe_hash_present"] == 3
    assert counts["connection_events"] == 3
    assert counts["connection_collector_failures"] == 1
    assert counts["foreground_process_present"] == "yes"
    assert counts["user_idle_s_valid"] == "yes"
    assert counts["is_user_active"] == 1
    assert counts["os_events_unavailable"] == "yes"
    assert "elapsed_seconds" in counts
    assert "cpu_seconds" in counts


def test_f1_watchdog_message_on_hung_fake():
    """
    A hard watchdog terminates the process and prints 'WATCHDOG' if collectors hang.
    Tested via subprocess with short watchdog timeout.
    """
    code = """
import time
from tools import live_selftest

class HangingCollector:
    def collect(self):
        time.sleep(10.0)
        return []

live_selftest.main(
    ["--local-selftest"],
    process_collector=HangingCollector(),
    watchdog_timeout=0.4,
)
"""
    t0 = time.time()
    res = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        timeout=5,
    )
    elapsed = time.time() - t0
    # Process must exit well before 5s
    assert elapsed < 4.0
    # Must exit non-zero and contain WATCHDOG in stderr or stdout
    output = res.stdout + res.stderr
    assert "WATCHDOG" in output
