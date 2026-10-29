"""
acceptance_v6/test_b3_collectors.py — Offline tests for live process and connection collectors.
"""

from __future__ import annotations

import math
import os
import sys
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock, patch

import pytest


# ==============================================================================
# B3.1: LiveProcessCollector Tests
# ==============================================================================

def test_b3_1_lazy_import_does_not_touch_psutil():
    """
    B3.1: psutil is imported lazily inside methods;
    importing the module telemetry.collectors_live never touches psutil.
    """
    # Evict collectors_live and psutil from sys.modules
    sys.modules.pop("telemetry.collectors_live", None)
    psutil_prev = sys.modules.pop("psutil", None)
    try:
        import telemetry.collectors_live
        assert "psutil" not in sys.modules, "Importing collectors_live touched psutil at import time"
    finally:
        if psutil_prev is not None:
            sys.modules["psutil"] = psutil_prev


def test_b3_1_validation_matrix_drops_bad_samples_and_counts_errors():
    """
    B3.1: Validation matrix drops bad samples, counts errors, and never raises:
      - pid: int > 0 (drop non-int, <=0)
      - create_time: finite float > 0
      - name: str 1..64 chars with no path separators
      - cpu_pct: finite 0..6400
      - memory_mb: finite 0..1_000_000
      - io rates: finite >= 0
      - NaN/inf/negative/str-for-number rejected.
    """
    from telemetry.collectors_live import LiveProcessCollector

    collector = LiveProcessCollector()

    # Matrix of invalid process sample dictionaries
    invalid_procs = [
        {"pid": -1, "create_time": 100.0, "name": "a.exe", "cpu_pct": 1.0, "memory_mb": 1.0},
        {"pid": 0, "create_time": 100.0, "name": "a.exe", "cpu_pct": 1.0, "memory_mb": 1.0},
        {"pid": "100", "create_time": 100.0, "name": "a.exe", "cpu_pct": 1.0, "memory_mb": 1.0},
        {"pid": True, "create_time": 100.0, "name": "a.exe", "cpu_pct": 1.0, "memory_mb": 1.0},
        {"pid": 10, "create_time": -10.0, "name": "a.exe", "cpu_pct": 1.0, "memory_mb": 1.0},
        {"pid": 11, "create_time": float("nan"), "name": "a.exe", "cpu_pct": 1.0, "memory_mb": 1.0},
        {"pid": 12, "create_time": float("inf"), "name": "a.exe", "cpu_pct": 1.0, "memory_mb": 1.0},
        {"pid": 13, "create_time": 100.0, "name": "", "cpu_pct": 1.0, "memory_mb": 1.0},
        {"pid": 14, "create_time": 100.0, "name": "x" * 65, "cpu_pct": 1.0, "memory_mb": 1.0},
        {"pid": 15, "create_time": 100.0, "name": "bin/tool.exe", "cpu_pct": 1.0, "memory_mb": 1.0},
        {"pid": 16, "create_time": 100.0, "name": "bin\\tool.exe", "cpu_pct": 1.0, "memory_mb": 1.0},
        {"pid": 17, "create_time": 100.0, "name": "tool.exe", "cpu_pct": -0.1, "memory_mb": 1.0},
        {"pid": 18, "create_time": 100.0, "name": "tool.exe", "cpu_pct": 6401.0, "memory_mb": 1.0},
        {"pid": 19, "create_time": 100.0, "name": "tool.exe", "cpu_pct": float("nan"), "memory_mb": 1.0},
        {"pid": 20, "create_time": 100.0, "name": "tool.exe", "cpu_pct": float("inf"), "memory_mb": 1.0},
        {"pid": 21, "create_time": 100.0, "name": "tool.exe", "cpu_pct": "10.0", "memory_mb": 1.0},
        {"pid": 22, "create_time": 100.0, "name": "tool.exe", "cpu_pct": 1.0, "memory_mb": -1.0},
        {"pid": 23, "create_time": 100.0, "name": "tool.exe", "cpu_pct": 1.0, "memory_mb": 1_000_001.0},
        {"pid": 24, "create_time": 100.0, "name": "tool.exe", "cpu_pct": 1.0, "memory_mb": float("nan")},
        {"pid": 25, "create_time": 100.0, "name": "tool.exe", "cpu_pct": 1.0, "memory_mb": "50.0"},
        {"pid": 26, "create_time": 100.0, "name": "tool.exe", "cpu_pct": 1.0, "memory_mb": 1.0, "read_bytes_rate": -1.0},
        {"pid": 27, "create_time": 100.0, "name": "tool.exe", "cpu_pct": 1.0, "memory_mb": 1.0, "write_bytes_rate": float("nan")},
    ]

    valid_proc = {
        "pid": 5000,
        "create_time": 1700000000.0,
        "name": "valid_agent.exe",
        "cpu_pct": 25.5,
        "memory_mb": 128.0,
        "read_bytes_rate": 1024.0,
        "write_bytes_rate": 2048.0,
        "exe_class": "program_files",
    }

    # Helper method on collector to validate single sample
    for bad in invalid_procs:
        res = collector.validate_sample(bad)
        assert res is None, f"Expected sample to be rejected: {bad}"

    res_valid = collector.validate_sample(valid_proc)
    assert res_valid is not None
    assert res_valid["pid"] == 5000
    assert res_valid["name"] == "valid_agent.exe"


def test_b3_1_cap_top_40_ranking_cpu_then_memory():
    """
    B3.1: Cap top N=40 processes per tick (ranked by cpu_pct descending, then memory_mb descending).
    """
    from telemetry.collectors_live import LiveProcessCollector

    collector = LiveProcessCollector()

    # Generate 60 valid candidates
    candidates = []
    for i in range(60):
        candidates.append({
            "pid": 1000 + i,
            "create_time": 1700000000.0 + i,
            "name": f"proc_{i:02d}.exe",
            "cpu_pct": float(i % 20),
            "memory_mb": float(i * 10),
            "read_bytes_rate": 0.0,
            "write_bytes_rate": 0.0,
            "exe_class": "program_files",
        })

    capped = collector.cap_and_rank(candidates, limit=40)
    assert len(capped) == 40

    # Ensure ranking order: cpu_pct descending, then memory_mb descending
    for i in range(len(capped) - 1):
        c1, c2 = capped[i], capped[i + 1]
        assert (c1["cpu_pct"] > c2["cpu_pct"]) or (c1["cpu_pct"] == c2["cpu_pct"] and c1["memory_mb"] >= c2["memory_mb"])


def test_b3_1_self_exclusion_by_pid_and_create_time():
    """
    B3.1: Exclude own process by (pid, create_time).
    """
    from telemetry.collectors_live import LiveProcessCollector

    collector = LiveProcessCollector(own_pid=4242, own_create_time=1700000000.0)

    samples = [
        {"pid": 4242, "create_time": 1700000000.0, "name": "python.exe", "cpu_pct": 50.0, "memory_mb": 100.0},
        {"pid": 5001, "create_time": 1700000000.0, "name": "worker.exe", "cpu_pct": 40.0, "memory_mb": 80.0},
    ]

    filtered = [s for s in samples if not collector.is_self_process(s.get("pid"), s.get("create_time"))]
    assert len(filtered) == 1
    assert filtered[0]["pid"] == 5001


def test_b3_1_psutil_exceptions_skipped_without_failing_tick():
    """
    B3.1: AccessDenied, NoSuchProcess, ZombieProcess skipped without failing the tick.
    """
    import psutil
    from telemetry.collectors_live import LiveProcessCollector

    collector = LiveProcessCollector()

    class FakeProc:
        def __init__(self, mode):
            self.mode = mode

        def as_dict(self, attrs):
            if self.mode == "access_denied":
                raise psutil.AccessDenied()
            elif self.mode == "no_such_proc":
                raise psutil.NoSuchProcess(pid=999)
            elif self.mode == "zombie":
                raise psutil.ZombieProcess(pid=998)
            return {
                "pid": 7000,
                "create_time": 1700000000.0,
                "name": "healthy.exe",
                "cpu_percent": 12.0,
                "memory_info": MagicMock(rss=50 * 1024 * 1024),
                "io_counters": MagicMock(read_bytes=100, write_bytes=200),
                "exe": "C:\\Program Files\\App\\healthy.exe",
            }

    fake_procs = [
        FakeProc("access_denied"),
        FakeProc("no_such_proc"),
        FakeProc("zombie"),
        FakeProc("ok"),
    ]

    with patch("psutil.process_iter", return_value=fake_procs):
        results = collector.collect()
        assert len(results) == 1
        assert results[0]["name"] == "healthy.exe"
        assert results[0]["pid"] == 7000


# ==============================================================================
# B3.2: LiveConnectionCollector Tests
# ==============================================================================

def test_b3_2_validation_matrix_and_loopback_dropped():
    """
    B3.2: remote_ip parsed via ipaddress; remote_port/local_port int 0..65535;
    proto in {tcp, udp}; loopback and unspecified remote dropped; validation drops.
    """
    from telemetry.collectors_live import LiveConnectionCollector

    collector = LiveConnectionCollector()

    # Invalid connection dictionaries
    invalid_conns = [
        # Loopback IPv4
        {"pid": 100, "create_time": 100.0, "process_name": "curl.exe", "remote_ip": "127.0.0.1", "remote_port": 80, "local_port": 50000, "proto": "tcp"},
        # Loopback IPv6
        {"pid": 100, "create_time": 100.0, "process_name": "curl.exe", "remote_ip": "::1", "remote_port": 80, "local_port": 50000, "proto": "tcp"},
        # Unspecified
        {"pid": 100, "create_time": 100.0, "process_name": "curl.exe", "remote_ip": "0.0.0.0", "remote_port": 80, "local_port": 50000, "proto": "tcp"},
        {"pid": 100, "create_time": 100.0, "process_name": "curl.exe", "remote_ip": "::", "remote_port": 80, "local_port": 50000, "proto": "tcp"},
        # Invalid IP string
        {"pid": 100, "create_time": 100.0, "process_name": "curl.exe", "remote_ip": "999.999.999.999", "remote_port": 80, "local_port": 50000, "proto": "tcp"},
        {"pid": 100, "create_time": 100.0, "process_name": "curl.exe", "remote_ip": "hostname.domain", "remote_port": 80, "local_port": 50000, "proto": "tcp"},
        # Invalid remote port
        {"pid": 100, "create_time": 100.0, "process_name": "curl.exe", "remote_ip": "198.51.100.1", "remote_port": -1, "local_port": 50000, "proto": "tcp"},
        {"pid": 100, "create_time": 100.0, "process_name": "curl.exe", "remote_ip": "198.51.100.1", "remote_port": 65536, "local_port": 50000, "proto": "tcp"},
        {"pid": 100, "create_time": 100.0, "process_name": "curl.exe", "remote_ip": "198.51.100.1", "remote_port": "80", "local_port": 50000, "proto": "tcp"},
        # Invalid local port
        {"pid": 100, "create_time": 100.0, "process_name": "curl.exe", "remote_ip": "198.51.100.1", "remote_port": 80, "local_port": -1, "proto": "tcp"},
        {"pid": 100, "create_time": 100.0, "process_name": "curl.exe", "remote_ip": "198.51.100.1", "remote_port": 80, "local_port": 70000, "proto": "tcp"},
        # Invalid proto
        {"pid": 100, "create_time": 100.0, "process_name": "curl.exe", "remote_ip": "198.51.100.1", "remote_port": 80, "local_port": 50000, "proto": "icmp"},
    ]

    for bad in invalid_conns:
        assert collector.validate_connection(bad) is None, f"Expected connection to be rejected: {bad}"

    # Valid external IP and port
    valid_conn = {
        "pid": 100,
        "create_time": 100.0,
        "process_name": "curl.exe",
        "remote_ip": "198.51.100.5",
        "remote_port": 443,
        "local_port": 54321,
        "proto": "tcp",
    }
    res = collector.validate_connection(valid_conn)
    assert res is not None
    assert res["remote_ip"] == "198.51.100.5"
    assert res["remote_port"] == 443


def test_b3_2_junk_sockets_cannot_evict_beacon():
    """
    B3.2: 60 junk sockets cannot evict a beacon.
    Reuses existing per-process per-tick cap helper (filter_connection_events_cap).
    Deduplication by (remote_ip, remote_port) ensures multiple duplicate sockets do not
    crowd out distinct destination endpoints.
    """
    from telemetry.collectors_live import LiveConnectionCollector

    collector = LiveConnectionCollector()

    # 60 duplicate junk sockets to the same endpoint from a worker process
    junk_sockets = [
        {
            "pid": 200,
            "create_time": 100.0,
            "process_name": "worker.exe",
            "remote_ip": "203.0.113.10",
            "remote_port": 80,
            "local_port": 50000 + i,
            "proto": "tcp",
        }
        for i in range(60)
    ]

    # 1 beacon socket from a beacon process
    beacon_socket = {
        "pid": 300,
        "create_time": 100.0,
        "process_name": "beacon.exe",
        "remote_ip": "198.51.100.99",
        "remote_port": 4444,
        "local_port": 60000,
        "proto": "tcp",
    }

    all_sockets = junk_sockets + [beacon_socket]
    capped = collector.cap_connections_per_process(all_sockets)

    # Beacon must be preserved and present in capped output
    beacon_found = any(c["remote_ip"] == "198.51.100.99" and c["remote_port"] == 4444 for c in capped)
    assert beacon_found, "Beacon was evicted by junk sockets!"


def test_b3_2_access_denied_records_collector_failure_not_exception():
    """
    B3.2: AccessDenied during connection collection is counted as collector failure,
    not an unhandled exception.
    """
    import psutil
    from telemetry.collectors_live import LiveConnectionCollector

    collector = LiveConnectionCollector()

    with patch("psutil.net_connections", side_effect=psutil.AccessDenied()):
        results = collector.collect()
        assert results == []
        assert collector.collector_errors > 0

        st = collector.self_test()
        assert st["status"] is None
        assert st["error"] is not None


# ==============================================================================
# B3.3: ContextClient and ContextRunner Tests
# ==============================================================================

def test_b3_3_context_client_build_batch_validates_against_server_pydantic_model():
    """
    B3.3: ContextClient.build_batch(tick) -> payload matching /api/context/ingest.
    Imports server's pydantic models in tests (ContextPayload).
    Per-row ts in YYYY-MM-DDTHH:MM:SSZ.
    """
    import re
    from telemetry.server import ContextPayload
    from telemetry.context_client import ContextClient

    client = ContextClient(server_url="http://127.0.0.1:8000", api_key="secret-key-123", device_id="laptop-b3")

    fake_tick = {
        "consent_granted": True,
        "heartbeat": {
            "ts": "2026-10-19T01:00:00Z",
            "collectors": {"process": True, "connection": True, "context": True, "os_events": False},
        },
        "data": {
            "process_samples": [
                {
                    "pid": 1234,
                    "create_time": 100.0,
                    "name": "worker.exe",
                    "cpu_pct": 12.5,
                    "memory_mb": 128.0,
                    "read_bytes_rate": 0.0,
                    "write_bytes_rate": 0.0,
                    "exe_class": "program_files",
                }
            ],
            "connection_events": [
                {
                    "pid": 1234,
                    "create_time": 100.0,
                    "process_name": "worker.exe",
                    "remote_ip": "198.51.100.22",
                    "remote_port": 443,
                    "local_port": 50123,
                    "proto": "tcp",
                }
            ],
            "context": {
                "foreground_pid": 1234,
                "foreground_process": "worker.exe",
                "user_idle_s": 5.0,
                "is_user_active": 1,
            },
            "os_events": [],
        },
    }

    batch = client.build_batch(fake_tick)

    # Validate against server's Pydantic model
    payload_obj = ContextPayload(**batch)
    assert payload_obj.device_id == "laptop-b3"
    assert len(payload_obj.process_samples) == 1
    assert len(payload_obj.connection_events) == 1
    assert payload_obj.context is not None

    iso_regex = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
    assert iso_regex.match(batch["ts"])
    assert iso_regex.match(batch["process_samples"][0]["ts"])
    assert iso_regex.match(batch["connection_events"][0]["ts"])
    assert iso_regex.match(batch["context"]["ts"])


def test_b3_3_context_client_post_retries_and_drops_on_failure_no_key_logged(caplog):
    """
    B3.3: post(batch) uses requests, timeout, bounded retries with backoff,
    key never logged; failed post is counted and DROPPED (no spool).
    """
    import logging
    from unittest.mock import MagicMock
    from telemetry.context_client import ContextClient

    api_key_secret = "super_secret_token_never_log_me"
    client = ContextClient(
        server_url="http://127.0.0.1:8000",
        api_key=api_key_secret,
        device_id="laptop-b3",
        max_retries=3,
        timeout=1.0,
    )

    batch = {"device_id": "laptop-b3", "ts": "2026-10-19T01:00:00Z", "process_samples": []}

    mock_post = MagicMock(side_effect=Exception("Connection refused"))
    with patch("requests.post", mock_post):
        with caplog.at_level(logging.DEBUG):
            result = client.post(batch)

    assert result is False
    assert client.failed_posts == 1
    # Check bounded retries took place (3 attempts)
    assert mock_post.call_count == 3
    # Check api_key is NEVER logged
    for record in caplog.records:
        assert api_key_secret not in record.message


def test_b3_3_context_runner_tick_once_consent_gated_and_posts_heartbeat():
    """
    B3.3: ContextRunner(manager, client, interval_s=15).tick_once():
    consent-gated collect_tick -> post batch -> post collector_heartbeat event
    with notes {"connection_events": bool, "os_events": false}.
    """
    from unittest.mock import MagicMock
    from telemetry.context_runner import ContextRunner
    from telemetry.collectors import CollectorManager, FakeProcessCollector, FakeConnectionCollector, ConsentGate

    # Case 1: Consent not granted
    gate_no = ConsentGate(no_flag=True)
    mgr_no = CollectorManager(consent_gate=gate_no)
    client_mock = MagicMock()
    runner_no = ContextRunner(manager=mgr_no, client=client_mock, interval_s=15)

    res_no = runner_no.tick_once()
    assert res_no["status"] == "refused_no_consent"
    assert client_mock.post.call_count == 0
    assert client_mock.post_heartbeat.call_count == 0

    # Case 2: Consent granted
    gate_yes = MagicMock()
    gate_yes.check_consent.return_value = True
    mgr_yes = CollectorManager(
        process_collector=FakeProcessCollector(),
        connection_collector=FakeConnectionCollector(),
        consent_gate=gate_yes,
    )
    client_mock.reset_mock()
    client_mock.build_batch.return_value = {"device_id": "laptop-b3", "process_samples": []}
    client_mock.post.return_value = True

    runner_yes = ContextRunner(manager=mgr_yes, client=client_mock, interval_s=15)
    res_yes = runner_yes.tick_once()
    assert res_yes["status"] == "ok"
    assert client_mock.post.call_count == 1
    assert client_mock.post_heartbeat.call_count == 1
    hb_call = client_mock.post_heartbeat.call_args
    assert hb_call[1]["notes"]["os_events"] is False
    assert isinstance(hb_call[1]["notes"]["connection_events"], bool)


def test_b3_3_context_runner_cli_refuses_exit_2_without_consent(tmp_path):
    """
    B3.3: `python -m telemetry.context_runner`: --dry-run uses Fake collectors
    and prints one payload; live mode REFUSES (exit code 2) unless consent.json
    exists via ConsentGate.
    """
    import pytest
    from telemetry.context_runner import main

    # Live mode without consent.json must exit with code 2
    with pytest.raises(SystemExit) as exc_info:
        main(["--agent-dir", str(tmp_path)])
    assert exc_info.value.code == 2

    # --dry-run must succeed (exit 0 or return cleanly) and print payload
    with patch("builtins.print") as mock_print:
        exit_code = main(["--dry-run"])
        assert exit_code == 0 or exit_code is None
        assert mock_print.called


# ==============================================================================
# B3.4: measure_collector_overhead Refusal Test
# ==============================================================================

def test_b3_4_measure_collector_overhead_refuses_without_consent(tmp_path):
    """
    B3.4: tools/measure_collector_overhead.py refuses without consent.json.
    Unit-test the refusal without running live measurements.
    """
    import importlib.util
    import pytest
    from pathlib import Path

    script_path = Path("tools") / "measure_collector_overhead.py"
    assert script_path.exists(), f"Expected {script_path} to exist"

    spec = importlib.util.spec_from_file_location("measure_collector_overhead", script_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    # Calling main without consent.json in tmp_path must exit with code 2
    with pytest.raises(SystemExit) as exc_info:
        mod.main(["--agent-dir", str(tmp_path)])
    assert exc_info.value.code == 2


# ==============================================================================
# C1: LiveProcessCollector Fidelity & IO Rate Tests
# ==============================================================================

def test_c1_live_process_collector_uses_proc_info_not_as_dict():
    """
    C1: Use proc.info from process_iter(attrs=...). Do NOT call as_dict again.
    Test with a fake psutil that counts cpu_percent calls: exactly 1 per process per tick.
    """
    import sys
    from types import SimpleNamespace
    from telemetry.collectors_live import LiveProcessCollector

    collector = LiveProcessCollector(own_pid=999999)

    class FakeProc:
        def __init__(self, pid, name, ctime):
            self._as_dict_called = 0
            self.info = {
                "pid": pid,
                "name": name,
                "create_time": ctime,
                "cpu_percent": 15.0,
                "memory_info": SimpleNamespace(rss=1024 * 1024 * 50),
                "io_counters": SimpleNamespace(read_bytes=1000, write_bytes=2000),
                "exe": "C:\\Program Files\\app.exe",
            }

        def as_dict(self, *args, **kwargs):
            self._as_dict_called += 1
            return self.info

    p1 = FakeProc(101, "proc1.exe", 100.0)
    p2 = FakeProc(102, "proc2.exe", 100.0)

    class FakePsutil:
        class NoSuchProcess(Exception): pass
        class AccessDenied(Exception): pass
        class ZombieProcess(Exception): pass

        @staticmethod
        def process_iter(attrs=None, ad_value=None):
            return [p1, p2]

    with patch.dict(sys.modules, {"psutil": FakePsutil}):
        samples = collector.collect()

    assert len(samples) == 2
    assert p1._as_dict_called == 0, "proc.as_dict was called instead of using proc.info"
    assert p2._as_dict_called == 0, "proc.as_dict was called instead of using proc.info"


def test_c1_io_counters_rate_calculation_and_pruning():
    """
    C1: psutil io counters are cumulative.
    Keep state per (pid, create_time): previous (read, write, monotonic_time).
    Emit bytes/second = delta/dt; negative delta (counter reset) -> 0.0;
    first sight -> 0.0; prune state for processes no longer seen.
    """
    import sys
    from types import SimpleNamespace
    from telemetry.collectors_live import LiveProcessCollector

    collector = LiveProcessCollector(own_pid=999999)

    class MockProc:
        def __init__(self, pid, ctime, r_bytes, w_bytes):
            self.info = {
                "pid": pid,
                "name": f"proc_{pid}.exe",
                "create_time": ctime,
                "cpu_percent": 5.0,
                "memory_info": SimpleNamespace(rss=1024 * 1024 * 10),
                "io_counters": SimpleNamespace(read_bytes=r_bytes, write_bytes=w_bytes),
                "exe": "C:\\Program Files\\test.exe",
            }

    class MockPsutil:
        class NoSuchProcess(Exception): pass
        class AccessDenied(Exception): pass
        class ZombieProcess(Exception): pass

        def __init__(self, procs):
            self._procs = procs

        def process_iter(self, attrs=None, ad_value=None):
            return self._procs

    # Tick 1: First sight at t=10.0
    p1 = MockProc(201, 100.0, 5000, 10000)
    p2 = MockProc(202, 100.0, 2000, 4000)
    ps1 = MockPsutil([p1, p2])

    with patch("time.monotonic", return_value=10.0), patch.dict(sys.modules, {"psutil": ps1}):
        tick1 = collector.collect()

    by_pid1 = {s["pid"]: s for s in tick1}
    assert by_pid1[201]["read_bytes_rate"] == 0.0
    assert by_pid1[201]["write_bytes_rate"] == 0.0
    assert by_pid1[202]["read_bytes_rate"] == 0.0
    assert by_pid1[202]["write_bytes_rate"] == 0.0

    # Internal state holds 2 processes
    assert hasattr(collector, "_io_state"), "collector does not track _io_state"
    assert len(collector._io_state) == 2

    # Tick 2: Second tick at t=12.0 (dt = 2.0s)
    # p1: read +2000 (rate 1000.0/s), write +1000 (rate 500.0/s)
    # p2: counter reset (read drops to 500, write drops to 1000) -> rates 0.0
    # p3: new process (first sight) -> rates 0.0
    p1_tick2 = MockProc(201, 100.0, 7000, 11000)
    p2_tick2 = MockProc(202, 100.0, 500, 1000)  # reset
    p3_tick2 = MockProc(203, 100.0, 3000, 3000)  # first sight
    ps2 = MockPsutil([p1_tick2, p2_tick2, p3_tick2])

    with patch("time.monotonic", return_value=12.0), patch.dict(sys.modules, {"psutil": ps2}):
        tick2 = collector.collect()

    by_pid2 = {s["pid"]: s for s in tick2}
    assert by_pid2[201]["read_bytes_rate"] == 1000.0
    assert by_pid2[201]["write_bytes_rate"] == 500.0
    # Negative delta (counter reset) -> 0.0
    assert by_pid2[202]["read_bytes_rate"] == 0.0
    assert by_pid2[202]["write_bytes_rate"] == 0.0
    # First sight for p3 -> 0.0
    assert by_pid2[203]["read_bytes_rate"] == 0.0
    assert by_pid2[203]["write_bytes_rate"] == 0.0

    # Tick 3: Only p3 is seen; p1 and p2 must be pruned from state
    p3_tick3 = MockProc(203, 100.0, 5000, 7000)
    ps3 = MockPsutil([p3_tick3])

    with patch("time.monotonic", return_value=14.0), patch.dict(sys.modules, {"psutil": ps3}):
        tick3 = collector.collect()

    assert len(collector._io_state) == 1
    assert (203, 100.0) in collector._io_state
    assert (201, 100.0) not in collector._io_state
    assert (202, 100.0) not in collector._io_state


def test_c2_signature_resolver():
    """
    C2: signature_status via SignatureResolver.
    Windows PowerShell Get-AuthenticodeSignature through subprocess with argument list
    (never shell=True, never string interpolation of path), timeout, background thread
    off tick path, cached per (path, size, mtime), vocabulary recognized by triage
    ('signed', 'microsoft', 'unsigned', 'invalid', 'unknown'), 'unknown' until resolved
    or on error. Injected fake runner.
    """
    from telemetry.collectors_live import SignatureResolver
    import subprocess
    import time
    from unittest.mock import MagicMock

    commands_executed = []

    def fake_runner(cmd, timeout=3.0, **kwargs):
        commands_executed.append((cmd, timeout))
        # Verify no shell=True and path is passed
        assert isinstance(cmd, list), "cmd must be an argument list, not string"
        env = kwargs.get("env") or {}
        path = env.get("TELEMETRY_SIG_PATH") or cmd[-1]
        if "valid_ms" in path:
            return subprocess.CompletedProcess(cmd, 0, stdout="microsoft\n", stderr="")
        elif "valid_3rd" in path:
            return subprocess.CompletedProcess(cmd, 0, stdout="signed\n", stderr="")
        elif "unsigned" in path:
            return subprocess.CompletedProcess(cmd, 0, stdout="unsigned\n", stderr="")
        elif "tampered" in path:
            return subprocess.CompletedProcess(cmd, 0, stdout="invalid\n", stderr="")
        elif "crash" in path:
            raise subprocess.SubprocessError("Fake runner error")
        return subprocess.CompletedProcess(cmd, 0, stdout="garbage_output\n", stderr="")

    resolver = SignatureResolver(runner=fake_runner, timeout=2.0)

    # Mock file stats
    def fake_stat(p):
        return (p, 1024, 123456.0)

    resolver.get_file_stat = fake_stat

    # First call: off tick path -> returns "unknown" while background thread runs
    res1 = resolver.get_signature_status("C:\\bin\\valid_ms.exe")
    assert res1 in ("unknown", "microsoft")

    # Wait briefly for background thread to resolve
    for _ in range(50):
        if resolver.get_signature_status("C:\\bin\\valid_ms.exe") == "microsoft":
            break
        time.sleep(0.02)
    assert resolver.get_signature_status("C:\\bin\\valid_ms.exe") == "microsoft"

    # Verify command structure: argument list, path passed via environment variable (never in argv)
    last_cmd, _ = commands_executed[-1]
    assert last_cmd[0] == "powershell.exe"
    assert "-Command" in last_cmd
    assert "C:\\bin\\valid_ms.exe" not in last_cmd

    # Cache hit: stat unchanged -> runner not called again for same file
    call_count = len(commands_executed)
    assert resolver.get_signature_status("C:\\bin\\valid_ms.exe") == "microsoft"
    assert len(commands_executed) == call_count

    # Test third-party signed
    resolver.get_signature_status("C:\\bin\\valid_3rd.exe")
    for _ in range(50):
        if resolver.get_signature_status("C:\\bin\\valid_3rd.exe") == "signed":
            break
        time.sleep(0.02)
    assert resolver.get_signature_status("C:\\bin\\valid_3rd.exe") == "signed"

    # Test unsigned
    resolver.get_signature_status("C:\\bin\\unsigned.exe")
    for _ in range(50):
        if resolver.get_signature_status("C:\\bin\\unsigned.exe") == "unsigned":
            break
        time.sleep(0.02)
    assert resolver.get_signature_status("C:\\bin\\unsigned.exe") == "unsigned"

    # Test invalid / tampered
    resolver.get_signature_status("C:\\bin\\tampered.exe")
    for _ in range(50):
        if resolver.get_signature_status("C:\\bin\\tampered.exe") == "invalid":
            break
        time.sleep(0.02)
    assert resolver.get_signature_status("C:\\bin\\tampered.exe") == "invalid"

    # Test error / crash -> unknown
    resolver.get_signature_status("C:\\bin\\crash.exe")
    for _ in range(50):
        if resolver.get_signature_status("C:\\bin\\crash.exe") == "unknown":
            break
        time.sleep(0.02)
    assert resolver.get_signature_status("C:\\bin\\crash.exe") == "unknown"

    resolver.shutdown(wait=True)


def test_c2_process_enrichment_fields():
    """
    C2: category via catalog lookup; parent_name via psutil parent chain (depth <= 8);
    spawn_user_active default 0 (documented); ancestor_interactive stopped due to
    catalog/triage ambiguity; exe_hash via lazy hasher.
    """
    import sys
    from types import SimpleNamespace
    from unittest.mock import patch, MagicMock
    from telemetry.collectors_live import LiveProcessCollector

    class MockParent:
        def __init__(self, name):
            self._name = name
        def name(self):
            return self._name
        def parent(self):
            return None

    class MockProc:
        def __init__(self, pid, name, exe_path, parent_proc=None):
            self._parent = parent_proc
            self.info = {
                "pid": pid,
                "name": name,
                "create_time": 100.0,
                "cpu_percent": 12.0,
                "memory_info": SimpleNamespace(rss=1024 * 1024 * 50),
                "io_counters": SimpleNamespace(read_bytes=1000, write_bytes=2000),
                "exe": exe_path,
            }
        def parent(self):
            return self._parent

    class MockPsutil:
        class NoSuchProcess(Exception): pass
        class AccessDenied(Exception): pass
        class ZombieProcess(Exception): pass

        def __init__(self, procs):
            self._procs = procs

        def process_iter(self, attrs=None, ad_value=None):
            return self._procs

    p_browser = MockProc(301, "chrome.exe", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", MockParent("explorer.exe"))
    p_os = MockProc(302, "svchost.exe", "C:\\Windows\\System32\\svchost.exe", MockParent("services.exe"))
    p_unknown = MockProc(303, "custom_worker.exe", "C:\\opt\\worker.exe", None)

    collector = LiveProcessCollector(own_pid=999999)

    with patch.dict(sys.modules, {"psutil": MockPsutil([p_browser, p_os, p_unknown])}):
        samples = collector.collect()

    by_pid = {s["pid"]: s for s in samples}

    # Browser process: category 'browser', parent 'explorer.exe'
    assert by_pid[301]["category"] == "browser"
    assert by_pid[301]["parent_name"] == "explorer.exe"
    assert by_pid[301]["spawn_user_active"] == 0
    assert by_pid[301].get("ancestor_interactive") is True
    assert "signature_status" in by_pid[301]
    assert "exe_hash" in by_pid[301]

    # OS maintenance process: category 'os_maintenance', parent 'services.exe'
    assert by_pid[302]["category"] == "os_maintenance"
    assert by_pid[302]["parent_name"] == "services.exe"
    assert by_pid[302].get("ancestor_interactive") is False

    # Unknown custom app: category None, parent None
    assert by_pid[303]["category"] is None
    assert by_pid[303]["parent_name"] is None
    assert by_pid[303].get("ancestor_interactive") is None


def test_c2_sample_build_batch_server_payload_validation():
    """
    C2: sample -> ContextClient.build_batch -> server ContextPayload validates
    and carries every field the collector can supply (no silent 'unknown' defaults).
    """
    from telemetry.context_client import ContextClient
    from telemetry.server import ContextPayload

    # An enriched sample from collector
    enriched_sample = {
        "pid": 450,
        "create_time": 100.0,
        "name": "chrome.exe",
        "cpu_pct": 15.5,
        "memory_mb": 128.0,
        "read_bytes_rate": 500.0,
        "write_bytes_rate": 250.0,
        "exe_class": "program_files",
        "category": "browser",
        "parent_name": "explorer.exe",
        "ancestor_interactive": None,
        "spawn_user_active": 0,
        "signature_status": "signed",
        "exe_hash": "abcdef1234567890",
    }

    client = ContextClient(device_id="test-dev")
    batch = client.build_batch({"process_samples": [enriched_sample]})

    # ContextPayload must parse and validate without error
    payload = ContextPayload(**batch)
    assert len(payload.process_samples) == 1
    ps = payload.process_samples[0]

    assert ps.pid == 450
    assert ps.name == "chrome.exe"
    assert ps.cpu_pct == 15.5
    assert ps.memory_mb == 128.0
    assert ps.read_bytes_rate == 500.0
    assert ps.write_bytes_rate == 250.0
    assert ps.exe_class == "program_files"  # Not a silent 'unknown' default
    assert ps.category == "browser"
    assert ps.parent_name == "explorer.exe"
    assert ps.ancestor_interactive is None
    assert ps.spawn_user_active == 0
    assert ps.signature_status == "signed"
    assert ps.exe_hash == "abcdef1234567890"


def test_c3_live_manager_contains_no_fakes():
    """
    C3: Live runner must never use Fakes.
    Assert by type that the live manager contains no class named Fake*.
    """
    from telemetry.context_runner import create_live_collector_manager
    from telemetry.collectors_live import (
        LiveProcessCollector,
        LiveConnectionCollector,
        LiveContextCollector,
        NullOsEventCollector,
    )

    manager = create_live_collector_manager()

    collectors = [
        manager.process_collector,
        manager.connection_collector,
        manager.context_collector,
        manager.os_collector,
    ]

    for c in collectors:
        c_name = type(c).__name__
        assert not c_name.startswith("Fake"), f"Live collector must not be a Fake: {c_name}"
        assert "Fake" not in c_name, f"Live collector must not contain 'Fake' in class name: {c_name}"

    assert isinstance(manager.process_collector, LiveProcessCollector)
    assert isinstance(manager.connection_collector, LiveConnectionCollector)
    assert isinstance(manager.context_collector, LiveContextCollector)
    assert isinstance(manager.os_collector, NullOsEventCollector)


def test_c3_live_context_collector_and_null_os_collector():
    """
    C3: LiveContextCollector collects foreground process NAME and user idle seconds only
    via ctypes user32/kernel32 (monkeypatched, no real Win32 call), NO window title,
    NO cmdline. Non-Windows: context unavailable (counted), never faked.
    NullOsEventCollector: returns [], reports unavailable so heartbeat os_events stays false.
    """
    import sys
    from unittest.mock import MagicMock, patch
    from telemetry.collectors_live import LiveContextCollector, NullOsEventCollector

    # 1. NullOsEventCollector
    null_os = NullOsEventCollector()
    assert null_os.collect() == []
    test_res = null_os.self_test()
    assert test_res["status"] is None, "NullOsEventCollector must report status None (unavailable)"
    assert test_res.get("error") is not None

    # 2. LiveContextCollector with injected/mocked Win32 ctypes
    mock_user32 = MagicMock()
    mock_kernel32 = MagicMock()

    # Mock GetForegroundWindow -> hwnd=100
    mock_user32.GetForegroundWindow.return_value = 100

    # Mock GetWindowThreadProcessId -> writes pid 1234
    def fake_get_window_pid(hwnd, byref_pid):
        byref_pid._obj.value = 1234
        return 1
    mock_user32.GetWindowThreadProcessId.side_effect = fake_get_window_pid

    # Mock GetLastInputInfo -> lii.dwTime = 100_000
    def fake_get_last_input(byref_lii):
        byref_lii._obj.dwTime = 100_000
        return 1
    mock_user32.GetLastInputInfo.side_effect = fake_get_last_input

    # Mock GetTickCount -> 105_000 (5 seconds idle)
    mock_kernel32.GetTickCount.return_value = 105_000

    class MockPsutilProc:
        def __init__(self, pid):
            self.pid = pid
        def name(self):
            return "notepad.exe"

    class MockPsutil:
        Process = MockPsutilProc

    collector = LiveContextCollector(user32=mock_user32, kernel32=mock_kernel32)

    with patch.dict(sys.modules, {"psutil": MockPsutil}):
        ctx = collector.collect()

    assert ctx["foreground_pid"] == 1234
    assert ctx["foreground_process"] == "notepad.exe"
    assert ctx["user_idle_s"] == 5.0
    assert ctx["is_user_active"] == 1

    # CRITICAL: NO window title, NO cmdline fields allowed!
    assert "window_title" not in ctx
    assert "title" not in ctx
    assert "cmdline" not in ctx
    assert "command_line" not in ctx

    # Test non-Windows / unavailable path: counted, never faked
    non_win_collector = LiveContextCollector(user32=None, kernel32=None)
    with patch("sys.platform", "linux"):
        res = non_win_collector.collect()
        assert res["foreground_process"] is None
        assert res["user_idle_s"] is None
        assert non_win_collector.unavailable_count > 0


def test_c3_api_key_from_env_and_flag_warning_never_logged():
    """
    C3: API key from env TELEMETRY_API_KEY; --api-key flag still works but warns
    it is visible in process listings. Key is never printed or logged.
    """
    import os
    import warnings
    from unittest.mock import patch
    import io
    from telemetry.context_runner import main

    secret_key = "super-secret-key-xyz-987"

    # 1. From environment variable
    with patch.dict(os.environ, {"TELEMETRY_API_KEY": secret_key}), \
         patch("sys.stdout", new_callable=io.StringIO) as mock_stdout, \
         patch("sys.stderr", new_callable=io.StringIO) as mock_stderr:
        # Run with dry-run
        ret = main(["--dry-run"])
        assert ret == 0
        stdout_val = mock_stdout.getvalue()
        stderr_val = mock_stderr.getvalue()
        assert secret_key not in stdout_val, "API key was leaked in stdout!"
        assert secret_key not in stderr_val, "API key was leaked in stderr!"

    # 2. From --api-key flag: must warn about process listing visibility
    flag_key = "flag-secret-key-abc-123"
    with warnings.catch_warnings(record=True) as recorded_warnings, \
         patch("sys.stdout", new_callable=io.StringIO) as mock_stdout, \
         patch("sys.stderr", new_callable=io.StringIO) as mock_stderr:
        warnings.simplefilter("always")
        ret = main(["--dry-run", "--api-key", flag_key])
        assert ret == 0

        # Assert warning emitted
        has_warning = any("visible in process listings" in str(w.message).lower() for w in recorded_warnings)
        assert has_warning, "Expected warning about --api-key visibility in process listings"

        # Assert key never printed
        assert flag_key not in mock_stdout.getvalue(), "Flag API key was leaked in stdout!"
        assert flag_key not in mock_stderr.getvalue(), "Flag API key was leaked in stderr!"


def test_c6_b3_notes_section_3_unverified():
    """
    C6: B3_NOTES.md section 3: replace the memory alignment claim with
    "UNVERIFIED - open item", and list what is verified vs unverified.
    """
    notes_path = Path(__file__).resolve().parents[1] / "B3_NOTES.md"
    assert notes_path.exists(), f"B3_NOTES.md not found at {notes_path}"

    content = notes_path.read_text(encoding="utf-8")
    assert "## 3. Metric Name and Unit Alignment Check" in content

    # Find section 3
    sec3_start = content.index("## 3. Metric Name and Unit Alignment Check")
    sec3_text = content[sec3_start:]

    assert "UNVERIFIED - open item" in sec3_text, "Section 3 must label memory alignment claim as 'UNVERIFIED - open item'"
    assert "Verified" in sec3_text, "Section 3 must list verified items"
    assert "Unverified" in sec3_text, "Section 3 must list unverified items"


def test_d2_signature_resolver_retry_backoff_and_clock(tmp_path: Path):
    """
    D2: Do not cache timeouts or errors permanently.
    Use retry with backoff (60 s, then 5 min, max 3 attempts), after which it stays unknown.
    Test with an injected clock.
    """
    from telemetry.collectors_live import SignatureResolver
    import subprocess

    dummy_file = tmp_path / "dummy.exe"
    dummy_file.write_bytes(b"MZdummybinary")
    dummy_path = str(dummy_file)

    current_time = [1000.0]
    fake_clock = lambda: current_time[0]

    call_count = [0]
    def failing_runner(cmd, timeout=3.0):
        call_count[0] += 1
        raise subprocess.TimeoutExpired(cmd=cmd, timeout=timeout)

    resolver = SignatureResolver(runner=failing_runner, timeout=1.0, clock=fake_clock)

    # First attempt triggered
    stat = resolver.get_file_stat(dummy_path)
    assert stat is not None
    # Resolve first attempt synchronously to inspect state
    resolver._resolve(stat)
    assert call_count[0] == 1
    # Status should not be permanently cached; retry should be scheduled
    assert resolver._retry_state[stat]["attempts"] == 1
    assert resolver._retry_state[stat]["next_retry"] == 1000.0 + 60.0

    # Before 60s: status remains unknown, no retry submitted
    current_time[0] = 1030.0
    status_early = resolver.get_signature_status(dummy_path)
    assert status_early == "unknown"
    assert call_count[0] == 1

    # At 60s (current_time=1061.0): second attempt
    current_time[0] = 1061.0
    resolver._resolve(stat)
    assert call_count[0] == 2
    assert resolver._retry_state[stat]["attempts"] == 2
    assert resolver._retry_state[stat]["next_retry"] == 1061.0 + 300.0

    # Before 5 min (current_time=1200.0): no retry
    current_time[0] = 1200.0
    status_early2 = resolver.get_signature_status(dummy_path)
    assert status_early2 == "unknown"
    assert call_count[0] == 2

    # After 5 min (current_time=1362.0): third attempt
    current_time[0] = 1362.0
    resolver._resolve(stat)
    assert call_count[0] == 3
    # Max 3 attempts reached: now stays unknown permanently in _cache
    assert stat in resolver._cache
    assert resolver._cache[stat] == "unknown"

    # Future queries stay unknown without new runner calls
    current_time[0] = 5000.0
    status_final = resolver.get_signature_status(dummy_path)
    assert status_final == "unknown"
    assert call_count[0] == 3
    resolver.shutdown(wait=False)


def test_d2_signature_resolver_command_binding_and_arg_list(tmp_path: Path):
    """
    Updated for E1: path is passed via TELEMETRY_SIG_PATH in env, never in argv.
    """
    from telemetry.collectors_live import SignatureResolver

    captured_calls = []
    def spy_runner(cmd, timeout=3.0, **kwargs):
        captured_calls.append((cmd, kwargs.get("env")))
        class DummyRes:
            stdout = "signed\n"
        return DummyRes()

    resolver = SignatureResolver(runner=spy_runner)
    dummy_file = tmp_path / "test_target.exe"
    dummy_file.write_bytes(b"MZfakebinary")
    dummy_path = str(dummy_file)

    stat = resolver.get_file_stat(dummy_path)
    resolver._resolve(stat)

    assert len(captured_calls) == 1
    cmd, env = captured_calls[0]

    # Path must NOT be in argv
    assert dummy_path not in cmd
    assert env is not None and env.get("TELEMETRY_SIG_PATH") == dummy_path
    resolver.shutdown(wait=False)


def test_e1_signature_resolver_nonblocking_on_event(tmp_path: Path):
    """
    E1: A runner that blocks on an Event never blocks get_signature_status.
    """
    import threading
    import time
    from telemetry.collectors_live import SignatureResolver

    evt = threading.Event()
    def blocking_runner(cmd, timeout=3.0, **kwargs):
        evt.wait(timeout=10.0)
        class Res:
            stdout = "signed\n"
        return Res()

    resolver = SignatureResolver(runner=blocking_runner, max_workers=2)
    dummy_file = tmp_path / "test_block.exe"
    dummy_file.write_bytes(b"MZfakebinary")
    dummy_path = str(dummy_file)

    t0 = time.time()
    status = resolver.get_signature_status(dummy_path)
    elapsed = time.time() - t0

    assert status == "unknown"
    assert elapsed < 0.5, "get_signature_status must not block on runner Event"
    evt.set()
    resolver.shutdown(wait=False)


def test_e1_signature_resolver_hung_worker_does_not_stop_other_paths(tmp_path: Path):
    """
    E1: A hung worker does not stop other paths from resolving.
    """
    import threading
    import time
    from telemetry.collectors_live import SignatureResolver

    hang_evt = threading.Event()
    def hanging_runner(cmd, timeout=3.0, **kwargs):
        env = kwargs.get("env") or {}
        sig_path = env.get("TELEMETRY_SIG_PATH") or (cmd[-1] if cmd else "")
        if "hung" in str(sig_path):
            hang_evt.wait(timeout=10.0)
        class Res:
            stdout = "Valid\nCN=Foo, O=SomeOrg\n"
        return Res()

    resolver = SignatureResolver(runner=hanging_runner, max_workers=2)
    f_hung = tmp_path / "hung.exe"
    f_hung.write_bytes(b"MZfake1")
    f_normal = tmp_path / "normal.exe"
    f_normal.write_bytes(b"MZfake2")

    resolver.get_signature_status(str(f_hung))
    resolver.get_signature_status(str(f_normal))

    deadline = time.time() + 3.0
    resolved = "unknown"
    while time.time() < deadline:
        resolved = resolver.get_signature_status(str(f_normal))
        if resolved != "unknown":
            break
        time.sleep(0.05)

    hang_evt.set()
    resolver.shutdown(wait=False)
    assert resolved in ("signed", "microsoft"), f"f_normal should resolve even if first worker hung, got {resolved}"


def test_e1_signature_resolver_process_exit():
    """
    E1: A subprocess that creates a resolver with a hung fake runner
    exits on its own within 10 s (daemon threads on queue, no ThreadPoolExecutor hang).
    """
    import subprocess
    import sys
    import time

    snippet = (
        "import threading, sys, os, time\n"
        "from telemetry.collectors_live import SignatureResolver\n"
        "evt = threading.Event()\n"
        "def hung_runner(cmd, timeout=3.0, **kwargs):\n"
        "    evt.wait(timeout=30.0)\n"
        "r = SignatureResolver(runner=hung_runner, max_workers=2)\n"
        "r.get_signature_status(sys.executable)\n"
        "time.sleep(0.1)\n"
        "sys.exit(0)\n"
    )

    t0 = time.time()
    res = subprocess.run(
        [sys.executable, "-c", snippet],
        timeout=10,
        capture_output=True,
        text=True,
    )
    elapsed = time.time() - t0
    assert res.returncode == 0
    assert elapsed < 10.0


def test_e1_signature_resolver_path_in_env_not_in_argv(tmp_path: Path):
    """
    E1: A path containing a space, a semicolon, a quote and a dollar sign
    is passed through unchanged via the environment and never appears in the argv list.
    """
    from telemetry.collectors_live import SignatureResolver

    captured = []
    def spy_runner(cmd, timeout=3.0, **kwargs):
        captured.append({"cmd": cmd, "env": kwargs.get("env")})
        class Res:
            stdout = "Valid\nCN=Test, O=SomeOrg\n"
        return Res()

    resolver = SignatureResolver(runner=spy_runner)
    tricky_name = "test ; ' $ test.exe"
    dummy_file = tmp_path / tricky_name
    dummy_file.write_bytes(b"MZfakebinary")
    dummy_path = str(dummy_file)

    stat = resolver.get_file_stat(dummy_path)
    assert stat is not None
    resolver._resolve(stat)

    assert len(captured) == 1
    call_info = captured[0]
    cmd = call_info["cmd"]
    env = call_info["env"]

    # Must NOT appear anywhere in argv list
    assert dummy_path not in cmd
    for arg in cmd:
        assert tricky_name not in arg
        assert "test ;" not in arg

    # Must be in environment variable TELEMETRY_SIG_PATH
    assert env is not None, "Runner must receive env dict with TELEMETRY_SIG_PATH"
    assert env.get("TELEMETRY_SIG_PATH") == dummy_path

    # Command must reference $env:TELEMETRY_SIG_PATH and LiteralPath
    cmd_str = " ".join(cmd)
    assert "$env:TELEMETRY_SIG_PATH" in cmd_str
    assert "-literalpath" in cmd_str.lower()
    resolver.shutdown(wait=False)


def test_d2_signature_resolver_exact_microsoft_matching(tmp_path: Path):
    """
    D2: Match Microsoft exactly: parse the certificate subject, require
    O=Microsoft Corporation (case-insensitive, exact attribute) and Status Valid.
    Test that a subject like "CN=Evil, OU=Not Microsoft Partner" yields signed, not microsoft.
    """
    from telemetry.collectors_live import parse_subject_for_microsoft, SignatureResolver

    # Direct parser check
    assert parse_subject_for_microsoft("CN=Evil, OU=Not Microsoft Partner") is False
    assert parse_subject_for_microsoft("CN=Evil, O=Not Microsoft") is False
    assert parse_subject_for_microsoft("CN=Microsoft Corporation, OU=Evil") is False
    assert parse_subject_for_microsoft("CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US") is True
    assert parse_subject_for_microsoft("o=microsoft corporation") is True
    assert parse_subject_for_microsoft("O=Microsoft Corporation") is True

    # Runner integration check
    def make_runner(subj, status="Valid"):
        def mock_run(cmd, timeout=3.0):
            class Res:
                stdout = "microsoft\n" if (status == "Valid" and parse_subject_for_microsoft(subj)) else ("signed\n" if status == "Valid" else "unsigned\n")
            return Res()
        return mock_run

    dummy_file = tmp_path / "fake.exe"
    dummy_file.write_bytes(b"MZtest")
    stat = (str(dummy_file), 10, 100.0)

    # Evil subject with Microsoft in OU must yield signed, NOT microsoft
    r_evil = SignatureResolver(runner=make_runner("CN=Evil, OU=Not Microsoft Partner"))
    r_evil._resolve(stat)
    assert r_evil._cache[stat] == "signed"
    r_evil.shutdown(wait=False)

    # Valid Microsoft O attribute yields microsoft
    r_ms = SignatureResolver(runner=make_runner("CN=Windows, O=Microsoft Corporation, C=US"))
    r_ms._resolve(stat)
    assert r_ms._cache[stat] == "microsoft"
    r_ms.shutdown(wait=False)


def test_d2_collector_catalog_and_os_process_caching():
    """
    D2: Cache load_catalog() and get_known_os_processes() per collector instance.
    Test that the load count is 1 across 2 ticks of 40 processes.
    """
    from unittest.mock import patch
    from telemetry.collectors_live import LiveProcessCollector

    load_catalog_calls = [0]
    get_known_os_calls = [0]

    def mock_load_catalog(*args, **kwargs):
        load_catalog_calls[0] += 1
        return {"categories": {"browser": {"processes": [{"name": "chrome.exe"}]}}}

    def mock_get_known_os(*args, **kwargs):
        get_known_os_calls[0] += 1
        return {"svchost.exe": {"role": "service_host"}}

    collector = LiveProcessCollector()

    class FakeProc:
        def __init__(self, pid, name):
            self.info = {
                "pid": pid,
                "name": name,
                "create_time": 100.0,
                "cpu_percent": 10.0,
                "memory_info": type("Mem", (), {"rss": 1024 * 1024})(),
                "io_counters": type("IO", (), {"read_bytes": 100, "write_bytes": 100})(),
                "exe": "C:\\Program Files\\app.exe",
            }
        def parent(self):
            return None

    procs = [FakeProc(pid=i + 100, name=f"proc_{i}.exe") for i in range(40)]

    with patch("telemetry.catalog.load_catalog", side_effect=mock_load_catalog), \
         patch("telemetry.catalog.get_known_os_processes", side_effect=mock_get_known_os), \
         patch("psutil.process_iter", return_value=procs):
        # Tick 1: 40 processes
        s1 = collector.collect()
        assert len(s1) == 40

        # Tick 2: 40 processes
        s2 = collector.collect()
        assert len(s2) == 40

    # Load count must be exactly 1 across both ticks
    assert load_catalog_calls[0] == 1, f"Expected 1 load_catalog call, got {load_catalog_calls[0]}"
    assert get_known_os_calls[0] == 1, f"Expected 1 get_known_os_processes call, got {get_known_os_calls[0]}"


def test_d2_lazy_exe_hasher_real_method_and_resilience(tmp_path: Path):
    """
    D2: Use LazyExeHasher's REAL method (see the D0 grep).
    Add a non-mocked test using LazyExeHasher on a tmp file, and a test
    showing that a hasher failure does NOT drop the process sample (exe_hash None, sample kept).
    """
    import hashlib
    from unittest.mock import MagicMock, patch
    from telemetry.triage import LazyExeHasher
    from telemetry.collectors_live import LiveProcessCollector

    # 1. Non-mocked test on tmp file
    content = b"Binary executable test content for real LazyExeHasher testing"
    test_exe = tmp_path / "sample.exe"
    test_exe.write_bytes(content)
    expected_sha256 = hashlib.sha256(content).hexdigest()

    hasher = LazyExeHasher()
    # First tick returns None (non-blocking async)
    h1 = hasher.get_hash_async(str(test_exe))
    assert h1 is None

    # Wait for background thread to complete hashing
    hasher._executor.shutdown(wait=True)

    # Next call returns the real hex digest
    h2 = hasher.get_hash_async(str(test_exe))
    assert h2 == expected_sha256

    # 2. Hasher failure does NOT drop process sample
    failing_hasher = MagicMock()
    failing_hasher.get_hash_async.side_effect = RuntimeError("Disk I/O error during hashing")

    collector = LiveProcessCollector(hasher=failing_hasher)

    class FakeProc:
        info = {
            "pid": 555,
            "name": "resilient.exe",
            "create_time": 200.0,
            "cpu_percent": 15.0,
            "memory_info": type("Mem", (), {"rss": 5 * 1024 * 1024})(),
            "io_counters": type("IO", (), {"read_bytes": 0, "write_bytes": 0})(),
            "exe": "C:\\Program Files\\resilient.exe",
        }
        def parent(self):
            return None

    with patch("psutil.process_iter", return_value=[FakeProc()]):
        samples = collector.collect()

    assert len(samples) == 1, "Process sample must NOT be dropped when hasher fails"
    sample = samples[0]
    assert sample["name"] == "resilient.exe"
    assert sample["exe_hash"] is None, "exe_hash must be None on hasher failure"


def test_d3_live_context_collector_ctypes_signatures_and_ticks():
    """
    D3: Set argtypes and restype on every ctypes call.
    Use GetTickCount64 (restype c_ulonglong), or mask to 32 bits with & 0xFFFFFFFF.
    Fake-kernel32 tests with tick values above 2**31 and above 2**32: idle seconds must
    stay correct, never 0. A negative idle clamps to None, not 0.
    """
    import ctypes
    from ctypes import wintypes
    from unittest.mock import MagicMock, patch
    from telemetry.collectors_live import LiveContextCollector

    # 1. Signatures test: verify argtypes and restype are configured
    mock_user32 = MagicMock()
    mock_kernel32 = MagicMock()

    mock_user32.GetForegroundWindow.return_value = 0
    mock_user32.GetLastInputInfo.return_value = 0

    collector = LiveContextCollector(user32=mock_user32, kernel32=mock_kernel32)
    collector.collect()

    assert mock_user32.GetForegroundWindow.argtypes == []
    assert mock_user32.GetForegroundWindow.restype == wintypes.HWND
    assert mock_user32.GetWindowThreadProcessId.argtypes == [wintypes.HWND, ctypes.POINTER(wintypes.DWORD)]
    assert mock_user32.GetWindowThreadProcessId.restype == wintypes.DWORD
    assert len(mock_user32.GetLastInputInfo.argtypes) == 1
    assert mock_user32.GetLastInputInfo.restype == wintypes.BOOL
    assert mock_kernel32.GetTickCount64.argtypes == []
    assert mock_kernel32.GetTickCount64.restype == ctypes.c_ulonglong

    # 2. Tick values above 2**31: idle seconds must stay correct, never 0
    u32_high31 = MagicMock()
    u32_high31.GetForegroundWindow.return_value = 0
    def fake_input_high31(byref_lii):
        byref_lii._obj.dwTime = (2**31 + 20_000) & 0xFFFFFFFF
        return 1
    u32_high31.GetLastInputInfo.side_effect = fake_input_high31

    k32_high31 = MagicMock()
    k32_high31.GetTickCount64.return_value = 2**31 + 50_000

    col_high31 = LiveContextCollector(user32=u32_high31, kernel32=k32_high31)
    res_high31 = col_high31.collect()
    assert res_high31["user_idle_s"] == 30.0, f"Expected 30.0s idle for tick > 2**31, got {res_high31['user_idle_s']}"
    assert res_high31["user_idle_s"] != 0

    # 3. Tick values above 2**32: idle seconds must stay correct, never 0
    u32_high32 = MagicMock()
    u32_high32.GetForegroundWindow.return_value = 0
    def fake_input_high32(byref_lii):
        byref_lii._obj.dwTime = 35_000
        return 1
    u32_high32.GetLastInputInfo.side_effect = fake_input_high32

    k32_high32 = MagicMock()
    # 3 * 2**32 + 50_000
    k32_high32.GetTickCount64.return_value = (3 * 2**32) + 50_000

    col_high32 = LiveContextCollector(user32=u32_high32, kernel32=k32_high32)
    res_high32 = col_high32.collect()
    assert res_high32["user_idle_s"] == 15.0, f"Expected 15.0s idle for tick > 2**32, got {res_high32['user_idle_s']}"
    assert res_high32["user_idle_s"] != 0

    # 4. Negative idle (dwTime in future): clamps to None, not 0
    u32_neg = MagicMock()
    u32_neg.GetForegroundWindow.return_value = 0
    def fake_input_neg(byref_lii):
        byref_lii._obj.dwTime = 50_000
        return 1
    u32_neg.GetLastInputInfo.side_effect = fake_input_neg

    k32_neg = MagicMock()
    k32_neg.GetTickCount64.return_value = 40_000

    col_neg = LiveContextCollector(user32=u32_neg, kernel32=k32_neg)
    res_neg = col_neg.collect()
    assert res_neg["user_idle_s"] is None, f"Expected None for negative idle, got {res_neg['user_idle_s']}"
    assert res_neg["is_user_active"] is None


def test_d6_process_provenance_ancestor_interactive():
    """
    D6: Named constants INTERACTIVE_ANCESTORS and NON_INTERACTIVE_ROOTS with docstrings.
    ancestor_interactive is True if any ancestor within 8 levels is in INTERACTIVE_ANCESTORS.
    It is False if the chain reaches NON_INTERACTIVE_ROOTS first. Otherwise None.
    The walk must return the first match in order from the nearest ancestor.
    spawn_user_active is left at 0. Test each branch.
    """
    from unittest.mock import patch, MagicMock
    from telemetry.collectors_live import (
        INTERACTIVE_ANCESTORS,
        NON_INTERACTIVE_ROOTS,
        LiveProcessCollector,
    )

    # 1. Constants check
    expected_interactive = {
        "explorer.exe", "cmd.exe", "powershell.exe", "pwsh.exe",
        "windowsterminal.exe", "wt.exe", "code.exe", "conhost.exe"
    }
    expected_non_interactive = {"services.exe", "wininit.exe", "svchost.exe"}
    assert INTERACTIVE_ANCESTORS == expected_interactive
    assert NON_INTERACTIVE_ROOTS == expected_non_interactive

    collector = LiveProcessCollector()

    class FakeProcNode:
        def __init__(self, name: str, parent_node: Optional[FakeProcNode] = None):
            self._name = name
            self._parent = parent_node
        def name(self):
            return self._name
        def parent(self):
            return self._parent

    # Helper to build an ancestor chain
    def make_proc(chain: List[str]):
        curr = None
        for name in reversed(chain):
            curr = FakeProcNode(name, curr)
        return curr

    # Branch 1: Nearest ancestor is in INTERACTIVE_ANCESTORS -> True
    p1 = make_proc(["target.exe", "cmd.exe", "services.exe"])
    assert collector._get_ancestor_interactive(p1) is True

    # Branch 2: Nearest ancestor is in NON_INTERACTIVE_ROOTS -> False
    p2 = make_proc(["target.exe", "svchost.exe", "explorer.exe"])
    assert collector._get_ancestor_interactive(p2) is False

    # Branch 3: Intermediate neutral ancestors, but reaches INTERACTIVE first -> True
    p3 = make_proc(["target.exe", "agent.exe", "worker.exe", "powershell.exe", "services.exe"])
    assert collector._get_ancestor_interactive(p3) is True

    # Branch 4: Intermediate neutral ancestors, but reaches NON_INTERACTIVE first -> False
    p4 = make_proc(["target.exe", "agent.exe", "worker.exe", "services.exe", "cmd.exe"])
    assert collector._get_ancestor_interactive(p4) is False

    # Branch 5: No matching ancestor within chain -> None
    p5 = make_proc(["target.exe", "agent.exe", "custom.exe"])
    assert collector._get_ancestor_interactive(p5) is None

    # Branch 6: Matching ancestor is beyond 8 levels (> 8 levels) -> None
    deep_chain = ["target.exe"] + [f"level_{i}.exe" for i in range(1, 9)] + ["explorer.exe"]
    p6 = make_proc(deep_chain)
    assert collector._get_ancestor_interactive(p6) is None

    # Branch 7: Matching ancestor is exactly at level 8 -> True
    level8_chain = ["target.exe"] + [f"level_{i}.exe" for i in range(1, 8)] + ["explorer.exe"]
    p7 = make_proc(level8_chain)
    assert collector._get_ancestor_interactive(p7) is True

    # 2. Integration with collect(): sample receives ancestor_interactive and spawn_user_active=0
    class FakeCollectedProc:
        def __init__(self, node):
            self.node = node
            self.info = {
                "pid": 9999,
                "name": "worker.exe",
                "create_time": 100.0,
                "cpu_percent": 10.0,
                "memory_info": type("Mem", (), {"rss": 1024 * 1024})(),
                "io_counters": type("IO", (), {"read_bytes": 0, "write_bytes": 0})(),
                "exe": "C:\\Program Files\\worker.exe",
            }
        def parent(self):
            return self.node.parent()

    fake_iter_proc = FakeCollectedProc(p1)
    with patch("psutil.process_iter", return_value=[fake_iter_proc]):
        samples = collector.collect()

    assert len(samples) == 1
    sample = samples[0]
    assert sample["ancestor_interactive"] is True
    assert sample["spawn_user_active"] == 0


def test_e5_live_context_collector_modular_tick_wrap():
    """
    E5: LiveContextCollector uses modular tick arithmetic ((tick - dwTime) & 0xFFFFFFFF)
    to handle 32-bit DWORD wrap correctly.
    """
    from unittest.mock import MagicMock
    from telemetry.collectors_live import LiveContextCollector

    u32 = MagicMock()
    u32.GetForegroundWindow.return_value = 0
    # dwTime near 32-bit max (e.g. 0xFFFFFFF0 = 4294967280)
    def fake_input(byref_lii):
        byref_lii._obj.dwTime = 0xFFFFFFF0
        return 1
    u32.GetLastInputInfo.side_effect = fake_input

    k32 = MagicMock()
    # tick_count wrapped past 0 to 0x20 (32 ms)
    k32.GetTickCount64.return_value = 0x00000020

    col = LiveContextCollector(user32=u32, kernel32=k32)
    res = col.collect()
    # (0x20 - 0xFFFFFFF0) & 0xFFFFFFFF = 48 ms = 0.048 s
    assert res["user_idle_s"] == 0.048, f"Expected 0.048s on 32-bit wrap, got {res['user_idle_s']}"
    assert res["is_user_active"] == 1











