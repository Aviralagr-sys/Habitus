"""
acceptance_v5/test_b2_collectors.py — Acceptance tests for B2 collectors,
consent gate, startup self-test, and collector heartbeat feeding triage source health.
"""

from pathlib import Path
import sqlite3
import json
import pytest

from telemetry.collectors import (
    ConsentGate,
    CollectorManager,
    ProcessCollector,
    ConnectionCollector,
    ContextCollector,
    OsEventCollector,
    FakeProcessCollector,
    FakeConnectionCollector,
    FakeContextCollector,
    FakeOsEventCollector,
    FailingCollector,
)
from telemetry.triage import triage, init_context_db


def test_b2_consent_gate_prints_notice_and_refuses_without_consent(tmp_path: Path, capsys):
    """
    B2: Consent gate prints notice text and refuses to collect without consent.
    Does NOT create consent.json. Refuses collection when consent is absent.
    """
    agent_dir = tmp_path / "agent_dir"
    agent_dir.mkdir(parents=True, exist_ok=True)

    # 1. Initialize ConsentGate without consent
    gate = ConsentGate(agent_dir=agent_dir, accept_flag=False, no_flag=False)

    # 2. check_consent() must return False and print notice text
    has_consent = gate.check_consent(print_notice=True)
    assert has_consent is False, "ConsentGate must refuse without consent"

    captured = capsys.readouterr()
    assert "telemetry" in captured.out.lower() or "consent" in captured.out.lower()
    assert "command line" in captured.out.lower() or "privacy" in captured.out.lower()

    # 3. Ensure consent.json was NOT created
    consent_file = agent_dir / "consent.json"
    assert not consent_file.exists(), "consent.json must NOT be created without explicit accept flag"

    # 4. CollectorManager with gate lacking consent must refuse to collect
    mgr = CollectorManager(
        process_collector=FakeProcessCollector(),
        connection_collector=FakeConnectionCollector(),
        context_collector=FakeContextCollector(),
        os_collector=FakeOsEventCollector(),
        consent_gate=gate,
    )
    result = mgr.collect_tick()
    assert result["consent_granted"] is False
    assert result["data"] is None, "Data collection must be refused when consent is absent"


def test_b2_collector_interfaces_and_names_categories_only():
    """
    B2: Process, connection, context (foreground and tri-state is_user_active) and os_event
    collectors behind interfaces. Names and categories only; no command lines, paths beyond exe_class,
    or free text. Event-log reader deferred.
    """
    fake_procs = [
        {
            "pid": 1234,
            "name": "worker.exe",
            "create_time": 1700000000.0,
            "cpu_pct": 25.0,
            "memory_mb": 120.0,
            "read_bytes_rate": 1024.0,
            "write_bytes_rate": 2048.0,
            "exe_class": "program_files",
            "category": "worker",
            "signature_status": "signed",
            "parent_name": "services.exe",
            "ancestor_interactive": 0,
            "spawn_user_active": 0,
            # Prohibited fields that must be stripped / rejected
            "cmdline": ["worker.exe", "--secret-token", "xyz"],
            "full_path": r"C:\Program Files\App\worker.exe",
            "free_text": "Sensitive description",
        }
    ]
    fake_conns = [
        {
            "pid": 1234,
            "create_time": 1700000000.0,
            "process_name": "worker.exe",
            "remote_ip": "93.184.216.34",
            "remote_port": 443,
            "proto": "tcp",
            "local_port": 54321,
        }
    ]
    fake_ctx = {
        "foreground_pid": 1234,
        "foreground_process": "worker.exe",
        "user_idle_s": 12.5,
        "is_user_active": 1,  # Tri-state: 1 = active, 0 = idle, None = unknown
    }

    class PermissiveConsentGate:
        def check_consent(self, print_notice=False):
            return True

    mgr = CollectorManager(
        process_collector=FakeProcessCollector(samples=fake_procs),
        connection_collector=FakeConnectionCollector(samples=fake_conns),
        context_collector=FakeContextCollector(sample=fake_ctx),
        os_collector=FakeOsEventCollector(),  # Deferred event-log reader
        consent_gate=PermissiveConsentGate(),
    )

    tick = mgr.collect_tick()
    assert tick["consent_granted"] is True
    data = tick["data"]

    # Verify process samples have prohibited fields stripped
    proc = data["process_samples"][0]
    assert proc["name"] == "worker.exe"
    assert proc["category"] == "worker"
    assert proc["exe_class"] == "program_files"
    assert "cmdline" not in proc, "cmdline must NOT be included"
    assert "full_path" not in proc, "full_path beyond exe_class must NOT be included"
    assert "free_text" not in proc, "free_text must NOT be included"

    # Verify context sample has tri-state is_user_active and process name only
    ctx = data["context"]
    assert ctx["foreground_process"] == "worker.exe"
    assert ctx["is_user_active"] in (0, 1, None)
    assert "window_title" not in ctx, "window_title must NOT be included"

    # Verify OS event log reader is deferred (empty list or placeholder)
    assert isinstance(data["os_events"], list)


def test_b2_startup_self_test_records_null_and_counted_error():
    """
    B2: The agent_start startup self-test fields; each collector failure recorded
    as null plus a counted error.
    """
    class PermissiveConsentGate:
        def check_consent(self, print_notice=False):
            return True

    # Inject one working collector and one failing collector
    mgr = CollectorManager(
        process_collector=FakeProcessCollector(),
        connection_collector=FailingCollector(name="connection"),
        context_collector=FakeContextCollector(),
        os_collector=FailingCollector(name="os_events"),
        consent_gate=PermissiveConsentGate(),
    )

    self_test_results = mgr.run_startup_self_test()
    results = self_test_results["self_test"]
    assert results["process"]["status"] == "ok"
    assert results["process"]["error"] is None

    # Connection and OS failed -> status recorded as null (None) plus counted error
    assert results["connection"]["status"] is None, "Failed collector status must be null"
    assert results["connection"]["error"] is not None
    assert results["os_events"]["status"] is None, "Failed collector status must be null"
    assert results["os_events"]["error"] is not None

    assert self_test_results["collector_errors"] == 2, "Expected 2 counted collector errors"
    assert "process" in self_test_results["collectors_enabled"]
    assert "connection" not in self_test_results["collectors_enabled"]


def test_b2_collector_heartbeat_feeds_triage_source_health(tmp_path: Path):
    """
    B2: A per-tick collector heartbeat feeds triage source health.
    When a window has 0 os rows and 0 connection rows, but a collector heartbeat
    confirms connection and os collectors are active, triage treats them as healthy
    (not missing), allowing threat evaluation without graceful degradation cap.
    """
    db_path = tmp_path / "telemetry_context.db"
    init_context_db(db_path)
    conn = sqlite3.connect(str(db_path))

    # Populate 20 ticks of context and suspicious outbound process
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO context_samples (device_id, ts, foreground_pid, foreground_process, user_idle_s, is_user_active)
            VALUES ('laptop-aviral', ?, 100, 'code.exe', 5.0, 1)
        """, (ts,))
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 2000, 1700000000.0, 'beacon.exe', 90.0, 50.0, 0.0, 0.0, 'h_b', 'unsigned', 'temp', 'unknown', 'cmd.exe', 0, 0)
        """, (ts,))
    conn.commit()
    conn.close()

    # 1. Without heartbeat or rows: sources are missing -> caps at network_suspicious (k=1)
    res_no_hb = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                       ["cpu_percent"], db_path)
    # Strong trait with clean network is unexplained_no_network; verify missing sources recorded
    assert "os_events" in res_no_hb["evidence"]["os_maintenance"]["missing_sources"]

    # 2. With collector heartbeat confirming os_events and connection_events collectors active
    hb_config = {
        "collector_heartbeat": {
            "os_events": True,
            "connection_events": True,
        }
    }
    res_with_hb = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                         ["cpu_percent"], db_path, config=hb_config)
    # The heartbeat feeds source health -> os_events is NOT missing
    assert "os_events" not in res_with_hb["evidence"]["os_maintenance"]["missing_sources"]
    assert "connection_events" not in res_with_hb["evidence"]["network_analysis"]["missing_sources"]
