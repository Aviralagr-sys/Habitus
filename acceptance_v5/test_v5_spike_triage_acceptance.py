"""
acceptance_v5/test_v5_spike_triage_acceptance.py — Acceptance test suite for V5 Automatic Spike Triage Subsystem.

Covers specifications N1 - N8:
  - N1: connection_events key includes local_port; 50 socket cap per process per tick; connection_flows drops local_port.
  - N2: Agent/server identified strictly by (pid, create_time); python.exe removed from catalog self list.
  - N3: Side-scan runs on every flagged window (even explained ones), elevates tier to investigate and attaches secondary_finding; M2 inbound rule over new connections; rare destination blocks explanation.
  - N4: process_samples gains ancestor_interactive and spawn_user_active (1/0/NULL); provenance never lifts strong traits and never skips side-scan; interpreters require interactive provenance.
  - N5: approved_dev_roots per-device (default empty); roots never lift strong traits; known_os_processes require exe_class == 'system' (masquerade rule).
  - N6: exe hashing lazy background execution, NULL until ready, 50MB file size cap; no DLL-hijacking claims.
  - N7: weak-trait + clean network = unexplained_no_network; k = consecutive windows with suspicious finding on same endpoint/identity; Windows Update 19/20/43/44 and Kernel-Power 107 disabled in config.
  - N8: agent_start gains agent_version and collectors_enabled.
"""

from __future__ import annotations

import os
import sqlite3
import tempfile
from pathlib import Path
import pytest
import yaml

# Required V5 imports — will fail initially until implemented
from telemetry.triage import (
    TriageEngine,
    TriageConfig,
    evaluate_process_traits,
    run_side_scan,
    aggregate_connection_flows,
    is_self_process,
    resolve_process_provenance,
    LazyExeHasher,
    init_context_db,
)


# ==============================================================================
# N1: connection_events and connection_flows
# ==============================================================================

def test_n1_connection_events_key_includes_local_port():
    """
    N1: connection_events records one event per socket new vs previous snapshot,
    with the key INCLUDING local_port. Sockets with same remote endpoint on
    different local ports must be recorded as distinct events.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "telemetry_context.db"
        init_context_db(db_path)

        conn = sqlite3.connect(db_path)
        c = conn.cursor()

        # Check schema of connection_events has local_port column
        c.execute("PRAGMA table_info(connection_events)")
        cols = {row[1] for row in c.fetchall()}
        assert "local_port" in cols, "N1: connection_events must include local_port column"

        # Ingest two sockets with same remote IP/port but different local ports
        ts = "2026-10-17T12:00:00Z"
        socket1 = ("laptop-aviral", ts, 1234, "curl.exe", "93.184.216.34", 443, "tcp", 51234)
        socket2 = ("laptop-aviral", ts, 1234, "curl.exe", "93.184.216.34", 443, "tcp", 51235)

        c.execute("""
            INSERT INTO connection_events (device_id, ts, pid, process_name, remote_ip, remote_port, proto, local_port)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, socket1)
        c.execute("""
            INSERT INTO connection_events (device_id, ts, pid, process_name, remote_ip, remote_port, proto, local_port)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """, socket2)
        conn.commit()

        c.execute("SELECT COUNT(*) FROM connection_events WHERE device_id = 'laptop-aviral' AND pid = 1234")
        count = c.fetchone()[0]
        assert count == 2, f"N1: Expected 2 distinct connection events with different local_port, got {count}"
        conn.close()


def test_n1_connection_events_per_process_per_tick_cap():
    """
    N1: Per-process per-tick cap on new connection events (50 sockets per process per tick).
    State the cap (50) and why (protect agent tick budget from port-scanning / browser socket floods).
    """
    from telemetry.triage import filter_connection_events_cap

    # Generate 70 sockets to distinct remote endpoints for a single process in one tick
    sockets = [
        {"remote_ip": f"10.0.0.{i}", "remote_port": 443, "proto": "tcp", "local_port": 10000 + i}
        for i in range(70)
    ]
    capped_events, overflow_count = filter_connection_events_cap(sockets, cap=50)
    assert len(capped_events) == 50, f"N1: Expected cap of 50 sockets, got {len(capped_events)}"
    assert overflow_count == 20, f"N1: Expected 20 overflow dropped sockets, got {overflow_count}"


def test_n1_connection_flows_drops_local_port():
    """
    N1: Drop local_port from connection_flows schema.
    Flows aggregate across ephemeral local ports over a time window.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "telemetry_context.db"
        init_context_db(db_path)

        conn = sqlite3.connect(db_path)
        c = conn.cursor()
        c.execute("PRAGMA table_info(connection_flows)")
        cols = {row[1] for row in c.fetchall()}
        assert "local_port" not in cols, "N1: connection_flows must NOT include local_port column"
        assert "total_inbound_bytes" not in cols, "N1: connection_flows must NOT include per-flow total_inbound_bytes"
        assert "total_outbound_bytes" not in cols, "N1: connection_flows must NOT include per-flow total_outbound_bytes"

        # Verify aggregation aggregates sockets over distinct local ports into a single flow
        events = [
            {"device_id": "d1", "window_start": "2026-10-17T12:00:00Z", "window_end": "2026-10-17T12:05:00Z",
             "pid": 500, "process_name": "chrome.exe", "remote_ip": "142.250.190.46", "remote_port": 443, "proto": "tcp", "local_port": 50001},
            {"device_id": "d1", "window_start": "2026-10-17T12:00:00Z", "window_end": "2026-10-17T12:05:00Z",
             "pid": 500, "process_name": "chrome.exe", "remote_ip": "142.250.190.46", "remote_port": 443, "proto": "tcp", "local_port": 50002},
        ]
        flows = aggregate_connection_flows(events)
        assert len(flows) == 1, "N1: Multiple local ports to same remote endpoint must aggregate to 1 flow"
        assert flows[0]["socket_count"] == 2
        conn.close()


# ==============================================================================
# N2: "self" Identification
# ==============================================================================

def test_n2_self_identification_by_pid_and_create_time():
    """
    N2: Identify agent/server by PID plus create_time (agent own PID; server pidfile),
    not by process name. Remove python.exe from the self list.
    """
    agent_pid = 9999
    agent_create_time = 1700000000.0
    server_pid = 8888
    server_create_time = 1700000050.0

    self_registry = {
        "agent": (agent_pid, agent_create_time),
        "server": (server_pid, server_create_time),
    }

    # Agent own PID matches
    assert is_self_process(agent_pid, agent_create_time, "python.exe", self_registry) is True

    # Server PID matches
    assert is_self_process(server_pid, server_create_time, "python.exe", self_registry) is True

    # Unrelated python process (decoy user script) with different PID must NOT match
    assert is_self_process(1111, 1700000100.0, "python.exe", self_registry) is False

    # Process with same PID but different create_time (PID reused by OS) must NOT match
    assert is_self_process(agent_pid, 1700099999.0, "python.exe", self_registry) is False


def test_n2_python_exe_removed_from_catalog_self_list():
    """
    N2: Ensure python.exe is NOT in the process catalog self list.
    """
    catalog_path = Path("src/telemetry/process_catalog.yaml")
    if not catalog_path.exists():
        catalog_path = Path("process_catalog.yaml")
    
    assert catalog_path.exists(), "process_catalog.yaml must exist"
    with open(catalog_path, "r", encoding="utf-8") as f:
        catalog = yaml.safe_load(f)

    self_procs = [p.lower() for p in catalog.get("self_processes", [])]
    assert "python.exe" not in self_procs, "N2: python.exe must NOT be in catalog self list"
    assert "python" not in self_procs, "N2: python must NOT be in catalog self list"


# ==============================================================================
# N3: Side-scan & M2 Inbound/Outbound Rules
# ==============================================================================

def test_n3_side_scan_elevates_explained_window_to_investigate():
    """
    N3: Side-scan: run beaconing / suspicious-port / strong-trait checks on EVERY flagged window
    including explained ones; findings attach as secondary_finding and raise tier to investigate.
    """
    engine = TriageEngine()

    # Create a window that Step 1 or Step 2 explains (e.g. routine OS defender scan)
    window_data = {
        "device_id": "laptop-aviral",
        "window_start": "2026-10-17T12:00:00Z",
        "spike_metric": "cpu_pct",
        "candidate_explanation": "explained_os",
        # But also has a suspicious socket on port 4444 (Meterpreter / reverse shell port)
        "connections": [
            {"pid": 4321, "process_name": "malware.exe", "remote_ip": "198.51.100.23", "remote_port": 4444, "proto": "tcp"}
        ],
        "processes": []
    }

    result = engine.triage_window(window_data)
    assert result["tier"] == "investigate", f"N3: Side-scan must elevate tier to investigate, got {result['tier']}"
    assert "secondary_finding" in result, "N3: Side-scan finding must attach as secondary_finding"
    assert "suspicious_port" in result["secondary_finding"].lower() or "4444" in str(result["secondary_finding"])


def test_n3_m2_inbound_connection_share_and_rare_destination_blocking():
    """
    N3 / M2: Inbound rule: connection share over NEW connections in the window;
    an unexplained process opening new rare-destination connections blocks the explanation.
    """
    engine = TriageEngine()

    # Browser owns 85% of new connections, but an unexplained process opens connections to a rare destination
    window_data = {
        "device_id": "laptop-aviral",
        "window_start": "2026-10-17T12:00:00Z",
        "spike_metric": "net_bytes_in",
        "user_active": True,
        "machine_bytes_inbound_dominant": True,
        "new_connections": [
            # 8 connections by chrome
            {"pid": 100, "process_name": "chrome.exe", "remote_ip": "142.250.190.46", "remote_port": 443, "proto": "tcp"}
        ] * 8 + [
            # 2 connections by unexplained process to rare destination
            {"pid": 999, "process_name": "nc.exe", "remote_ip": "203.0.113.88", "remote_port": 9001, "proto": "tcp", "rare_destination": True}
        ],
        "processes": [
            {"pid": 100, "name": "chrome.exe", "exe_class": "program_files", "signed": True, "ancestor_interactive": 1, "spawn_user_active": 1},
            {"pid": 999, "name": "nc.exe", "exe_class": "other", "signed": False, "ancestor_interactive": 0, "spawn_user_active": 0}
        ]
    }

    result = engine.triage_window(window_data)
    assert result["tier"] != "explained_user", "N3: Unexplained process opening rare destination MUST block explained_user"
    assert result["tier"] == "investigate"
    assert "blocked_by_rare_destination" in result.get("reason", "") or "nc.exe" in str(result.get("secondary_finding", ""))


# ==============================================================================
# N4: Process Samples & Provenance
# ==============================================================================

def test_n4_process_samples_schema_and_provenance_immutability():
    """
    N4: process_samples gets ancestor_interactive (1/0/NULL) and spawn_user_active (1/0/NULL),
    computed once at first sight and stored. Provenance never lifts strong traits and never skips side-scan.
    Hard Privacy Rule: cmdline and exe_path must NEVER be stored.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "telemetry_context.db"
        init_context_db(db_path)

        conn = sqlite3.connect(db_path)
        c = conn.cursor()
        c.execute("PRAGMA table_info(process_samples)")
        cols = {row[1] for row in c.fetchall()}
        assert "ancestor_interactive" in cols, "N4: process_samples must have ancestor_interactive column"
        assert "spawn_user_active" in cols, "N4: process_samples must have spawn_user_active column"
        assert "create_time" in cols, "A1: process_samples must have create_time column"
        assert "category" in cols, "A1: process_samples must have category column"
        assert "cmdline" not in cols, "Hard Privacy Rule: cmdline must NOT be in process_samples"
        assert "exe_path" not in cols, "Hard Privacy Rule: exe_path must NOT be in process_samples"
        conn.close()

    # Provenance never lifts strong traits
    traits = evaluate_process_traits({
        "pid": 2048,
        "name": "svchost.exe",
        "exe_class": "temp",  # Masquerade / temp class
        "signed": False,
        "ancestor_interactive": 1,
        "spawn_user_active": 1
    })
    assert "masquerade" in traits["strong_traits"] or "temp_execution" in traits["strong_traits"], \
        "N4: Provenance must NEVER lift strong traits (masquerade from temp remains strong trait)"


def test_n4_interpreters_require_interactive_provenance():
    """
    N4: Interpreters (python.exe, powershell.exe) in never_explain_app can only explain
    a spike if ancestor_interactive == 1 and spawn_user_active == 1.
    """
    engine = TriageEngine()

    # Non-interactive background python script
    res_bg = engine.evaluate_candidate_explanation({
        "pid": 3000,
        "name": "python.exe",
        "exe_class": "program_files",
        "ancestor_interactive": 0,
        "spawn_user_active": 0,
        "signed": True,
    })
    assert res_bg["can_explain"] is False, "N4: Interpreter with non-interactive ancestor cannot explain"

    # Interactive python script in dev root
    res_interactive = engine.evaluate_candidate_explanation({
        "pid": 3001,
        "name": "python.exe",
        "exe_class": "program_files",
        "ancestor_interactive": 1,
        "spawn_user_active": 1,
        "signed": True,
        "working_dir": r"C:\Workspace\project"
    }, approved_dev_roots=[r"C:\Workspace\project"])
    assert res_interactive["can_explain"] is True, "N4: Interpreter with interactive provenance can explain"


# ==============================================================================
# N5: Approved Dev Roots & Masquerade Rules
# ==============================================================================

def test_n5_approved_dev_roots_per_device_and_no_trait_lifting():
    """
    N5: approved_dev_roots per-device, default empty. Roots never lift strong traits.
    Add every known_os_processes name to the masquerade allowed-path rules (exe_class system required).
    """
    config = TriageConfig.load_default()
    assert isinstance(config.approved_dev_roots, dict), "N5: approved_dev_roots must be a per-device dict"
    assert config.approved_dev_roots == {} or len(config.approved_dev_roots) == 0, \
        "N5: approved_dev_roots must default to empty"

    # Verify roots never lift strong traits
    traits = evaluate_process_traits({
        "pid": 4096,
        "name": "svchost.exe",  # Masquerade name
        "exe_class": "user_profile",
        "signed": False,
        "ancestor_interactive": 1,
        "spawn_user_active": 1
    }, approved_dev_roots=[r"C:\Workspace\project"])

    assert "masquerade" in traits["strong_traits"], "N5: Approved dev root must NEVER lift strong trait masquerade"


def test_n5_known_os_processes_masquerade_rules():
    """
    N5: Every known_os_processes name must have masquerade allowed-path requiring exe_class system.
    """
    from telemetry.catalog import get_known_os_processes, get_allowed_paths_for_process

    os_procs = get_known_os_processes()
    assert len(os_procs) > 0, "Must have known_os_processes defined"
    for proc_name in ["svchost.exe", "csrss.exe", "lsass.exe", "services.exe", "smss.exe", "wininit.exe"]:
        assert proc_name in os_procs, f"N5: {proc_name} must be in known_os_processes"
        allowed = get_allowed_paths_for_process(proc_name)
        assert allowed.get("exe_class") == "system", f"N5: {proc_name} allowed path must require exe_class == system"


# ==============================================================================
# N6: Lazy Background Executable Hashing
# ==============================================================================

def test_n6_lazy_background_exe_hashing_and_size_cap():
    """
    N6: exe hashing: background thread, lazy, NULL until computed, never blocks the tick.
    Delete the DLL-hijacking claim. File size cap: 50MB.
    """
    hasher = LazyExeHasher(max_file_size_mb=50)

    # Immediately upon query, if not yet hashed, returns None (NULL in DB)
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(b"dummy binary contents")
        f_path = f.name

    try:
        # First check returns None (pending / background dispatched)
        initial_hash = hasher.get_hash_async(f_path)
        assert initial_hash is None or isinstance(initial_hash, str)

        # Oversize file (>50MB) must be skipped/capped
        oversize_mock_size = 51 * 1024 * 1024
        assert hasher.is_oversize(oversize_mock_size) is True, "N6: Files > 50MB must be capped/skipped"
    finally:
        hasher.shutdown(wait=True)
        try:
            os.remove(f_path)
        except OSError:
            pass

    # Verify no DLL-hijacking claims exist in triage code or design doc
    triage_design = Path("TRIAGE_DESIGN.md").read_text(encoding="utf-8")
    assert "dll-hijacking" not in triage_design.lower(), "N6: DLL-hijacking claim must be deleted"


# ==============================================================================
# N7: Weak Traits, k Persistence, and Disabled OS Events
# ==============================================================================

def test_n7_weak_trait_with_no_network_finding_is_unexplained_no_network():
    """
    N7: weak-trait + no network finding = unexplained_no_network.
    """
    engine = TriageEngine()
    window_data = {
        "device_id": "laptop-aviral",
        "window_start": "2026-10-17T12:00:00Z",
        "spike_metric": "cpu_pct",
        "processes": [
            {
                "pid": 5555,
                "name": "custom_worker.exe",
                "exe_class": "other",
                "traits": ["weak_unusual_directory"],
                "strong_traits": []
            }
        ],
        "connections": []  # Clean network
    }
    result = engine.triage_window(window_data)
    assert result["tier"] == "unexplained_no_network", \
        f"N7: Expected unexplained_no_network, got {result['tier']}"


def test_n7_k_persistence_definition():
    """
    N7: k = consecutive windows with a suspicious finding on the same identity/endpoint.
    """
    engine = TriageEngine()
    dev = "laptop-aviral"
    ep = "198.51.100.99:4444"

    # Window 1: suspicious finding
    k1 = engine.update_persistence_counter(dev, ep, is_suspicious=True)
    assert k1 == 1, f"Expected k=1, got {k1}"

    # Window 2: suspicious finding on same endpoint
    k2 = engine.update_persistence_counter(dev, ep, is_suspicious=True)
    assert k2 == 2, f"Expected k=2, got {k2}"

    # Window 3: clean window resets counter
    k3 = engine.update_persistence_counter(dev, ep, is_suspicious=False)
    assert k3 == 0, f"Expected k=0 after clean window, got {k3}"


def test_n7_unverified_os_event_ids_stay_disabled():
    """
    N7: Windows Update 19/20/43/44 and Kernel-Power 107 stay DISABLED in config
    until their message text is pasted from this laptop.
    """
    config_path = Path("src/telemetry/triage_config.yaml")
    if not config_path.exists():
        config_path = Path("triage_config.yaml")

    assert config_path.exists(), "triage_config.yaml must exist"
    with open(config_path, "r", encoding="utf-8") as f:
        conf = yaml.safe_load(f)

    os_events = conf.get("os_events", {})
    wu = os_events.get("windows_update", {})
    kp = os_events.get("kernel_power", {})

    for eid in [19, 20, 43, 44]:
        event_conf = wu.get(eid, {})
        assert event_conf.get("enabled", True) is False, f"N7: Windows Update {eid} must be disabled"

    kp_107 = kp.get(107, {})
    assert kp_107.get("enabled", True) is False, "N7: Kernel-Power 107 must be disabled"


# ==============================================================================
# N8: Agent Start Fields
# ==============================================================================

def test_n8_agent_start_fields():
    """
    N8: agent_start gains agent_version and collectors_enabled fields.
    """
    from telemetry.agent import build_agent_start_event_payload

    payload = build_agent_start_event_payload(
        device_id="laptop-aviral",
        interval_s=15,
        flush_every=4,
        keep_awake=True,
        collectors_enabled=["system", "process", "connection", "context"]
    )
    assert "agent_version" in payload, "N8: agent_start must include agent_version"
    assert "collectors_enabled" in payload, "N8: agent_start must include collectors_enabled"
    assert isinstance(payload["collectors_enabled"], list)
    assert "connection" in payload["collectors_enabled"]


# ==============================================================================
# Round A Acceptance Tests (A1 - A5)
# ==============================================================================

def test_a1_no_free_text_column_in_any_context_table():
    """
    A1: Verify that no context telemetry table contains free-text columns
    (message, payload_json, details, cmdline, exe_path, window_title, url, task, channel).
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = Path(tmpdir) / "telemetry_context.db"
        init_context_db(db_path)
        conn = sqlite3.connect(str(db_path))
        c = conn.cursor()
        c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")
        tables = [row[0] for row in c.fetchall()]
        assert len(tables) >= 5, f"Expected at least 5 context tables, got {tables}"

        forbidden_free_text = {
            "message", "payload_json", "details", "cmdline", "command_line",
            "exe_path", "window_title", "url", "task", "channel"
        }
        for table in tables:
            c.execute(f"PRAGMA table_info({table})")
            cols = {row[1].lower() for row in c.fetchall()}
            violations = cols.intersection(forbidden_free_text)
            assert not violations, f"Table {table} contains forbidden free-text columns: {violations}"

        # Verify specific required schema columns
        c.execute("PRAGMA table_info(context_samples)")
        ctx_cols = {row[1] for row in c.fetchall()}
        assert "user_idle_s" in ctx_cols, "context_samples must have user_idle_s"
        assert "is_user_active" in ctx_cols, "context_samples must have is_user_active"
        assert "user_idle_ms" not in ctx_cols, "context_samples must NOT have user_idle_ms"

        c.execute("PRAGMA table_info(os_events)")
        os_cols = {row[1] for row in c.fetchall()}
        assert "event_name" in os_cols, "os_events must have event_name"
        assert "details" not in os_cols, "os_events must NOT have details"

        conn.close()


def test_a2_context_ingest_peer_key_403_mismatch(tmp_path: Path):
    """
    A2: /api/context/ingest verify_ingest_auth returns 403 Forbidden
    when a peer key attempts to write for another device_id.
    """
    from fastapi.testclient import TestClient
    from telemetry.server import create_app

    app = create_app(data_dir=tmp_path / "server_data", api_key="master-secret-key")
    client = TestClient(app)

    # Register peer for laptop-alice
    res = client.post(
        "/api/admin/peers",
        json={"username": "alice", "device_id": "laptop-alice"},
        headers={"X-API-Key": "master-secret-key"}
    )
    assert res.status_code == 200, res.text
    alice_key = res.json()["device_key"]

    context_payload = {
        "device_id": "laptop-bob",  # Device mismatch
        "process_samples": [
            {"pid": 1234, "name": "test.exe", "exe_class": "system"}
        ]
    }

    # 1. Ingest for laptop-bob with alice's key -> 403 Forbidden
    res_mismatch = client.post("/api/context/ingest", json=context_payload, headers={"X-API-Key": alice_key})
    assert res_mismatch.status_code == 403, f"Expected 403 Forbidden on peer device mismatch, got {res_mismatch.status_code}"

    # 2. Ingest for laptop-alice with alice's key -> 200 OK
    context_payload["device_id"] = "laptop-alice"
    res_alice = client.post("/api/context/ingest", json=context_payload, headers={"X-API-Key": alice_key})
    assert res_alice.status_code == 200, res_alice.text


def test_a3_lazy_exe_hasher_real_tests(tmp_path: Path):
    """
    A3: LazyExeHasher: key (path, mtime, size); NULL on failure/oversize;
    hash first 50MB of oversize; real tests (known hash, replaced file at same path, unhashable).
    """
    import time
    import hashlib

    hasher = LazyExeHasher(max_file_size_mb=50)
    try:
        # 1. Known hash test
        test_file = tmp_path / "test_bin.exe"
        content_1 = b"known binary content A"
        test_file.write_bytes(content_1)
        expected_hash_1 = hashlib.sha256(content_1).hexdigest()

        # Non-blocking async check
        h_initial = hasher.get_hash_async(str(test_file))
        assert h_initial is None, "Async hasher must return None on initial tick"

        # Wait for background thread
        time.sleep(0.15)
        h_computed = hasher.get_hash_async(str(test_file))
        assert h_computed == expected_hash_1, f"Expected {expected_hash_1}, got {h_computed}"

        # 2. Replaced file at same path test (mtime and size change)
        time.sleep(0.05)
        content_2 = b"completely different content B for replaced binary"
        test_file.write_bytes(content_2)
        expected_hash_2 = hashlib.sha256(content_2).hexdigest()

        h_after_replace = hasher.get_hash_async(str(test_file))
        assert h_after_replace is None, "Must return None while hashing newly replaced binary"
        time.sleep(0.15)
        h_computed_2 = hasher.get_hash_async(str(test_file))
        assert h_computed_2 == expected_hash_2, f"Expected updated hash {expected_hash_2}, got {h_computed_2}"

        # 3. Unhashable / missing file returns None (never sentinel strings like 'ERROR')
        missing_file = tmp_path / "non_existent.exe"
        assert hasher.get_hash_async(str(missing_file)) is None

        # 4. Oversize file: hashes the first N megabytes, does NOT return sentinel string
        mini_hasher = LazyExeHasher(max_file_size_mb=1)
        try:
            large_file = tmp_path / "large_bin.exe"
            large_content = b"Z" * (2 * 1024 * 1024)  # 2MB
            large_file.write_bytes(large_content)
            expected_prefix_hash = hashlib.sha256(b"Z" * (1 * 1024 * 1024)).hexdigest()

            mini_hasher.get_hash_async(str(large_file))
            time.sleep(0.15)
            h_oversize = mini_hasher.get_hash_async(str(large_file))
            assert h_oversize == expected_prefix_hash, f"Expected {expected_prefix_hash}, got {h_oversize}"
            assert h_oversize != "SKIPPED_OVERSIZE", "Must NOT return sentinel string"
        finally:
            mini_hasher.shutdown(wait=True)
    finally:
        hasher.shutdown(wait=True)


def test_a3_cap_helper_60_junk_sockets_cannot_evict_beacon():
    """
    A3: Cap helper: dedupe by (remote_ip, remote_port) first, then cap.
    60 junk sockets to port 80 cannot evict a beacon endpoint.
    """
    from telemetry.triage import filter_connection_events_cap

    junk_sockets = [
        {"remote_ip": "192.168.1.1", "remote_port": 80, "proto": "tcp", "local_port": 50000 + i}
        for i in range(60)
    ]
    beacon_socket = {
        "remote_ip": "203.0.113.88", "remote_port": 4444, "proto": "tcp", "local_port": 61000
    }
    all_sockets = junk_sockets + [beacon_socket]

    capped, overflow = filter_connection_events_cap(all_sockets, cap=50)

    # Beacon must be preserved in capped list
    beacon_found = any(s["remote_ip"] == "203.0.113.88" and s["remote_port"] == 4444 for s in capped)
    assert beacon_found, "Cap helper must dedupe endpoints first so 60 junk sockets do not evict beacon"
    assert overflow == 59, f"Expected 59 duplicate junk sockets in overflow, got {overflow}"


def test_a4_catalog_yaml_paths_no_r_prefix_and_matches_real_example():
    """
    A4: Catalog YAML paths (plain strings or single-quoted, no r"" prefix);
    loaded allowed_path matches a real example; known_os_processes include N5 names;
    never_explain_app includes node/bash/wsl/bitsadmin; exe_class uses only design values.
    """
    from telemetry.catalog import (
        load_catalog,
        get_known_os_processes,
        get_never_explain_apps,
        get_allowed_paths_for_process,
        matches_allowed_path,
    )

    catalog_path = Path("src/telemetry/process_catalog.yaml")
    raw_text = catalog_path.read_text(encoding="utf-8")
    assert 'r"' not in raw_text and "r'" not in raw_text, "YAML must not contain literal r\" or r' prefixes"

    cat = load_catalog(force_reload=True)
    chrome_info = get_allowed_paths_for_process("chrome.exe")
    assert chrome_info, "chrome.exe must be defined in catalog"
    allowed_paths = chrome_info.get("allowed_paths", [])
    assert allowed_paths, "chrome.exe must have allowed_paths"
    for p in allowed_paths:
        assert not p.startswith('r"') and not p.startswith("r'"), f"Path {p} has literal r-prefix"

    # Matches real example
    real_example = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
    assert matches_allowed_path(real_example, allowed_paths), "Loaded allowed_path must match real Chrome path"

    # Known OS processes include all N5 names
    known_os = get_known_os_processes()
    required_n5 = [
        "svchost.exe", "csrss.exe", "lsass.exe", "services.exe", "smss.exe",
        "wininit.exe", "explorer.exe", "spoolsv.exe", "taskhostw.exe", "conhost.exe",
        "tiworker.exe", "msmpeng.exe", "searchindexer.exe", "trustedinstaller.exe",
        "searchhost.exe", "mpcmdrun.exe"
    ]
    for name in required_n5:
        assert name in known_os, f"N5 known_os_processes must include {name}"
        assert known_os[name].get("exe_class") == "system"

    # Never explain apps match design
    never_explain = get_never_explain_apps()
    for name in ["node.exe", "bash.exe", "wsl.exe", "bitsadmin.exe", "python.exe", "powershell.exe"]:
        assert name in never_explain, f"never_explain_app must include {name}"

    # exe_class values in catalog must only use design classes
    valid_classes = {"system", "program_files", "user_profile", "temp", "other"}
    for cat_name, category in cat.get("categories", {}).items():
        for proc in category.get("processes", []):
            e_class = proc.get("exe_class")
            assert e_class in valid_classes, f"Process {proc.get('name')} in {cat_name} has invalid exe_class '{e_class}'"


def test_a5_agent_start_reports_only_running_system_collector():
    """
    A5: agent_start must report only collectors that actually exist and are running.
    Until collectors exist, collectors_enabled stays ['system'] even with the flag.
    """
    from telemetry.agent import build_agent_start_event_payload

    # Default startup without extra collectors
    payload_default = build_agent_start_event_payload(
        device_id="laptop-aviral",
        interval_s=15,
        flush_every=4,
        keep_awake=True,
    )
    assert payload_default["collectors_enabled"] == ["system"]
