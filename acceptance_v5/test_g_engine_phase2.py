"""
acceptance_v5/test_g_engine_phase2.py — Acceptance tests for G1-G7 engine hardening.
"""

import logging
import sqlite3
from pathlib import Path
import pytest

from telemetry.triage import (
    triage,
    init_context_db,
    evaluate_process_traits,
)


def setup_db(tmp_path):
    db_path = tmp_path / "telemetry_context.db"
    init_context_db(db_path)
    return db_path


def populate_ticks(conn, device_id, window_start, num_ticks=20,
                   user_idle_s=5.0, is_user_active=1, foreground="worker.exe"):
    for i in range(1, num_ticks + 1):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO context_samples
              (device_id, ts, foreground_pid, foreground_process, user_idle_s, is_user_active)
            VALUES (?, ?, 4000, ?, ?, ?)
        """, (device_id, ts, foreground, user_idle_s, is_user_active))
    conn.commit()


# ==============================================================================
# G1: approved_dev_roots by exe_class (dev_root), not bool(approved_dev_roots)
# ==============================================================================

def test_g1_non_dev_root_class_not_lifted_by_roots(tmp_path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z",
                   num_ticks=20, user_idle_s=5.0, is_user_active=1)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 8001, 1700000000.0, 'myscript.exe', 90.0, 100.0,
                    0.0, 0.0, 'hash_s', 'unsigned', 'user_profile', 'build_tool',
                    'cmd.exe', 1, 1)
        """, ("laptop-aviral", ts))
    conn.commit()
    conn.close()
    cfg = {"approved_dev_roots": {"laptop-aviral": [r"C:\Workspace"]}}
    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 ["cpu_percent"], db_path, config=cfg)
    assert res["verdict"] != "explained_user", "user_profile must not have weak trait lifted"


def test_g1_dev_root_class_with_interactive_provenance_no_weak_trait(tmp_path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z",
                   num_ticks=20, user_idle_s=5.0, is_user_active=1)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 8002, 1700000000.0, 'my_dev_tool.exe', 90.0, 100.0,
                    0.0, 0.0, 'hash_d', 'unsigned', 'dev_root', 'build_tool',
                    'cmd.exe', 1, 1)
        """, ("laptop-aviral", ts))
    conn.commit()
    conn.close()
    cfg = {"approved_dev_roots": {"laptop-aviral": [r"C:\DevRoot"]}}
    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 ["cpu_percent"], db_path, config=cfg)
    assert res["verdict"] == "explained_user", "dev_root+interactive+roots => explained_user"


def test_g1_dev_root_without_interactive_provenance_keeps_weak_trait(tmp_path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z",
                   num_ticks=20, user_idle_s=600.0, is_user_active=0)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 8003, 1700000000.0, 'daemon_tool.exe', 90.0, 100.0,
                    0.0, 0.0, 'hash_k', 'unsigned', 'dev_root', 'build_tool',
                    'services.exe', 0, 0)
        """, ("laptop-aviral", ts))
    conn.commit()
    conn.close()
    cfg = {"approved_dev_roots": {"laptop-aviral": [r"C:\DevRoot"]}}
    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 ["cpu_percent"], db_path, config=cfg)
    assert res["verdict"] != "explained_user", "dev_root without interactive must keep weak trait"


def test_g1_dev_root_without_spawn_active_keeps_weak_trait_through_triage(tmp_path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z",
                   num_ticks=20, user_idle_s=5.0, is_user_active=1)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 8005, 1700000000.0, 'dev_spawn_inactive.exe', 90.0, 100.0,
                    0.0, 0.0, 'hash_dsi', 'unsigned', 'dev_root', 'build_tool',
                    'cmd.exe', 1, 0)
        """, ("laptop-aviral", ts))
    conn.commit()
    conn.close()
    cfg = {"approved_dev_roots": {"laptop-aviral": [r"C:\DevRoot"]}}
    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 ["cpu_percent"], db_path, config=cfg)
    assert res["verdict"] != "explained_user", "dev_root with spawn_user_active=0 must not lift weak trait"


def test_g1_downloads_class_through_triage_never_explained_user(tmp_path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z",
                   num_ticks=20, user_idle_s=5.0, is_user_active=1)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 8004, 1700000000.0, 'downloaded_app.exe', 90.0, 100.0,
                    0.0, 0.0, 'hash_dl', 'unsigned', 'downloads', 'build_tool',
                    'cmd.exe', 1, 1)
        """, ("laptop-aviral", ts))
    conn.commit()
    conn.close()
    cfg = {"approved_dev_roots": {"laptop-aviral": [r"C:\DevRoot"]}}
    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 ["cpu_percent"], db_path, config=cfg)
    assert res["verdict"] != "explained_user", "downloads class must never be explained_user even with approved dev roots"
    assert res["verdict"] == "unexplained_no_network"


def test_g1_downloads_class_always_strong_trait_regardless_of_roots():
    proc_info = {
        "name": "suspicious.exe",
        "exe_class": "downloads",
        "signed": False,
        "ancestor_interactive": 1,
        "spawn_user_active": 1,
    }
    traits = evaluate_process_traits(proc_info, approved_dev_roots=[r"C:\DevRoot"])
    assert traits["strong_traits"], "unsigned downloads must always give strong trait"
    assert "unsigned_downloads" in traits["strong_traits"]


def test_g1_classify_exe_path_with_roots_and_downloads():
    from telemetry.catalog import classify_exe_path
    roots = [r"C:\workspace\myproject", r"D:\dev"]
    assert classify_exe_path(r"C:\workspace\myproject\target\debug\app.exe", roots) == "dev_root"
    assert classify_exe_path(r"D:\dev\tool.exe", roots) == "dev_root"
    assert classify_exe_path(r"C:\Users\aviral\Downloads\payload.exe", roots) == "downloads"
    assert classify_exe_path(r"C:\Users\aviral\AppData\Local\Temp\drop.exe", roots) == "temp"
    assert classify_exe_path(r"C:\other\binary.exe", roots) == "other"


# ==============================================================================
# G2: signature_status values: signed / unsigned / unknown(NULL)
# ==============================================================================

def test_g2_unknown_signature_status_gives_unverified_weak_trait():
    proc_info = {
        "name": "mystery.exe",
        "exe_class": "program_files",
        "signed": False,
        "signature_status": "unknown",
        "ancestor_interactive": 0,
        "spawn_user_active": 0,
    }
    traits = evaluate_process_traits(proc_info)
    assert "unverified" in traits["weak_traits"], "unknown sig => unverified weak trait"
    assert not traits["strong_traits"], "unknown sig must NOT give strong trait"


def test_g2_null_signature_status_gives_unverified_weak_trait():
    proc_info = {
        "name": "mystery2.exe",
        "exe_class": "program_files",
        "signed": False,
        "signature_status": None,
        "ancestor_interactive": 0,
        "spawn_user_active": 0,
    }
    traits = evaluate_process_traits(proc_info)
    assert "unverified" in traits["weak_traits"], "NULL sig => unverified weak trait"
    assert not traits["strong_traits"], "NULL sig must NOT give strong trait"


def test_g2_signed_status_gives_no_unsigned_traits():
    proc_info = {
        "name": "known.exe",
        "exe_class": "program_files",
        "signed": True,
        "signature_status": "signed",
        "ancestor_interactive": 0,
        "spawn_user_active": 0,
    }
    traits = evaluate_process_traits(proc_info)
    assert "unsigned_binary" not in traits["weak_traits"]
    assert "unverified" not in traits["weak_traits"]
    assert not traits["strong_traits"]


def test_g2_microsoft_signature_status_treated_as_signed():
    proc_info = {
        "name": "MsMpEng.exe",
        "exe_class": "system",
        "signature_status": "microsoft",
        "ancestor_interactive": 0,
        "spawn_user_active": 0,
    }
    traits = evaluate_process_traits(proc_info)
    assert "unsigned_binary" not in traits["weak_traits"]
    assert "unverified" not in traits["weak_traits"]
    assert not traits["strong_traits"]


def test_g2_unsigned_status_gives_unsigned_binary_weak_trait():
    proc_info = {
        "name": "cracked.exe",
        "exe_class": "program_files",
        "signed": False,
        "signature_status": "unsigned",
        "ancestor_interactive": 0,
        "spawn_user_active": 0,
    }
    traits = evaluate_process_traits(proc_info)
    assert "unsigned_binary" in traits["weak_traits"], "unsigned => unsigned_binary weak"
    assert "unverified" not in traits["weak_traits"], "unsigned must NOT give unverified"


def test_g2_unverified_process_cannot_explain_user(tmp_path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z",
                   num_ticks=20, user_idle_s=5.0, is_user_active=1)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 9001, 1700000000.0, 'uncertain.exe', 90.0, 100.0,
                    0.0, 0.0, NULL, 'unknown', 'program_files', 'browser',
                    'explorer.exe', 1, 1)
        """, ("laptop-aviral", ts))
    conn.commit()
    conn.close()
    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 ["cpu_percent"], db_path)
    assert res["verdict"] != "explained_user", "unknown/NULL sig must not explain_user"


# ==============================================================================
# G3: Step 2 weak traits also disqualify; metric must be checkable
# ==============================================================================

def test_g3_weak_trait_process_not_explained_app_despite_normal_history(tmp_path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z",
                   num_ticks=20, user_idle_s=600.0, is_user_active=0)
    for i in range(1, 21):
        ts = f"2026-10-18T08:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 5001, 1700000000.0, 'weakapp.exe', 10.0, 100.0,
                    0.0, 0.0, 'wh', 'unsigned', 'program_files', 'worker',
                    'services.exe', 0, 0)
        """, (ts,))
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 5001, 1700000000.0, 'weakapp.exe', 10.0, 100.0,
                    0.0, 0.0, 'wh', 'unsigned', 'program_files', 'worker',
                    'services.exe', 0, 0)
        """, (ts,))
    conn.commit()
    conn.close()
    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 ["cpu_percent"], db_path)
    assert res["verdict"] != "explained_app", "weak-trait must not be explained_app"


def test_g3_net_only_spike_not_explained_app(tmp_path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z",
                   num_ticks=20, user_idle_s=600.0, is_user_active=0)
    for i in range(1, 21):
        ts = f"2026-10-18T08:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 5002, 1700000000.0, 'netapp.exe', 5.0, 100.0,
                    1000.0, 1000.0, 'nh', 'signed', 'program_files', 'worker',
                    'services.exe', 0, 0)
        """, (ts,))
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 5002, 1700000000.0, 'netapp.exe', 5.0, 100.0,
                    500000.0, 500000.0, 'nh', 'signed', 'program_files', 'worker',
                    'services.exe', 0, 0)
        """, (ts,))
    conn.commit()
    conn.close()
    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 ["net_bytes_sent"], db_path)
    assert res["verdict"] != "explained_app", "net-only spike cannot be explained_app"


def test_g3_memory_spike_uses_memory_history(tmp_path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z",
                   num_ticks=20, user_idle_s=600.0, is_user_active=0)
    for i in range(1, 21):
        ts = f"2026-10-18T08:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 5003, 1700000000.0, 'memapp.exe', 5.0, 50.0,
                    0.0, 0.0, 'mh', 'signed', 'program_files', 'worker',
                    'services.exe', 0, 0)
        """, (ts,))
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 5003, 1700000000.0, 'memapp.exe', 5.0, 5000.0,
                    0.0, 0.0, 'mh', 'signed', 'program_files', 'worker',
                    'services.exe', 0, 0)
        """, (ts,))
    conn.commit()
    conn.close()
    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 ["memory_percent"], db_path)
    assert res["verdict"] != "explained_app", "mem spike vs mem history must not be explained_app"


# ==============================================================================
# G4: Source health -- stale rows outside lookback (48h) count as missing
# ==============================================================================

def test_g4_stale_os_events_outside_lookback_counts_as_missing(tmp_path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    conn.execute("""
        INSERT INTO triage_results
          (device_id, window_start, window_end, verdict, tier,
           suspicious_identity, suspicious_endpoint, persistence_k, evidence_json)
        VALUES ('laptop-aviral', '2026-10-18T10:00:00Z', '2026-10-18T10:05:00Z',
                'network_suspicious', 'investigate',
                'ghost.exe:temp', '198.51.100.1:4444', 1, '{}')
    """)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{5 + i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO context_samples
              (device_id, ts, foreground_pid, foreground_process, user_idle_s, is_user_active)
            VALUES ('laptop-aviral', ?, 7001, 'ghost.exe', 600.0, 0)
        """, (ts,))
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 7001, 1700000000.0, 'ghost.exe', 50.0, 100.0,
                    0.0, 0.0, 'gh', 'unsigned', 'temp', 'other', 'unknown', 0, 0)
        """, (ts,))
        conn.execute("""
            INSERT INTO connection_events
              (device_id, ts, pid, create_time, process_name,
               remote_ip, remote_port, proto, local_port)
            VALUES ('laptop-aviral', ?, 7001, 1700000000.0, 'ghost.exe',
                    '198.51.100.1', 4444, 'tcp', ?)
        """, (ts, 60000 + i))
    # STALE os_events row: 5 days old
    conn.execute("""
        INSERT INTO os_events (device_id, ts, provider, event_id, event_name, level)
        VALUES ('laptop-aviral', '2026-10-13T10:00:00Z',
                'Microsoft-Windows-Windows Defender', 2000, 'Update', 'info')
    """)
    conn.commit()
    conn.close()
    res = triage("laptop-aviral", "2026-10-18T10:05:00Z", "2026-10-18T10:10:00Z",
                 ["cpu_percent"], db_path, config=None)
    assert res["verdict"] != "unexplained_threat", "stale os_events must prevent unexplained_threat"
    assert res["verdict"] == "network_suspicious", "stale os_events => capped at network_suspicious"


# ==============================================================================
# G5: Tick alignment by bucket; NULL cpu_pct/memory safe
# ==============================================================================

def test_g5_jittered_timestamps_still_match_coverage(tmp_path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    for i in range(1, 21):
        ts_ctx = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO context_samples
              (device_id, ts, foreground_pid, foreground_process, user_idle_s, is_user_active)
            VALUES (?, ?, 3001, 'cargo.exe', 5.0, 1)
        """, ("laptop-aviral", ts_ctx))
    import random
    random.seed(42)
    for i in range(1, 21):
        exact_s = i * 15
        jitter = random.randint(-3, 3)
        total_s = exact_s + jitter
        ts_proc = f"2026-10-18T10:{total_s//60:02d}:{total_s%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 3001, 1700000000.0, 'cargo.exe', 85.0, 400.0,
                    0.0, 0.0, 'ch', 'signed', 'program_files', 'build_tool',
                    'cmd.exe', 1, 1)
        """, ("laptop-aviral", ts_proc))
    conn.commit()
    conn.close()
    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 ["cpu_percent"], db_path)
    assert res["verdict"] != "insufficient_context", "+-3s jitter with bucketing => coverage OK"


def test_g5_null_cpu_pct_does_not_raise(tmp_path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z",
                   num_ticks=20, user_idle_s=5.0, is_user_active=1)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 3002, 1700000000.0, 'nullapp.exe', NULL, NULL,
                    NULL, NULL, 'nh', 'signed', 'program_files', 'build_tool',
                    'cmd.exe', 1, 1)
        """, ("laptop-aviral", ts))
    conn.commit()
    conn.close()
    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 ["cpu_percent"], db_path)
    assert "verdict" in res, "NULL cpu_pct must not raise; must return verdict dict"


# ==============================================================================
# G6: Persist failure path logging and error return
# ==============================================================================

def test_g6_persist_failure_returns_error_result_and_logs(tmp_path, caplog):
    """
    G6: If INSERT into triage_results fails, assert the function returns the error
    result dict (verdict=insufficient_context, tier=unknown, error field) and logs
    the failure using logger.error; verify logger is defined in telemetry.triage.
    """
    import logging
    import telemetry.triage as triage_module

    assert hasattr(triage_module, "logger"), "triage module must define logger"
    assert isinstance(triage_module.logger, logging.Logger)
    assert triage_module.logger.name == "telemetry.triage"

    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=600.0, is_user_active=0)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 9001, 1700000000.0, 'evil_temp.exe', 85.0, 100.0,
                    0.0, 0.0, 'eh', 'unsigned', 'temp', 'other',
                    'unknown', 0, 0)
        """, ("laptop-aviral", ts))

    # Force INSERT into triage_results to fail via SQLite trigger
    conn.execute("""
        CREATE TRIGGER test_fail_persist BEFORE INSERT ON triage_results
        BEGIN
            SELECT RAISE(FAIL, 'simulated disk write failure on triage_results');
        END;
    """)
    conn.commit()
    conn.close()

    with caplog.at_level(logging.ERROR, logger="telemetry.triage"):
        res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                     ["cpu_percent"], db_path)

    assert res["verdict"] == "insufficient_context", "persist failure must return insufficient_context"
    assert res["tier"] == "unknown", "persist failure must return tier unknown"
    assert "error" in res, "persist failure must return error field"
    assert "Failed to persist triage_results" in res["error"]
    assert "simulated disk write failure" in res["error"]
    assert any("Failed to persist triage_results" in record.message for record in caplog.records), "Failure must be logged with logger.error"


def test_g6_persist_failure_explained_with_secondary_returns_error_result_and_logs(tmp_path, caplog):
    """
    G6: Test persist failure path when candidate verdict is explained but elevated by secondary finding.
    """
    import logging

    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=2.0, is_user_active=1, foreground="chrome.exe")
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 1000, 1700000000.0, 'chrome.exe', 85.0, 300.0, 0.0, 0.0, 'ch_hash', 'signed', 'program_files', 'browser', 'explorer.exe', 1, 1)
        """, (ts,))
        conn.execute("""
            INSERT INTO connection_events (device_id, ts, pid, create_time, process_name, remote_ip, remote_port, proto, local_port)
            VALUES ('laptop-aviral', ?, 9999, 1700000000.0, 'backdoor.exe', '198.51.100.99', 4444, 'tcp', ?)
        """, (ts, 53000 + i))

    conn.execute("""
        CREATE TRIGGER test_fail_persist_sec BEFORE INSERT ON triage_results
        BEGIN
            SELECT RAISE(FAIL, 'secondary persist disk error');
        END;
    """)
    conn.commit()
    conn.close()

    with caplog.at_level(logging.ERROR, logger="telemetry.triage"):
        res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)

    assert res["verdict"] == "insufficient_context"
    assert res["tier"] == "unknown"
    assert "error" in res
    assert "Failed to persist triage_results" in res["error"]
    assert any("Failed to persist triage_results" in record.message for record in caplog.records)


# ==============================================================================
# G7: Temp-folder unsigned in user category never explained_user
# ==============================================================================

def test_g7_temp_folder_unsigned_user_category_never_explained_user(tmp_path):
    """
    G7: An active user + temp-folder unsigned process in a user category (e.g. game, media, terminal)
    with a CPU spike must NEVER be attributed to explained_user.
    Strong trait 'temp_execution' cannot be lifted by provenance or category.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    # User actively using system
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z",
                   num_ticks=20, user_idle_s=2.0, is_user_active=1,
                   foreground="game_launcher.exe")

    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 7777, 1700000000.0, 'game_launcher.exe', 90.0, 350.0,
                    0.0, 0.0, 'ghash', 'unsigned', 'temp', 'game',
                    'explorer.exe', 1, 1)
        """, ("laptop-aviral", ts))

    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 ["cpu_percent"], db_path)

    assert res["verdict"] != "explained_user", "Temp unsigned process in user category must NEVER be explained_user"
    assert res["evidence"]["user_activity"]["explained"] is False
    assert res["tier"] in ("investigate", "critical")
