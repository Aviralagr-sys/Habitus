"""
acceptance_v5/test_b1_real_triage.py — Acceptance test suite for B1 real DB-reading triage engine.

Covers:
  1. build tool explained_user
  2. Defender 1000/1001 explained_os
  3. no context insufficient_context
  4. periodic outbound from unknown unsigned temp-folder process unexplained_threat only at k>=2
  5. signed browser download explained_user
  6. two devices independent
  7. temp-folder chrome with idle user NOT explained_user
  8. Defender 1116 NOT explained_os
  9. one-row window insufficient_context
  10. beacon k>=2 with missing os_events capped at network_suspicious
  11. unsigned binary in an approved dev root at k>=2 NOT a threat
  12. cargo build started while active continues explained_user while idle
  13. idle node/powershell NOT explained_app
  14. build-tool CPU plus a separate net_out anomaly not explained by the build tool
  15. self-processes excluded
  16. median/MAD ignoring previously flagged windows
"""

import sqlite3
import tempfile
from pathlib import Path
import pytest

from telemetry.triage import triage, init_context_db


def setup_db(tmp_path: Path) -> Path:
    db_path = tmp_path / "telemetry_context.db"
    init_context_db(db_path)
    return db_path


def populate_ticks(conn, device_id, window_start, num_ticks=20, user_idle_s=5.0, is_user_active=1, foreground="cargo.exe"):
    # Generate 15-second tick timestamps from 10:00:15 to 10:05:00
    for i in range(1, num_ticks + 1):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO context_samples (device_id, ts, foreground_pid, foreground_process, user_idle_s, is_user_active)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (device_id, ts, 4000, foreground, user_idle_s, is_user_active))
    conn.commit()


def test_b1_case1_build_tool_explained_user(tmp_path: Path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=5.0, is_user_active=1)

    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 4000, 1700000000.0, 'cargo.exe', 85.0, 450.0, 10.0, 50.0, 'hash1', 'signed', 'program_files', 'build_tool', 'cmd.exe', 1, 1)
        """, ("laptop-aviral", ts))
    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    assert res["verdict"] == "explained_user"
    assert res["tier"] == "nominal"
    assert "user_activity" in res["evidence"]


def test_b1_case2_defender_scan_explained_os(tmp_path: Path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=600.0, is_user_active=0)

    conn.execute("""
        INSERT INTO os_events (device_id, ts, provider, event_id, event_name, level)
        VALUES ('laptop-aviral', '2026-10-18T10:01:00Z', 'Microsoft-Windows-Windows Defender', 1000, 'MALWAREPROTECTION_SCAN_STARTED', 'Information')
    """)

    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 5000, 1700000000.0, 'MsMpEng.exe', 75.0, 300.0, 50.0, 10.0, 'hash_msmpeng', 'signed', 'system', 'os_maintenance', 'services.exe', 0, 0)
        """, ("laptop-aviral", ts))
    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    assert res["verdict"] == "explained_os"
    assert res["tier"] == "nominal"


def test_b1_case3_no_context_insufficient_context(tmp_path: Path):
    db_path = setup_db(tmp_path)
    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    assert res["verdict"] == "insufficient_context"
    assert res["tier"] == "unknown"


def test_b1_case4_periodic_outbound_temp_process_unexplained_threat_only_at_k2(tmp_path: Path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    # Window 1 (k=1)
    w1_start = "2026-10-18T10:00:00Z"
    w1_end = "2026-10-18T10:05:00Z"
    cfg_sources = {"collectors_enabled": ["os_events", "connection_events"]}
    populate_ticks(conn, "laptop-aviral", w1_start, num_ticks=20, user_idle_s=600.0, is_user_active=0)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 6666, 1700000000.0, 'bad.exe', 45.0, 100.0, 0.0, 0.0, 'malware_hash', 'unsigned', 'temp', 'other', 'unknown', 0, 0)
        """, ("laptop-aviral", ts))
        conn.execute("""
            INSERT INTO connection_events (device_id, ts, pid, create_time, process_name, remote_ip, remote_port, proto, local_port)
            VALUES (?, ?, 6666, 1700000000.0, 'bad.exe', '198.51.100.99', 4444, 'tcp', ?)
        """, ("laptop-aviral", ts, 50000 + i))
    conn.commit()
    conn.close()

    res1 = triage("laptop-aviral", w1_start, w1_end, ["cpu_percent"], db_path, config=cfg_sources)
    assert res1["verdict"] == "network_suspicious"
    assert res1["tier"] == "investigate"
    assert res1["persistence_k"] == 1

    # Window 2 (consecutive: k=2)
    conn = sqlite3.connect(str(db_path))
    w2_start = "2026-10-18T10:05:00Z"
    w2_end = "2026-10-18T10:10:00Z"
    for i in range(1, 21):
        ts = f"2026-10-18T10:{5 + i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO context_samples (device_id, ts, foreground_pid, foreground_process, user_idle_s, is_user_active)
            VALUES (?, ?, ?, ?, ?, ?)
        """, ("laptop-aviral", ts, 6666, "bad.exe", 600.0, 0))
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 6666, 1700000000.0, 'bad.exe', 45.0, 100.0, 0.0, 0.0, 'malware_hash', 'unsigned', 'temp', 'other', 'unknown', 0, 0)
        """, ("laptop-aviral", ts))
        conn.execute("""
            INSERT INTO connection_events (device_id, ts, pid, create_time, process_name, remote_ip, remote_port, proto, local_port)
            VALUES (?, ?, 6666, 1700000000.0, 'bad.exe', '198.51.100.99', 4444, 'tcp', ?)
        """, ("laptop-aviral", ts, 51000 + i))
    conn.commit()
    conn.close()

    res2 = triage("laptop-aviral", w2_start, w2_end, ["cpu_percent"], db_path, config=cfg_sources)
    assert res2["verdict"] == "unexplained_threat"
    assert res2["tier"] == "critical"
    assert res2["persistence_k"] >= 2


def test_b1_case5_signed_browser_download_explained_user(tmp_path: Path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=2.0, is_user_active=1, foreground="chrome.exe")

    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 1000, 1700000000.0, 'chrome.exe', 20.0, 600.0, 0.0, 0.0, 'chrome_hash', 'signed', 'program_files', 'browser', 'explorer.exe', 1, 1)
        """, ("laptop-aviral", ts))
        conn.execute("""
            INSERT INTO connection_events (device_id, ts, pid, create_time, process_name, remote_ip, remote_port, proto, local_port)
            VALUES (?, ?, 1000, 1700000000.0, 'chrome.exe', '142.250.190.46', 443, 'tcp', ?)
        """, ("laptop-aviral", ts, 52000 + i))
    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["net_bytes_recv"], db_path)
    assert res["verdict"] == "explained_user"
    assert res["tier"] == "nominal"
    assert "inferred: per-process bytes unavailable" in res["evidence"]["user_activity"].get("evidence_flag", "")


def test_b1_case6_two_devices_independent(tmp_path: Path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    # laptop-alice: populated with active build tool
    populate_ticks(conn, "laptop-alice", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=5.0, is_user_active=1)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 4000, 1700000000.0, 'cargo.exe', 85.0, 450.0, 10.0, 50.0, 'hash1', 'signed', 'program_files', 'build_tool', 'cmd.exe', 1, 1)
        """, ("laptop-alice", ts))
    conn.commit()
    conn.close()

    # Alice has context -> explained_user
    res_alice = triage("laptop-alice", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    assert res_alice["verdict"] == "explained_user"

    # Bob has no data -> insufficient_context
    res_bob = triage("laptop-bob", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    assert res_bob["verdict"] == "insufficient_context"


def test_b1_case7_temp_folder_chrome_idle_user_not_explained_user(tmp_path: Path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=300.0, is_user_active=0)

    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 2000, 1700000000.0, 'chrome.exe', 85.0, 200.0, 0.0, 0.0, 'fake_hash', 'unsigned', 'temp', 'browser', 'cmd.exe', 0, 0)
        """, ("laptop-aviral", ts))
    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    assert res["verdict"] == "unexplained_no_network", "Temp masquerading chrome with idle user and zero network must be unexplained_no_network at k=1"
    assert res["tier"] == "investigate"


def test_b1_case8_defender_1116_not_explained_os(tmp_path: Path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=600.0, is_user_active=0)

    # Defender detection event (threat, not maintenance)
    conn.execute("""
        INSERT INTO os_events (device_id, ts, provider, event_id, event_name, level)
        VALUES ('laptop-aviral', '2026-10-18T10:01:00Z', 'Microsoft-Windows-Windows Defender', 1116, 'MALWAREPROTECTION_STATE_MALWARE_DETECTED', 'Warning')
    """)

    # E7: Insert process rows for MsMpEng so window satisfies coverage and reaches Step 3
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 1234, 1700000000.0, 'MsMpEng.exe', 85.0, 200.0, 10.0, 10.0, 'ms_hash', 'microsoft', 'system', 'system', 'services.exe', 0, 0)
        """, (ts,))

    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    assert res["verdict"] == "unexplained_no_network", "Defender 1116 detection must evaluate as unexplained_no_network"
    assert res["tier"] == "investigate"
    assert res["evidence"]["os_maintenance"]["threat_detection_found"] is True



def test_b1_case9_one_row_window_insufficient_context(tmp_path: Path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    # Only 1 single tick inserted in a 5-minute window (coverage = 1/20 = 5% < 80%)
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=1, user_idle_s=5.0, is_user_active=1)
    conn.execute("""
        INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
        VALUES ('laptop-aviral', '2026-10-18T10:00:15Z', 4000, 1700000000.0, 'cargo.exe', 85.0, 450.0, 10.0, 50.0, 'hash1', 'signed', 'program_files', 'build_tool', 'cmd.exe', 1, 1)
    """)
    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    assert res["verdict"] == "insufficient_context"
    assert res["tier"] == "unknown"


def test_b1_case10_beacon_k2_missing_os_events_capped_at_network_suspicious(tmp_path: Path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    # Pre-seed window 1 in triage_results with suspicious finding
    w1_start = "2026-10-18T10:00:00Z"
    w1_end = "2026-10-18T10:05:00Z"
    conn.execute("""
        INSERT INTO triage_results (device_id, window_start, window_end, verdict, tier, suspicious_identity, suspicious_endpoint, persistence_k, evidence_json)
        VALUES ('laptop-aviral', ?, ?, 'network_suspicious', 'investigate', 'bad.exe:temp', '198.51.100.99:4444', 1, '{}')
    """, (w1_start, w1_end))

    # Window 2 has missing os_events source (explicit missing_source)
    w2_start = "2026-10-18T10:05:00Z"
    w2_end = "2026-10-18T10:10:00Z"
    for i in range(1, 21):
        ts = f"2026-10-18T10:{5 + i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO context_samples (device_id, ts, foreground_pid, foreground_process, user_idle_s, is_user_active)
            VALUES (?, ?, 6666, 'bad.exe', 600.0, 0)
        """, ("laptop-aviral", ts))
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 6666, 1700000000.0, 'bad.exe', 45.0, 100.0, 0.0, 0.0, 'malware_hash', 'unsigned', 'temp', 'other', 'unknown', 0, 0)
        """, ("laptop-aviral", ts))
        conn.execute("""
            INSERT INTO connection_events (device_id, ts, pid, create_time, process_name, remote_ip, remote_port, proto, local_port)
            VALUES (?, ?, 6666, 1700000000.0, 'bad.exe', '198.51.100.99', 4444, 'tcp', ?)
        """, ("laptop-aviral", ts, 51000 + i))
    conn.commit()
    conn.close()

    # Provide config indicating os_events is an unreadable/missing source
    cfg = {"missing_sources": ["os_events"]}
    res = triage("laptop-aviral", w2_start, w2_end, ["cpu_percent"], db_path, config=cfg)
    assert res["verdict"] == "network_suspicious", "Missing os_events source must cap verdict at network_suspicious"
    assert res["tier"] == "investigate"


def test_b1_case11_unsigned_binary_approved_dev_root_k2_not_threat(tmp_path: Path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    # Window 1: 10:00:00 to 10:05:00
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=5.0, is_user_active=1)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 7777, 1700000000.0, 'my_test_bin.exe', 90.0, 150.0, 0.0, 0.0, 'hash_test', 'unsigned', 'dev_root', 'build_tool', 'cmd.exe', 1, 1)
        """, (ts,))

    # Window 2: adjacent 10:05:00 to 10:10:00 (k=2 chain)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{5 + i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO context_samples (device_id, ts, foreground_pid, foreground_process, user_idle_s, is_user_active)
            VALUES ('laptop-aviral', ?, 7777, 'my_test_bin.exe', 5.0, 1)
        """, (ts,))
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 7777, 1700000000.0, 'my_test_bin.exe', 90.0, 150.0, 0.0, 0.0, 'hash_test', 'unsigned', 'dev_root', 'build_tool', 'cmd.exe', 1, 1)
        """, (ts,))
    conn.commit()
    conn.close()

    # WITH approved_dev_roots: when exe_class == 'dev_root', weak trait is lifted because ancestor_interactive == 1 and spawn_user_active == 1 -> explained_user
    cfg_with_roots = {
        "approved_dev_roots": {"laptop-aviral": [r"C:\Workspace\project"]},
        "collectors_enabled": ["os_events", "connection_events"],
    }
    res_w1 = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path, config=cfg_with_roots)
    res_w2 = triage("laptop-aviral", "2026-10-18T10:05:00Z", "2026-10-18T10:10:00Z", ["cpu_percent"], db_path, config=cfg_with_roots)
    assert res_w1["verdict"] == "explained_user"
    assert res_w2["verdict"] == "explained_user"
    assert res_w2["tier"] == "nominal"

    # Non-dev_root class (e.g. user_profile): non-empty roots list must NOT help it
    db_path_user_profile = tmp_path / "telemetry_context_up.db"
    import shutil
    shutil.copyfile(str(db_path), str(db_path_user_profile))
    conn_up = sqlite3.connect(str(db_path_user_profile))
    conn_up.execute("UPDATE process_samples SET exe_class = 'user_profile'")
    conn_up.execute("DELETE FROM triage_results")
    conn_up.commit()
    conn_up.close()
    res_up = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path_user_profile, config=cfg_with_roots)
    assert res_up["verdict"] != "explained_user", "non-dev_root class must not be helped by roots list"

    # WITHOUT approved_dev_roots on an identical copy of the DB data:
    db_path_no_roots = tmp_path / "telemetry_context_no_roots.db"
    shutil.copyfile(str(db_path), str(db_path_no_roots))
    conn_no = sqlite3.connect(str(db_path_no_roots))
    conn_no.execute("DELETE FROM triage_results")
    conn_no.commit()
    conn_no.close()

    cfg_no_roots = {
        "approved_dev_roots": {},
        "collectors_enabled": ["os_events", "connection_events"],
    }
    res_w1_no = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path_no_roots, config=cfg_no_roots)
    res_w2_no = triage("laptop-aviral", "2026-10-18T10:05:00Z", "2026-10-18T10:10:00Z", ["cpu_percent"], db_path_no_roots, config=cfg_no_roots)
    assert res_w1_no["verdict"] == "unexplained_no_network"
    assert res_w2_no["verdict"] == "unexplained_no_network"
    assert res_w2["verdict"] != res_w2_no["verdict"], "Approved dev roots must change the outcome from unexplained_no_network to explained_user"


def test_b1_case12_cargo_build_active_start_continues_explained_user_while_idle(tmp_path: Path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    # User is currently idle (user_idle_s = 600, is_user_active = 0)
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=600.0, is_user_active=0)

    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 4000, 1700000000.0, 'cargo.exe', 90.0, 400.0, 0.0, 0.0, 'cargo_hash', 'signed', 'program_files', 'build_tool', 'cmd.exe', 1, 1)
        """, ("laptop-aviral", ts))
    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    assert res["verdict"] == "explained_user", "Interactive provenance (spawn_user_active=1, ancestor_interactive=1) persists while user is idle"
    assert res["tier"] == "nominal"


def test_b1_case13_idle_node_powershell_not_explained_app(tmp_path: Path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=600.0, is_user_active=0)

    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 8888, 1700000000.0, 'node.exe', 85.0, 300.0, 0.0, 0.0, 'node_hash', 'signed', 'program_files', 'developer_tools', 'services.exe', 0, 0)
        """, ("laptop-aviral", ts))
    # Historical baseline for node.exe
    for i in range(1, 21):
        ts = f"2026-10-18T08:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 8888, 1700000000.0, 'node.exe', 85.0, 300.0, 0.0, 0.0, 'node_hash', 'signed', 'program_files', 'developer_tools', 'services.exe', 0, 0)
        """, (ts,))
    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    assert res["verdict"] == "unexplained_no_network", "LOLBins / interpreters in never_explain_app can NEVER be explained_app in Step 2"
    assert res["tier"] == "investigate"


def test_b1_case14_build_tool_cpu_plus_separate_net_out_not_explained(tmp_path: Path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=5.0, is_user_active=1)

    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        # cargo explains CPU
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 4000, 1700000000.0, 'cargo.exe', 85.0, 450.0, 0.0, 0.0, 'hash1', 'signed', 'program_files', 'build_tool', 'cmd.exe', 1, 1)
        """, ("laptop-aviral", ts))
        # unassociated process sending network outbound
        conn.execute("""
            INSERT INTO connection_events (device_id, ts, pid, create_time, process_name, remote_ip, remote_port, proto, local_port)
            VALUES (?, ?, 9999, 1700000000.0, 'mystery.exe', '198.51.100.5', 9001, 'tcp', ?)
        """, ("laptop-aviral", ts, 53000 + i))
    conn.commit()
    conn.close()

    # Both CPU and net_bytes_sent fired!
    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent", "net_bytes_sent"], db_path)
    assert res["verdict"] == "network_suspicious", "Spike with unexplained net_bytes_sent cannot be fully explained by build tool"
    assert res["tier"] == "investigate"


def test_b1_case15_self_processes_excluded(tmp_path: Path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=5.0, is_user_active=1)

    # Registered agent PID and create_time
    agent_pid = 12345
    agent_create_time = 1700000000.0
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, ?, ?, 'python.exe', 85.0, 50.0, 0.0, 0.0, 'py_hash', 'signed', 'program_files', 'developer_tools', 'services.exe', 1, 1)
        """, ("laptop-aviral", ts, agent_pid, agent_create_time))
    conn.commit()
    conn.close()

    # WITH self registry: python.exe is excluded as self, leaving no process to explain CPU spike
    cfg_with_self = {"self_registry": {"agent": (agent_pid, agent_create_time)}}
    res_with_self = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path, config=cfg_with_self)
    assert res_with_self["verdict"] == "unexplained_no_network"

    # WITHOUT self registry: python.exe is treated as normal user process and explains CPU spike
    cfg_no_self = {"self_registry": {}}
    res_no_self = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path, config=cfg_no_self)
    assert res_no_self["verdict"] == "explained_user"
    assert res_with_self["verdict"] != res_no_self["verdict"], "Ignoring the self registry must yield a different verdict"


def test_b1_case16_median_mad_ignoring_previously_flagged_windows(tmp_path: Path):
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    # Flagged previous window in triage_results
    conn.execute("""
        INSERT INTO triage_results (device_id, window_start, window_end, verdict, tier, suspicious_identity, suspicious_endpoint, persistence_k, evidence_json)
        VALUES ('laptop-aviral', '2026-10-18T09:00:00Z', '2026-10-18T09:05:00Z', 'unexplained_threat', 'critical', 'worker.exe:other', NULL, 2, '{}')
    """)

    # Populate historical samples during the flagged window
    for i in range(1, 21):
        ts = f"2026-10-18T09:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 9000, 1700000000.0, 'worker.exe', 95.0, 200.0, 0.0, 0.0, 'w_hash', 'signed', 'program_files', 'worker', 'services.exe', 0, 0)
        """, (ts,))

    # Current window under evaluation
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=600.0, is_user_active=0)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 9000, 1700000000.0, 'worker.exe', 95.0, 200.0, 0.0, 0.0, 'w_hash', 'signed', 'program_files', 'worker', 'services.exe', 0, 0)
        """, (ts,))
    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    # The clean baseline rule requires that historical samples from the unexplained window are excluded.
    # Without valid clean historical baseline, worker.exe cannot be explained_app.
    assert res["verdict"] != "explained_app"
