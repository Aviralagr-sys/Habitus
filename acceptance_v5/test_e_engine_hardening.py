"""
acceptance_v5/test_e_engine_hardening.py - Tests for E1-E7 engine hardening requirements.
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


def populate_ticks(conn, device_id, window_start, num_ticks=20, user_idle_s=5.0, is_user_active=1, foreground="worker.exe"):
    for i in range(1, num_ticks + 1):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO context_samples (device_id, ts, foreground_pid, foreground_process, user_idle_s, is_user_active)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (device_id, ts, 4000, foreground, user_idle_s, is_user_active))
    conn.commit()


# ==============================================================================
# E1: Attribution in every step
# ==============================================================================

def test_e1_weak_trait_spikes_normal_proc_baseline_not_explained_app(tmp_path: Path):
    """
    Step 2 attribution: process whose own value is compared to baseline must hold >=0.70 share.
    Process X (weak trait, downloads) causes spike at 95% CPU.
    Process Y (worker.exe) has normal history (2% CPU) and current 2% CPU (share 2/97 < 0.70).
    Must NOT be explained_app.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    # Historical baseline for Y (worker.exe)
    for i in range(1, 21):
        ts = f"2026-10-18T08:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 4000, 1700000000.0, 'worker.exe', 2.0, 50.0, 0.0, 0.0, 'w_hash', 'signed', 'program_files', 'worker', 'services.exe', 0, 0)
        """, (ts,))

    # Current window: user idle
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=600.0, is_user_active=0)

    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        # Process X: unknown weak-trait process causing the spike
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 7777, 1700000000.0, 'unknown_spike.exe', 95.0, 100.0, 0.0, 0.0, 'u_hash', 'unsigned', 'downloads', 'other', 'cmd.exe', 0, 0)
        """, (ts,))
        # Process Y: quiet normal process
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 4000, 1700000000.0, 'worker.exe', 2.0, 50.0, 0.0, 0.0, 'w_hash', 'signed', 'program_files', 'worker', 'services.exe', 0, 0)
        """, (ts,))

    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    assert res["verdict"] != "explained_app"


def test_e1_defender_scan_with_maint_proc_low_share_not_explained_os(tmp_path: Path):
    """
    Step 3 attribution: maintenance process must hold >=0.70 share of the fired metric.
    Defender 1000 in window + MsMpEng at 2% while unknown process holds 90% -> NOT explained_os.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=600.0, is_user_active=0)

    # Defender scan event 1000
    conn.execute("""
        INSERT INTO os_events (device_id, ts, provider, event_id, event_name, level)
        VALUES ('laptop-aviral', '2026-10-18T10:02:00Z', 'Microsoft-Windows-Windows Defender', 1000, 'ScanStarted', 'info')
    """)

    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        # MsMpEng running at low CPU (2%)
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 1234, 1700000000.0, 'MsMpEng.exe', 2.0, 150.0, 10.0, 10.0, 'ms_hash', 'microsoft', 'system', 'system', 'services.exe', 0, 0)
        """, (ts,))
        # Another process consuming 90% CPU
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 9999, 1700000000.0, 'rogue.exe', 90.0, 150.0, 0.0, 0.0, 'r_hash', 'unsigned', 'temp', 'other', 'explorer.exe', 0, 0)
        """, (ts,))

    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    assert res["verdict"] != "explained_os"


# ==============================================================================
# E2: MAD == 0 scale floor / not-explained
# ==============================================================================

def test_e2_constant_history_spike_not_explained_app(tmp_path: Path):
    """
    MAD == 0 must not mean normal.
    History constant 5.0, current 95.0 -> NOT explained_app.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    # Historical samples for worker.exe: all constant 5.0 CPU
    for i in range(1, 21):
        ts = f"2026-10-18T08:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 4000, 1700000000.0, 'worker.exe', 5.0, 50.0, 0.0, 0.0, 'w_hash', 'signed', 'program_files', 'worker', 'services.exe', 0, 0)
        """, (ts,))

    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=600.0, is_user_active=0)

    # Current window: worker.exe runs at 95.0 CPU (owns 100% of CPU)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 4000, 1700000000.0, 'worker.exe', 95.0, 50.0, 0.0, 0.0, 'w_hash', 'signed', 'program_files', 'worker', 'services.exe', 0, 0)
        """, (ts,))

    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    assert res["verdict"] != "explained_app"
    assert res["evidence"]["app_behaviour"]["explained"] is False


def test_e2_small_nonzero_mad_spike_not_explained_app(tmp_path: Path):
    """
    H1: Small non-zero MAD (history alternating 4, 5, 6; current 95) must NOT be explained_app.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    # Historical samples for worker.exe: alternating 4.0, 5.0, 6.0 CPU
    vals = [4.0, 5.0, 6.0]
    for i in range(1, 21):
        ts = f"2026-10-18T08:{i*15//60:02d}:{i*15%60:02d}Z"
        val = vals[(i - 1) % len(vals)]
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 4000, 1700000000.0, 'worker.exe', ?, 50.0, 0.0, 0.0, 'w_hash', 'signed', 'program_files', 'worker', 'services.exe', 0, 0)
        """, (ts, val))

    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=600.0, is_user_active=0)

    # Current window: worker.exe runs at 95.0 CPU
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 4000, 1700000000.0, 'worker.exe', 95.0, 50.0, 0.0, 0.0, 'w_hash', 'signed', 'program_files', 'worker', 'services.exe', 0, 0)
        """, (ts,))

    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    assert res["verdict"] != "explained_app"
    assert res["evidence"]["app_behaviour"]["explained"] is False


# ==============================================================================
# E3: Step 1 Hardening (Weak traits disqualify, User categories only, Ticks alignment)
# ==============================================================================

def test_e3_step1_weak_trait_cannot_explain_user(tmp_path: Path):
    """
    Step 1: a process with any weak trait (e.g. unsigned in user_profile) cannot explain.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=5.0, is_user_active=1)

    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 5555, 1700000000.0, 'custom_browser.exe', 85.0, 300.0, 0.0, 0.0, 'cb_hash', 'unsigned', 'user_profile', 'browser', 'explorer.exe', 0, 0)
        """, (ts,))

    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    assert res["verdict"] != "explained_user"


def test_e3_step1_non_user_category_cannot_explain_user(tmp_path: Path):
    """
    Step 1: process category must be a user category from the design.
    Category 'worker' or 'other' cannot be explained_user even if user is active.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=5.0, is_user_active=1)

    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 5555, 1700000000.0, 'bg_worker.exe', 85.0, 300.0, 0.0, 0.0, 'bg_hash', 'signed', 'program_files', 'worker', 'services.exe', 0, 0)
        """, (ts,))

    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    assert res["verdict"] != "explained_user"


def test_e3_step1_user_active_must_hold_in_consuming_ticks(tmp_path: Path):
    """
    Step 1: user-active must hold in the ticks where the process consumes the resource, not any single tick.
    User active only at tick 1 (idle for ticks 2-20 where 90% CPU is consumed).
    Without interactive provenance, cannot be explained_user.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    # Tick 1: user active. Ticks 2-20: user idle.
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        idle_s = 5.0 if i == 1 else 600.0
        active = 1 if i == 1 else 0
        conn.execute("""
            INSERT INTO context_samples (device_id, ts, foreground_pid, foreground_process, user_idle_s, is_user_active)
            VALUES ('laptop-aviral', ?, 1234, 'chrome.exe', ?, ?)
        """, (ts, idle_s, active))

        # chrome consumes 0% in tick 1, 90% in ticks 2-20
        cpu = 0.0 if i == 1 else 90.0
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 1234, 1700000000.0, 'chrome.exe', ?, 300.0, 0.0, 0.0, 'ch_hash', 'signed', 'program_files', 'browser', 'explorer.exe', 0, 0)
        """, (ts, cpu))

    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    assert res["verdict"] != "explained_user"


# ==============================================================================
# E4: Fail Closed from Data (Empty os_events / connection_events without agent_start)
# ==============================================================================

def test_e4_fail_closed_empty_os_events_no_unexplained_threat(tmp_path: Path):
    """
    E4: Fail closed from data: os_events count as missing when device has no rows from that source
    and no agent_start covering it.
    With NO injected config, empty os_events => cannot escalate to unexplained_threat, capped at network_suspicious.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    # Seed previous window in triage_results with k=1 for the same endpoint
    conn.execute("""
        INSERT INTO triage_results (device_id, window_start, window_end, verdict, tier, suspicious_identity, suspicious_endpoint, persistence_k, evidence_json)
        VALUES ('laptop-aviral', '2026-10-18T10:00:00Z', '2026-10-18T10:05:00Z', 'network_suspicious', 'investigate', 'temp_bot.exe:temp', '198.51.100.99:4444', 1, '{}')
    """)

    # Current window W2: 10:05:00 to 10:10:00
    for i in range(1, 21):
        ts = f"2026-10-18T10:{5 + i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO context_samples (device_id, ts, foreground_pid, foreground_process, user_idle_s, is_user_active)
            VALUES ('laptop-aviral', ?, 8888, 'temp_bot.exe', 600.0, 0)
        """, (ts,))
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 8888, 1700000000.0, 'temp_bot.exe', 45.0, 100.0, 0.0, 0.0, 'bot_hash', 'unsigned', 'temp', 'other', 'unknown', 0, 0)
        """, (ts,))
        conn.execute("""
            INSERT INTO connection_events (device_id, ts, pid, create_time, process_name, remote_ip, remote_port, proto, local_port)
            VALUES ('laptop-aviral', ?, 8888, 1700000000.0, 'temp_bot.exe', '198.51.100.99', 4444, 'tcp', ?)
        """, (ts, 52000 + i))

    # Note: os_events is completely empty for laptop-aviral!
    conn.commit()
    conn.close()

    # Call triage with config=None (NO injected config!)
    res = triage("laptop-aviral", "2026-10-18T10:05:00Z", "2026-10-18T10:10:00Z", ["cpu_percent"], db_path, config=None)
    assert res["verdict"] != "unexplained_threat", "Empty os_events data must prevent unexplained_threat escalation"
    assert res["verdict"] == "network_suspicious"
    assert res["tier"] == "investigate"


# ==============================================================================
# E5: Persistence Adjacency, Explained Secondary Recording, No Silent Loss
# ==============================================================================

def test_e5_persistence_resets_to_1_on_time_gap(tmp_path: Path):
    """
    E5: k increments only if previous window_end == this window_start (tolerance one tick).
    A 3-hour gap resets k to 1.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    # Previous window ended at 07:05:00Z (3 hours before 10:00:00Z)
    conn.execute("""
        INSERT INTO triage_results (device_id, window_start, window_end, verdict, tier, suspicious_identity, suspicious_endpoint, persistence_k, evidence_json)
        VALUES ('laptop-aviral', '2026-10-18T07:00:00Z', '2026-10-18T07:05:00Z', 'network_suspicious', 'investigate', 'temp_bot.exe:temp', '198.51.100.99:4444', 1, '{}')
    """)

    # Current window W: 10:00:00 to 10:05:00
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=600.0, is_user_active=0)
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 8888, 1700000000.0, 'temp_bot.exe', 45.0, 100.0, 0.0, 0.0, 'bot_hash', 'unsigned', 'temp', 'other', 'unknown', 0, 0)
        """, (ts,))
        conn.execute("""
            INSERT INTO connection_events (device_id, ts, pid, create_time, process_name, remote_ip, remote_port, proto, local_port)
            VALUES ('laptop-aviral', ?, 8888, 1700000000.0, 'temp_bot.exe', '198.51.100.99', 4444, 'tcp', ?)
        """, (ts, 52000 + i))

    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    assert res["persistence_k"] == 1, "3-hour gap must reset persistence k to 1"


def test_e5_explained_with_secondary_finding_recorded_and_tracks_persistence(tmp_path: Path):
    """
    E5: Record explained-with-secondary_finding windows in triage_results too.
    Two explained+secondary windows on the same endpoint => k=2 => tier investigate.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    # Window 1: 10:00:00 to 10:05:00
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=2.0, is_user_active=1, foreground="chrome.exe")
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        # User app explains CPU
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 1000, 1700000000.0, 'chrome.exe', 85.0, 300.0, 0.0, 0.0, 'ch_hash', 'signed', 'program_files', 'browser', 'explorer.exe', 1, 1)
        """, (ts,))
        # Secondary suspicious connection on port 4444
        conn.execute("""
            INSERT INTO connection_events (device_id, ts, pid, create_time, process_name, remote_ip, remote_port, proto, local_port)
            VALUES ('laptop-aviral', ?, 9999, 1700000000.0, 'backdoor.exe', '198.51.100.99', 4444, 'tcp', ?)
        """, (ts, 53000 + i))
    conn.commit()

    res1 = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    assert res1["verdict"] == "explained_user"
    assert res1["tier"] == "investigate"
    assert res1["secondary_finding"] is not None
    assert res1["persistence_k"] == 1

    # Verify W1 was recorded into triage_results
    c = conn.cursor()
    c.execute("SELECT verdict, persistence_k, suspicious_endpoint FROM triage_results WHERE window_start = '2026-10-18T10:00:00Z'")
    row1 = c.fetchone()
    assert row1 is not None, "Window 1 explained-with-secondary must be recorded in triage_results"
    assert row1[1] == 1

    # Window 2: adjacent window 10:05:00 to 10:10:00
    for i in range(1, 21):
        ts = f"2026-10-18T10:{5 + i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO context_samples (device_id, ts, foreground_pid, foreground_process, user_idle_s, is_user_active)
            VALUES ('laptop-aviral', ?, 1000, 'chrome.exe', 2.0, 1)
        """, (ts,))
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 1000, 1700000000.0, 'chrome.exe', 85.0, 300.0, 0.0, 0.0, 'ch_hash', 'signed', 'program_files', 'browser', 'explorer.exe', 1, 1)
        """, (ts,))
        conn.execute("""
            INSERT INTO connection_events (device_id, ts, pid, create_time, process_name, remote_ip, remote_port, proto, local_port)
            VALUES ('laptop-aviral', ?, 9999, 1700000000.0, 'backdoor.exe', '198.51.100.99', 4444, 'tcp', ?)
        """, (ts, 54000 + i))
    conn.commit()
    conn.close()

    res2 = triage("laptop-aviral", "2026-10-18T10:05:00Z", "2026-10-18T10:10:00Z", ["cpu_percent"], db_path)
    assert res2["verdict"] == "explained_user"
    assert res2["tier"] == "investigate"
    assert res2["persistence_k"] == 2


# ==============================================================================
# E6: Defender Rules Match Provider AND Event ID
# ==============================================================================

def test_e6_defender_rules_require_defender_provider(tmp_path: Path):
    """
    E6: Defender rules match provider "Microsoft-Windows-Windows Defender" AND event_id.
    Provider "Application Error" with event_id 1000 does NOT count as routine Defender maintenance.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=600.0, is_user_active=0)

    # Event ID 1000 from Application Error (crash), NOT Defender!
    conn.execute("""
        INSERT INTO os_events (device_id, ts, provider, event_id, event_name, level)
        VALUES ('laptop-aviral', '2026-10-18T10:02:00Z', 'Application Error', 1000, 'AppCrash', 'error')
    """)

    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 1234, 1700000000.0, 'MsMpEng.exe', 85.0, 150.0, 10.0, 10.0, 'ms_hash', 'microsoft', 'system', 'system', 'services.exe', 0, 0)
        """, (ts,))

    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    assert res["verdict"] != "explained_os", "Application Error event 1000 must NOT match Defender maintenance"





