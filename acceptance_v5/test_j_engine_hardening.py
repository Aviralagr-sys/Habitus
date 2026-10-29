"""
acceptance_v5/test_j_engine_hardening.py — Tests for J1-J6 engine hardening.
"""

import sqlite3
from pathlib import Path
import pytest

from telemetry.triage import (
    triage,
    init_context_db,
)


def setup_db(tmp_path: Path) -> Path:
    db_path = tmp_path / "telemetry_context.db"
    init_context_db(db_path)
    return db_path


def populate_ticks(conn, device_id: str, window_start: str, num_ticks: int = 20,
                   user_idle_s: float = 600.0, is_user_active: int = 0,
                   foreground: str = "worker.exe") -> None:
    from datetime import datetime, timedelta
    start_dt = datetime.fromisoformat(window_start.replace("Z", "+00:00"))
    for i in range(1, num_ticks + 1):
        tick_dt = start_dt + timedelta(seconds=i * 15)
        ts = tick_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
        conn.execute("""
            INSERT INTO context_samples
              (device_id, ts, foreground_pid, foreground_process, user_idle_s, is_user_active)
            VALUES (?, ?, 4000, ?, ?, ?)
        """, (device_id, ts, foreground, user_idle_s, is_user_active))
    conn.commit()


# ==============================================================================
# J1: Steps 2 and 3 checkable fired metrics & empty list fail-closed
# ==============================================================================

def test_j1_net_only_spike_with_defender_not_explained_os(tmp_path: Path):
    """
    J1: Net-only spike + Defender 1000 + MsMpEng present => NOT explained_os.
    Every fired metric must be checkable (cpu/mem/io) in Step 3.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=600.0, is_user_active=0)
    conn.execute("""
        INSERT INTO os_events (device_id, ts, provider, event_id, event_name, level)
        VALUES ('laptop-aviral', '2026-10-18T10:02:00Z', 'Microsoft-Windows-Windows Defender', 1000, 'ScanStarted', 'info')
    """)

    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 1234, 1700000000.0, 'MsMpEng.exe', 85.0, 150.0,
                    10.0, 10.0, 'ms_hash', 'microsoft', 'system', 'system',
                    'services.exe', 0, 0)
        """, (ts,))
    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 ["net_bytes_sent"], db_path)
    assert res["verdict"] != "explained_os", "Network-only spike cannot be explained by OS Defender maintenance"
    assert res["evidence"]["os_maintenance"]["explained"] is False


def test_j1_empty_fired_metrics_not_explained_os(tmp_path: Path):
    """
    J1: Empty fired_metrics list must fail closed in Step 3 (not explained_os),
    even if routine Defender scan and MsMpEng are present.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=600.0, is_user_active=0)
    conn.execute("""
        INSERT INTO os_events (device_id, ts, provider, event_id, event_name, level)
        VALUES ('laptop-aviral', '2026-10-18T10:02:00Z', 'Microsoft-Windows-Windows Defender', 1000, 'ScanStarted', 'info')
    """)

    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 1234, 1700000000.0, 'MsMpEng.exe', 85.0, 150.0,
                    10.0, 10.0, 'ms_hash', 'microsoft', 'system', 'system',
                    'services.exe', 0, 0)
        """, (ts,))
    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 [], db_path)
    assert res["verdict"] != "explained_os", "Empty fired_metrics must fail closed and not be explained_os"
    assert res["evidence"]["os_maintenance"]["explained"] is False


def test_j1_empty_fired_metrics_not_explained_app(tmp_path: Path):
    """
    J1: Empty fired_metrics list must fail closed in Step 2 and Step 3 (not explained_app).
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    # Constant historical baseline
    for i in range(1, 21):
        ts = f"2026-10-18T08:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 4000, 1700000000.0, 'worker.exe', 5.0, 50.0,
                    0.0, 0.0, 'w_hash', 'signed', 'program_files', 'worker',
                    'services.exe', 0, 0)
        """, (ts,))

    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=600.0, is_user_active=0)

    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 4000, 1700000000.0, 'worker.exe', 5.0, 50.0,
                    0.0, 0.0, 'w_hash', 'signed', 'program_files', 'worker',
                    'services.exe', 0, 0)
        """, (ts,))
    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 [], db_path)
    assert res["verdict"] != "explained_app", "Empty fired_metrics must fail closed and not be explained_app"
    assert res["evidence"]["app_behaviour"]["explained"] is False


# ==============================================================================
# J2: classify_exe_path boundary-safe roots & temp/downloads checked first
# ==============================================================================

def test_j2_classify_exe_path_boundary_safety_and_precedence():
    """
    J2: Boundary-safe root match (root + "\\" or exact), and check temp and downloads
    BEFORE dev_root so roots never lift strong classes.
    """
    from telemetry.catalog import classify_exe_path

    # Root C:\dev vs C:\devious\x.exe => not dev_root
    assert classify_exe_path(r"C:\devious\x.exe", [r"C:\dev"]) != "dev_root"
    assert classify_exe_path(r"C:\devious\x.exe", [r"C:\dev"]) == "other"

    # Root C:\dev with subpath => dev_root
    assert classify_exe_path(r"C:\dev\app.exe", [r"C:\dev"]) == "dev_root"
    assert classify_exe_path(r"C:\dev\sub\app.exe", [r"C:\dev"]) == "dev_root"

    # Root C:\Users\aviral with a path under \AppData\Local\Temp\ => temp
    assert classify_exe_path(r"C:\Users\aviral\AppData\Local\Temp\mal.exe", [r"C:\Users\aviral"]) == "temp"

    # Root equal to a Downloads folder => downloads
    assert classify_exe_path(r"C:\Users\aviral\Downloads\installer.exe", [r"C:\Users\aviral\Downloads"]) == "downloads"


# ==============================================================================
# J3: Per-metric MAD floors in Step 2
# ==============================================================================

def test_j3_memory_mad_floor_500mb_current_505mb_explained(tmp_path: Path):
    """
    J3: memory 500 MB history +-2 MB, current 505 MB => explained.
    With median=500 MB and mad=1.0 MB:
    - Old fixed floor (1.0): mod_z = 0.6745 * 5.0 / 1.0 = 3.3725 > 3.0 -> NOT explained.
    - New per-metric floor (max(1.0, 1% of 500) = 5.0): mod_z = 0.6745 * 5.0 / 5.0 = 0.6745 <= 3.0 -> explained_app.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    # Historical baseline: 10 samples around 500 MB +- 2 MB (alternating 499, 501 -> med=500, mad=1.0)
    for i in range(1, 11):
        ts = f"2026-10-18T08:{i*15//60:02d}:{i*15%60:02d}Z"
        mem = 499.0 if i % 2 == 1 else 501.0
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 4000, 1700000000.0, 'worker.exe', 1.0, ?,
                    0.0, 0.0, 'w_hash', 'signed', 'program_files', 'worker',
                    'services.exe', 0, 0)
        """, (ts, mem))

    # Current window: idle user
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=600.0, is_user_active=0)

    # Current window: memory at 505 MB
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 4000, 1700000000.0, 'worker.exe', 1.0, 505.0,
                    0.0, 0.0, 'w_hash', 'signed', 'program_files', 'worker',
                    'services.exe', 0, 0)
        """, (ts,))
    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 ["memory"], db_path)
    assert res["verdict"] == "explained_app", f"Expected explained_app with per-metric floor, got {res['verdict']}"
    assert res["evidence"]["app_behaviour"]["explained"] is True


def test_j3_memory_mad_floor_500mb_current_1000mb_not_explained(tmp_path: Path):
    """
    J3: memory 500 MB history +-2 MB, current 1000 MB => NOT explained.
    Even with floor=5.0 MB: mod_z = 0.6745 * 500 / 5.0 = 67.45 > 3.0.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    for i in range(1, 11):
        ts = f"2026-10-18T08:{i*15//60:02d}:{i*15%60:02d}Z"
        mem = 499.0 if i % 2 == 1 else 501.0
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 4000, 1700000000.0, 'worker.exe', 1.0, ?,
                    0.0, 0.0, 'w_hash', 'signed', 'program_files', 'worker',
                    'services.exe', 0, 0)
        """, (ts, mem))

    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=600.0, is_user_active=0)

    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 4000, 1700000000.0, 'worker.exe', 1.0, 1000.0,
                    0.0, 0.0, 'w_hash', 'signed', 'program_files', 'worker',
                    'services.exe', 0, 0)
        """, (ts,))
    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 ["memory"], db_path)
    assert res["verdict"] != "explained_app", f"Expected not explained_app, got {res['verdict']}"
    assert res["evidence"]["app_behaviour"]["explained"] is False


# ==============================================================================
# J4: Baseline exclusion of secondary findings, k>=2 escalation, strong trait zero net
# ==============================================================================

def test_j4_a_baseline_excludes_secondary_finding_windows(tmp_path: Path):
    """
    J4 (a): Windows explained with a secondary finding are excluded from the clean baseline like other flagged windows.
    Historical window W0 (08:00 - 08:05) had verdict 'explained_user' with secondary_finding.
    W0 contained 10 samples of 50% CPU.
    Prior clean history had 10 samples of 5% CPU.
    Current window (10:00) has 50% CPU.
    If W0 is excluded: median=5%, so 50% CPU fails baseline -> NOT explained_app.
    If W0 is not excluded: median=50%, so 50% CPU passes baseline -> explained_app.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    # Prior clean history: 10 samples of 5.0% CPU
    for i in range(1, 11):
        ts = f"2026-10-18T07:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 4000, 1700000000.0, 'worker.exe', 5.0, 50.0,
                    0.0, 0.0, 'w_hash', 'signed', 'program_files', 'worker',
                    'services.exe', 0, 0)
        """, (ts,))

    # W0: 08:00 - 08:05 in triage_results with secondary_finding and tier investigate
    conn.execute("""
        INSERT INTO triage_results
          (device_id, window_start, window_end, verdict, tier, suspicious_identity,
           suspicious_endpoint, persistence_k, secondary_finding, evidence_json)
        VALUES ('laptop-aviral', '2026-10-18T08:00:00Z', '2026-10-18T08:05:00Z',
                'explained_user', 'investigate', NULL, '198.51.100.99:4444', 1,
                'outbound beaconing to 198.51.100.99:4444',
                '{"side_scan": {"checked": true, "secondary_finding": "outbound beaconing to 198.51.100.99:4444"}}')
    """)

    # W0 process samples: 10 samples of 50% CPU
    for i in range(1, 11):
        ts = f"2026-10-18T08:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 4000, 1700000000.0, 'worker.exe', 50.0, 50.0,
                    0.0, 0.0, 'w_hash', 'signed', 'program_files', 'worker',
                    'services.exe', 0, 0)
        """, (ts,))

    # Current window: 10:00 - 10:05, idle user
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=600.0, is_user_active=0)

    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 4000, 1700000000.0, 'worker.exe', 50.0, 50.0,
                    0.0, 0.0, 'w_hash', 'signed', 'program_files', 'worker',
                    'services.exe', 0, 0)
        """, (ts,))
    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 ["cpu_percent"], db_path)
    assert res["verdict"] != "explained_app", (
        "Window with secondary_finding must be excluded from clean baseline; "
        "worker.exe spike at 50% against clean 5% baseline must not be explained"
    )


def test_j4_b_secondary_finding_k2_escalates_to_unexplained_threat(tmp_path: Path):
    """
    J4 (b): A secondary finding persisting k>=2 on the same endpoint escalates to unexplained_threat
    under the same data-availability gating.
    W1: 10:00 - 10:05 has k=1 on endpoint 198.51.100.99:4444.
    W2: 10:05 - 10:10 has explained_user spike but suspicious connection to 198.51.100.99:4444.
    With os_events and connection_events present, must escalate to unexplained_threat (critical).
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    # Pre-seed W1 with k=1 on endpoint 198.51.100.99:4444
    conn.execute("""
        INSERT INTO triage_results
          (device_id, window_start, window_end, verdict, tier, suspicious_identity,
           suspicious_endpoint, persistence_k, evidence_json)
        VALUES ('laptop-aviral', '2026-10-18T10:00:00Z', '2026-10-18T10:05:00Z',
                'explained_user', 'investigate', NULL, '198.51.100.99:4444', 1,
                '{"side_scan": {"checked": true, "secondary_finding": "suspicious destination port 4444"}}')
    """)

    # W2: User active (Step 1 primary would be explained_user)
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:05:00Z", num_ticks=20, user_idle_s=5.0, is_user_active=1)

    for i in range(1, 21):
        ts = f"2026-10-18T10:{5 + i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 5000, 1700000000.0, 'builder.exe', 85.0, 100.0,
                    0.0, 0.0, 'b_hash', 'signed', 'program_files', 'build_tool',
                    'explorer.exe', 1, 1)
        """, (ts,))

    # Connection event: connection to suspicious port 4444 on 198.51.100.99
    conn.execute("""
        INSERT INTO connection_events
          (device_id, ts, pid, create_time, process_name, remote_ip, remote_port, proto, local_port)
        VALUES ('laptop-aviral', '2026-10-18T10:06:00Z', 5000, 1700000000.0, 'builder.exe',
                '198.51.100.99', 4444, 'tcp', 54321)
    """)

    # Healthy OS event in window (so os_events is not missing)
    conn.execute("""
        INSERT INTO os_events (device_id, ts, provider, event_id, event_name, level)
        VALUES ('laptop-aviral', '2026-10-18T10:06:00Z', 'Microsoft-Windows-Windows Defender',
                2000, 'MALWAREPROTECTION_SIGNATURE_UPDATED', 'Information')
    """)
    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:05:00Z", "2026-10-18T10:10:00Z",
                 ["cpu_percent"], db_path)
    assert res["verdict"] == "unexplained_threat", f"Expected unexplained_threat at k=2, got {res['verdict']}"
    assert res["tier"] == "critical"
    assert res["persistence_k"] == 2
    assert res["secondary_finding"] is not None


def test_j4_c_strong_trait_zero_network_unexplained_no_network(tmp_path: Path):
    """
    J4 (c): Strong trait with zero network evidence => unexplained_no_network at k=1.
    Process running from temp directory (strong trait), idle user, zero network connections.
    At k=1, verdict must be unexplained_no_network, NOT network_suspicious.
    """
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
            VALUES ('laptop-aviral', ?, 7000, 1700000000.0, 'stealth.exe', 90.0, 100.0,
                    0.0, 0.0, 's_hash', 'unsigned', 'temp', 'other',
                    'cmd.exe', 0, 0)
        """, (ts,))
    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 ["cpu_percent"], db_path)
    assert res["verdict"] == "unexplained_no_network", (
        f"Strong trait with zero network evidence must evaluate to unexplained_no_network at k=1, got {res['verdict']}"
    )
    assert res["tier"] == "investigate"


# ==============================================================================
# J5: Tick interval, expected_ticks from config, half-open window boundaries
# ==============================================================================

def test_j5_half_open_window_boundary_tick_belongs_to_one_window(tmp_path: Path):
    """
    J5: Window boundaries half-open so one tick belongs to exactly one window.
    Window 1: 10:00:00Z to 10:05:00Z.
    Window 2: 10:05:00Z to 10:10:00Z.
    A single boundary tick at exactly 10:05:00Z:
    - Under half-open [W_start, W_end): excluded from W1, included in W2.
    - Total membership across adjacent windows must be exactly 1.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    # Insert single boundary tick at 10:05:00Z
    conn.execute("""
        INSERT INTO context_samples (device_id, ts, foreground_pid, foreground_process, user_idle_s, is_user_active)
        VALUES ('laptop-aviral', '2026-10-18T10:05:00Z', 4000, 'worker.exe', 600.0, 0)
    """)
    conn.execute("""
        INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
        VALUES ('laptop-aviral', '2026-10-18T10:05:00Z', 4000, 1700000000.0, 'worker.exe', 5.0, 50.0, 0.0, 0.0, 'h', 'signed', 'program_files', 'worker', 'cmd.exe', 0, 0)
    """)
    conn.commit()
    conn.close()

    res1 = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    res2 = triage("laptop-aviral", "2026-10-18T10:05:00Z", "2026-10-18T10:10:00Z", ["cpu_percent"], db_path)

    v1 = res1["evidence"]["coverage"]["valid_ticks"]
    v2 = res2["evidence"]["coverage"]["valid_ticks"]

    assert v1 == 0, f"Boundary tick at window_end must be excluded from W1 in half-open interval, got {v1}"
    assert v2 == 1, f"Boundary tick at window_start must be included in W2 in half-open interval, got {v2}"
    assert v1 + v2 == 1, f"Boundary tick must belong to exactly one window, got {v1 + v2}"


def test_j5_config_tick_interval_and_expected_ticks(tmp_path: Path):
    """
    J5: Tick interval and expected_ticks come from config (default 15 s, window length / interval).
    With a 300s window and tick_interval_s=30s in config: expected_ticks must be 10.
    With expected_ticks explicitly configured as 42: expected_ticks must be 42.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))
    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=10, user_idle_s=600.0, is_user_active=0)
    conn.close()

    cfg1 = {"thresholds": {"tick_interval_s": 30}}
    res1 = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path, config=cfg1)
    assert res1["evidence"]["coverage"]["expected_ticks"] == 10, (
        f"Expected 10 ticks for 300s / 30s interval, got {res1['evidence']['coverage']['expected_ticks']}"
    )

    cfg2 = {"thresholds": {"expected_ticks": 42}}
    res2 = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path, config=cfg2)
    assert res2["evidence"]["coverage"]["expected_ticks"] == 42, (
        f"Expected 42 explicitly configured ticks, got {res2['evidence']['coverage']['expected_ticks']}"
    )


def test_j5_proc_rows_boundary_excluded_from_prior_window(tmp_path: Path):
    """
    J5 (proc_rows inclusive mutation killer):
    Process sample at exactly window_end (10:05:00Z) must be excluded from Window 1 (10:00 - 10:05).
    If a suspicious strong-trait process sample exists at 10:05:00Z, under half-open boundaries
    [min_bucket, max_bucket) it must NOT trigger a secondary finding or tier investigate for W1.
    Under a mutation where proc_rows is <= max_bucket, it gets included, changing tier to investigate
    and adding a secondary finding, which kills the mutation.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    # Ticks for W1: 10:00:15 through 10:04:45 (19 ticks, > 70% coverage)
    # User is active and explorer consumes CPU
    for i in range(1, 20):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO context_samples (device_id, ts, foreground_pid, foreground_process, user_idle_s, is_user_active)
            VALUES ('laptop-aviral', ?, 2000, 'explorer.exe', 5.0, 1)
        """, (ts,))
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
                                        read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
                                        exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 2000, 1700000000.0, 'explorer.exe', 85.0, 100.0,
                    0.0, 0.0, 'e_hash', 'microsoft', 'system', 'browser', 'system', 1, 1)
        """, (ts,))

    # At EXACTLY window_end (10:05:00Z), an unsigned process in temp folder exists
    conn.execute("""
        INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
                                    read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
                                    exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
        VALUES ('laptop-aviral', '2026-10-18T10:05:00Z', 9999, 1700000000.0, 'evil_boundary.exe', 90.0, 50.0,
                0.0, 0.0, 'bad_hash', 'unsigned', 'temp', 'unknown', 'cmd.exe', 0, 0)
    """)
    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 ["cpu_percent"], db_path)

    # Under half-open [10:00, 10:05), evil_boundary.exe at 10:05:00Z is EXCLUDED from W1
    assert res["verdict"] == "explained_user", f"Expected explained_user, got {res['verdict']}"
    assert res["tier"] == "nominal", f"Expected nominal tier, got {res['tier']}"
    assert res["secondary_finding"] is None, f"Expected no secondary finding, got {res['secondary_finding']}"



# ==============================================================================
# J6: Collector dependencies (per-row ts, retention purge, lifespan, single ts format)
# ==============================================================================

def test_j6_per_row_ts_keeps_4_rows_for_same_pid(tmp_path: Path):
    """
    J6: Per-row ts in context payload models:
    4 ticks of one PID in a single payload must keep 4 distinct rows in process_samples.
    """
    from fastapi.testclient import TestClient
    from telemetry.server import create_app

    server_dir = tmp_path / "server_data"
    app = create_app(data_dir=server_dir, api_key="secret")
    client = TestClient(app)

    # Ingest 4 ticks of the same PID (4000) with distinct timestamps
    payload = {
        "device_id": "laptop-aviral",
        "process_samples": [
            {
                "pid": 4000,
                "ts": "2026-10-18T10:00:00Z",
                "name": "worker.exe",
                "cpu_pct": 10.0,
                "exe_class": "program_files"
            },
            {
                "pid": 4000,
                "ts": "2026-10-18T10:00:15Z",
                "name": "worker.exe",
                "cpu_pct": 15.0,
                "exe_class": "program_files"
            },
            {
                "pid": 4000,
                "ts": "2026-10-18T10:00:30Z",
                "name": "worker.exe",
                "cpu_pct": 20.0,
                "exe_class": "program_files"
            },
            {
                "pid": 4000,
                "ts": "2026-10-18T10:00:45Z",
                "name": "worker.exe",
                "cpu_pct": 25.0,
                "exe_class": "program_files"
            },
        ]
    }

    res = client.post("/api/context/ingest", json=payload, headers={"X-API-Key": "secret"})
    assert res.status_code == 200, res.text

    ctx_db = server_dir / "telemetry_context.db"
    conn = sqlite3.connect(str(ctx_db))
    rows = conn.execute(
        "SELECT ts, pid, cpu_pct FROM process_samples WHERE device_id = 'laptop-aviral' AND pid = 4000 ORDER BY ts ASC"
    ).fetchall()
    conn.close()

    assert len(rows) == 4, f"Expected 4 rows retained for 4 distinct ticks of pid 4000, got {len(rows)}"
    timestamps = [r[0] for r in rows]
    assert timestamps == [
        "2026-10-18T10:00:00Z",
        "2026-10-18T10:00:15Z",
        "2026-10-18T10:00:30Z",
        "2026-10-18T10:00:45Z"
    ]


def test_j6_retention_purge_keeps_under_14_days_deletes_older(tmp_path: Path):
    """
    J6: Retention purge test: keep <14 days, delete older.
    """
    from datetime import datetime, timedelta
    from telemetry.server import purge_expired_context
    from telemetry.triage import init_context_db

    db_path = tmp_path / "telemetry_context.db"
    init_context_db(db_path)

    ref_now = datetime.fromisoformat("2026-10-18T12:00:00+00:00")
    # 5 days old (< 14 days) -> KEEP
    ts_5d = (ref_now - timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
    # 13 days 23 hours old (< 14 days) -> KEEP
    ts_13d = (ref_now - timedelta(days=13, hours=23)).strftime("%Y-%m-%dT%H:%M:%SZ")
    # Exactly 14 days + 1 hour old (>= 14 days) -> DELETE
    ts_14d = (ref_now - timedelta(days=14, hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    # 20 days old (>= 14 days) -> DELETE
    ts_20d = (ref_now - timedelta(days=20)).strftime("%Y-%m-%dT%H:%M:%SZ")

    conn = sqlite3.connect(str(db_path))
    for i, ts in enumerate([ts_5d, ts_13d, ts_14d, ts_20d], start=1):
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
                                        read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
                                        exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, ?, 1000.0, 'proc.exe', 1.0, 10.0, 0.0, 0.0, 'h', 'signed', 'program_files', 'worker', 'cmd.exe', 0, 0)
        """, (ts, i * 1000))
        conn.execute("""
            INSERT INTO context_samples (device_id, ts, foreground_pid, foreground_process, user_idle_s, is_user_active)
            VALUES ('laptop-aviral', ?, ?, 'proc.exe', 10.0, 1)
        """, (ts, i * 1000))
    conn.commit()
    conn.close()

    # Run purge with ref_now
    deleted = purge_expired_context(db_path, now=ref_now)
    assert deleted > 0, "Purge should delete older records"

    conn = sqlite3.connect(str(db_path))
    proc_ts = [r[0] for r in conn.execute("SELECT ts FROM process_samples ORDER BY ts ASC").fetchall()]
    ctx_ts = [r[0] for r in conn.execute("SELECT ts FROM context_samples ORDER BY ts ASC").fetchall()]
    conn.close()

    # Expect exactly ts_13d and ts_5d to remain (< 14 days)
    assert proc_ts == [ts_13d, ts_5d], f"Expected only <14d rows kept in process_samples, got {proc_ts}"
    assert ctx_ts == [ts_13d, ts_5d], f"Expected only <14d rows kept in context_samples, got {ctx_ts}"


def test_j6_retention_purge_20_day_old_row_deleted(tmp_path: Path):
    """
    J6 (retention days=30 mutation killer):
    A 20-day-old row must be deleted under 14-day retention.
    Under a mutation setting retention to 30 days, this test fails (kills the mutation).
    """
    from datetime import datetime, timedelta
    from telemetry.server import purge_expired_context
    from telemetry.triage import init_context_db

    db_path = tmp_path / "telemetry_context.db"
    init_context_db(db_path)

    ref_now = datetime.fromisoformat("2026-10-18T12:00:00+00:00")
    ts_20d = (ref_now - timedelta(days=20)).strftime("%Y-%m-%dT%H:%M:%SZ")

    conn = sqlite3.connect(str(db_path))
    conn.execute("""
        INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
                                    read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
                                    exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
        VALUES ('laptop-aviral', ?, 1000, 1000.0, 'proc.exe', 1.0, 10.0, 0.0, 0.0, 'h', 'signed', 'program_files', 'worker', 'cmd.exe', 0, 0)
    """, (ts_20d,))
    conn.commit()
    conn.close()

    deleted = purge_expired_context(db_path, now=ref_now)
    assert deleted > 0, "Expected purge to delete 20-day-old record"

    conn = sqlite3.connect(str(db_path))
    remaining = conn.execute("SELECT ts FROM process_samples").fetchall()
    conn.close()
    assert len(remaining) == 0, f"A 20-day-old row must be deleted under 14-day retention, but survived: {remaining}"


def test_j6_retention_purge_10_day_old_row_survives(tmp_path: Path):
    """
    J6 (retention days=7 mutation killer):
    A 10-day-old row must survive under 14-day retention.
    Under a mutation setting retention to 7 days, this test fails (kills the mutation).
    """
    from datetime import datetime, timedelta
    from telemetry.server import purge_expired_context
    from telemetry.triage import init_context_db

    db_path = tmp_path / "telemetry_context.db"
    init_context_db(db_path)

    ref_now = datetime.fromisoformat("2026-10-18T12:00:00+00:00")
    ts_10d = (ref_now - timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ")

    conn = sqlite3.connect(str(db_path))
    conn.execute("""
        INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
                                    read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
                                    exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
        VALUES ('laptop-aviral', ?, 1000, 1000.0, 'proc.exe', 1.0, 10.0, 0.0, 0.0, 'h', 'signed', 'program_files', 'worker', 'cmd.exe', 0, 0)
    """, (ts_10d,))
    conn.commit()
    conn.close()

    purge_expired_context(db_path, now=ref_now)

    conn = sqlite3.connect(str(db_path))
    remaining = conn.execute("SELECT ts FROM process_samples").fetchall()
    conn.close()
    assert len(remaining) == 1, f"A 10-day-old row must survive under 14-day retention, but was deleted: {remaining}"



def test_j6_lifespan_handler_replaces_on_event(tmp_path: Path):
    """
    J6: Lifespan handler replacing on_event (no on_event startup deprecation warning, lifespan defined).
    """
    from telemetry.server import create_app

    server_dir = tmp_path / "server_data"
    app = create_app(data_dir=server_dir, api_key="secret")

    # FastAPI router on_event handlers for startup should be empty
    assert len(app.router.on_startup) == 0, f"Expected no on_event startup handlers, got {len(app.router.on_startup)}"
    # Lifespan context must be configured
    assert app.router.lifespan_context is not None, "Expected lifespan_context to be configured on app router"


def test_j6_single_timestamp_format_for_stored_rows(tmp_path: Path):
    """
    J6: Single timestamp format for stored rows: canonical ISO-8601 UTC string (YYYY-MM-DDTHH:MM:SSZ).
    """
    from fastapi.testclient import TestClient
    from telemetry.server import create_app
    import re

    server_dir = tmp_path / "server_data"
    app = create_app(data_dir=server_dir, api_key="secret")
    client = TestClient(app)

    # Ingest payload with varying timestamp representations (e.g., with +00:00, with microseconds)
    payload = {
        "device_id": "laptop-aviral",
        "ts": "2026-10-18T10:00:00.123456+00:00",
        "process_samples": [
            {
                "pid": 5001,
                "ts": "2026-10-18T10:00:00.654321+00:00",
                "name": "svc1.exe",
                "exe_class": "system"
            }
        ],
        "context": {
            "ts": "2026-10-18T10:00:00+00:00",
            "foreground_pid": 5001,
            "user_idle_s": 10.0,
            "is_user_active": 1
        }
    }

    res = client.post("/api/context/ingest", json=payload, headers={"X-API-Key": "secret"})
    assert res.status_code == 200, res.text

    ctx_db = server_dir / "telemetry_context.db"
    conn = sqlite3.connect(str(ctx_db))
    proc_row = conn.execute("SELECT ts FROM process_samples WHERE pid = 5001").fetchone()
    ctx_row = conn.execute("SELECT ts FROM context_samples WHERE foreground_pid = 5001").fetchone()
    conn.close()

    iso_utc_pattern = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
    assert iso_utc_pattern.match(proc_row[0]), f"Stored ts {proc_row[0]} does not match canonical ISO UTC format"
    assert iso_utc_pattern.match(ctx_row[0]), f"Stored ts {ctx_row[0]} does not match canonical ISO UTC format"
    assert proc_row[0] == "2026-10-18T10:00:00Z"
    assert ctx_row[0] == "2026-10-18T10:00:00Z"




