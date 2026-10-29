"""
acceptance_v5/test_k_hardening.py — Tests for K-round hardening requirements.
"""

from pathlib import Path
import sqlite3
import pytest

from telemetry.triage import triage, init_context_db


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
# L1: Mutation Check Entries Uniqueness & Harness Error-Tolerant Precheck
# ==============================================================================

def test_l1_every_mutation_exact_old_appears_once_and_new_differs():
    """
    L1: For every MUTATIONS entry in tools/mutation_check.py,
    exact_old appears exactly once in its target file and exact_new != exact_old.
    """
    from tools.mutation_check import MUTATIONS, TRIAGE_FILE, CATALOG_FILE, SERVER_FILE

    assert len(MUTATIONS) > 0, "MUTATIONS list must not be empty"

    for name, exact_old, exact_new, test_id in MUTATIONS:
        assert exact_old != exact_new, f"[{name}] exact_new must differ from exact_old"

        target_file = None
        for candidate in (TRIAGE_FILE, CATALOG_FILE, SERVER_FILE):
            if candidate.exists() and exact_old in candidate.read_text(encoding="utf-8"):
                target_file = candidate
                break

        assert target_file is not None, (
            f"[{name}] exact_old string not found in triage.py, catalog.py, or server.py"
        )

        content = target_file.read_text(encoding="utf-8")
        count = content.count(exact_old)
        assert count == 1, (
            f"[{name}] exact_old string must appear exactly once in {target_file.name}, found {count}"
        )


def test_l1_harness_prechecks_all_entries_and_continues_as_error_without_aborting(tmp_path: Path):
    """
    L1: The harness prechecks all entries before running any,
    and continues past a bad entry as ERROR instead of aborting.
    """
    from tools.mutation_check import precheck_mutations, run_mutation_check

    bad_mutations = [
        ("bad_mutation_not_found", "this string definitely does not exist in any file 123456", "replacement", "some_test"),
        ("bad_mutation_same_new", "if coverage_ratio < min_tick_coverage_ratio:", "if coverage_ratio < min_tick_coverage_ratio:", "some_test"),
    ]

    # 1. precheck_mutations identifies errors across all entries without raising
    errors = precheck_mutations(bad_mutations)
    assert len(errors) == 2, f"Expected 2 precheck errors, got {len(errors)}: {errors}"
    assert "bad_mutation_not_found" in errors
    assert "bad_mutation_same_new" in errors

    # 2. run_mutation_check handles bad entries as ERROR and continues without aborting
    log_dir = tmp_path / "mutation_logs"
    # Calling run_mutation_check with bad mutations must NOT raise ValueError or abort
    run_mutation_check(mutations=bad_mutations, log_dir=log_dir)

    # Each bad mutation gets logged with ERROR status in its log file
    log1 = log_dir / "bad_mutation_not_found.txt"
    assert log1.exists()
    assert "ERROR" in log1.read_text(encoding="utf-8")


# ==============================================================================
# K2: Strong Trait Process Side-Scan on Explained Windows
# ==============================================================================

def test_k2_strong_trait_side_scan_on_explained_os(tmp_path: Path):
    """
    K2: A strong-trait process (temp, unsigned) is present while Defender 1000 + MsMpEng
    explains the window. Result must be tier investigate with secondary_finding naming the strong trait.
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
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 9999, 1700000000.0, 'dropper.exe', 0.5, 20.0,
                    0.0, 0.0, 'drop_hash', 'unsigned', 'temp', 'other',
                    'cmd.exe', 0, 0)
        """, (ts,))
    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 ["cpu_percent"], db_path)
    assert res["verdict"] == "explained_os"
    assert res["tier"] == "investigate", f"Expected tier investigate for strong-trait presence, got {res['tier']}"
    assert res["secondary_finding"] is not None
    assert "dropper.exe" in res["secondary_finding"] or "temp" in res["secondary_finding"]


def test_k2_strong_trait_side_scan_on_explained_user(tmp_path: Path):
    """
    K2: A strong-trait process (temp, unsigned) is present while active user explains the window.
    Result must be tier investigate with secondary_finding naming the strong trait.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    populate_ticks(conn, "laptop-aviral", "2026-10-18T10:00:00Z", num_ticks=20, user_idle_s=5.0, is_user_active=1)

    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 2000, 1700000000.0, 'chrome.exe', 85.0, 200.0,
                    0.0, 0.0, 'c_hash', 'signed', 'program_files', 'browser',
                    'explorer.exe', 1, 1)
        """, (ts,))
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 9999, 1700000000.0, 'dropper.exe', 0.5, 20.0,
                    0.0, 0.0, 'drop_hash', 'unsigned', 'temp', 'other',
                    'cmd.exe', 0, 0)
        """, (ts,))
    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 ["cpu_percent"], db_path)
    assert res["verdict"] == "explained_user"
    assert res["tier"] == "investigate", f"Expected tier investigate for strong-trait presence, got {res['tier']}"
    assert res["secondary_finding"] is not None
    assert "dropper.exe" in res["secondary_finding"] or "temp" in res["secondary_finding"]


def test_k2_strong_trait_side_scan_on_explained_app(tmp_path: Path):
    """
    K2: A strong-trait process (temp, unsigned) is present while historical baseline explains the window.
    Result must be tier investigate with secondary_finding naming the strong trait.
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    # History baseline for worker.exe at 50% CPU
    for i in range(1, 21):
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
        conn.execute("""
            INSERT INTO process_samples
              (device_id, ts, pid, create_time, name, cpu_pct, memory_mb,
               read_bytes_rate, write_bytes_rate, exe_hash, signature_status,
               exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 9999, 1700000000.0, 'dropper.exe', 0.5, 20.0,
                    0.0, 0.0, 'drop_hash', 'unsigned', 'temp', 'other',
                    'cmd.exe', 0, 0)
        """, (ts,))
    conn.commit()
    conn.close()

    res = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                 ["cpu_percent"], db_path)
    assert res["verdict"] == "explained_app"
    assert res["tier"] == "investigate", f"Expected tier investigate for strong-trait presence, got {res['tier']}"
    assert res["secondary_finding"] is not None
    assert "dropper.exe" in res["secondary_finding"] or "temp" in res["secondary_finding"]


# ==============================================================================
# K3: Reject Unparseable Timestamps with HTTP 422 (Never Substitute now())
# ==============================================================================

def test_k3_canonical_ts_raises_on_unparseable_string():
    """
    K3: canonical_ts must reject unparseable ts and never substitute now().
    """
    from telemetry.server import canonical_ts

    with pytest.raises(ValueError):
        canonical_ts("invalid-garbage-timestamp")

    with pytest.raises(ValueError):
        canonical_ts("2026-99-99T99:99:99Z")


def test_k3_ingest_rejects_unparseable_payload_ts_with_422(tmp_path: Path):
    """
    K3: HTTP ingest endpoint rejects unparseable batch payload.ts with HTTP 422.
    """
    from fastapi.testclient import TestClient
    from telemetry.server import create_app

    server_dir = tmp_path / "server_data"
    app = create_app(data_dir=server_dir, api_key="secret")
    client = TestClient(app)

    payload = {
        "device_id": "laptop-aviral",
        "ts": "invalid-timestamp-string",
        "process_samples": [
            {"pid": 100, "name": "app.exe", "exe_class": "system"}
        ]
    }
    res = client.post("/api/context/ingest", json=payload, headers={"X-API-Key": "secret"})
    assert res.status_code == 422, f"Expected HTTP 422 for unparseable payload.ts, got {res.status_code}"


def test_k3_ingest_rejects_unparseable_row_ts_with_422(tmp_path: Path):
    """
    K3: HTTP ingest endpoint rejects unparseable per-row ts with HTTP 422.
    """
    from fastapi.testclient import TestClient
    from telemetry.server import create_app

    server_dir = tmp_path / "server_data"
    app = create_app(data_dir=server_dir, api_key="secret")
    client = TestClient(app)

    payload = {
        "device_id": "laptop-aviral",
        "ts": "2026-10-18T10:00:00Z",
        "process_samples": [
            {"pid": 100, "ts": "corrupt-row-timestamp", "name": "app.exe", "exe_class": "system"}
        ]
    }
    res = client.post("/api/context/ingest", json=payload, headers={"X-API-Key": "secret"})
    assert res.status_code == 422, f"Expected HTTP 422 for unparseable row ts, got {res.status_code}"


# ==============================================================================
# K4: Single MAD Floors Config Source & Overrides Take Effect
# ==============================================================================

def test_k4_single_mad_floors_source_in_triage_config():
    """
    K4: Verify that triage_config.yaml has a single mad_floors block under thresholds
    and no duplicate top-level mad_floors.
    """
    import yaml
    from telemetry.triage import TriageConfig

    cfg_path = Path(__file__).parent.parent / "src" / "telemetry" / "triage_config.yaml"
    with open(cfg_path, "r", encoding="utf-8") as f:
        raw = yaml.safe_load(f)

    assert "mad_floors" in raw["thresholds"], "thresholds must contain mad_floors"
    assert "mad_floors" not in raw, "Duplicate top-level mad_floors must be removed from triage_config.yaml"

    config_obj = TriageConfig.load_default()
    assert config_obj.mad_floors["cpu_pct"] == 1.0
    assert config_obj.mad_floors["memory_min_mb"] == 1.0
    assert config_obj.mad_floors["memory_pct_median"] == 0.01


def test_k4_config_overrides_take_effect(tmp_path: Path):
    """
    K4: Verify that config overrides for mad_floors take effect during triage().
    Baseline: memory 500 MB history +-2 MB (med=500, mad=1.0), current 505 MB.
    With default config: explained (effective MAD floor is 5.0 MB).
    With strict config override (memory_pct_median=0.0001, memory_min_mb=0.1):
    effective MAD becomes 1.0 MB, so deviation 5 MB yields mod_z 3.37 > 3.0 -> NOT explained.
    """
    from telemetry.triage import triage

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
            VALUES ('laptop-aviral', ?, 4000, 1700000000.0, 'worker.exe', 1.0, 505.0,
                    0.0, 0.0, 'w_hash', 'signed', 'program_files', 'worker',
                    'services.exe', 0, 0)
        """, (ts,))
    conn.commit()
    conn.close()

    # 1. Default config: memory 505 MB is explained
    res_default = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                         ["memory"], db_path)
    assert res_default["verdict"] == "explained_app"

    # 2. Strict override via thresholds.mad_floors: memory 505 MB is NOT explained
    strict_config = {
        "thresholds": {
            "mad_floors": {
                "cpu_pct": 1.0,
                "memory_min_mb": 0.1,
                "memory_pct_median": 0.0001,
                "io_min_bytes": 1024.0,
                "io_pct_median": 0.01,
            }
        }
    }
    res_override = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z",
                          ["memory"], db_path, config=strict_config)
    assert res_override["verdict"] != "explained_app", f"Expected override to prevent explained_app, got {res_override['verdict']}"


# ==============================================================================
# L3: Ingest Atomicity & Pinning Test for Strong Trait at k>=2 in Explained Window
# ==============================================================================

def test_l3_ingest_atomicity_stores_zero_rows_on_422(tmp_path: Path):
    """
    L3: Valid first row plus bad-ts second row returns 422 and stores
    zero rows in every context table (process_samples, connection_events,
    context_samples, os_events).
    """
    from fastapi.testclient import TestClient
    from telemetry.server import create_app

    server_dir = tmp_path / "server_data"
    app = create_app(data_dir=server_dir, api_key="secret")
    client = TestClient(app)

    payload = {
        "device_id": "laptop-aviral",
        "ts": "2026-10-18T10:00:00Z",
        "process_samples": [
            {"pid": 100, "ts": "2026-10-18T10:00:00Z", "name": "valid.exe", "exe_class": "system"},
            {"pid": 101, "ts": "invalid-unparseable-ts", "name": "bad.exe", "exe_class": "system"}
        ],
        "connection_events": [
            {"ts": "2026-10-18T10:00:00Z", "pid": 100, "process_name": "valid.exe", "remote_ip": "1.1.1.1", "remote_port": 443, "proto": "tcp", "local_port": 50000}
        ],
        "context": {
            "ts": "2026-10-18T10:00:00Z",
            "foreground_pid": 100,
            "foreground_process": "valid.exe",
            "user_idle_s": 5.0,
            "is_user_active": 1
        },
        "os_events": [
            {"ts": "2026-10-18T10:00:00Z", "provider": "Microsoft-Windows-Windows Defender", "event_id": 1000, "event_name": "Scan Started", "level": "Information"}
        ]
    }

    res = client.post("/api/context/ingest", json=payload, headers={"X-API-Key": "secret"})
    assert res.status_code == 422, f"Expected 422 for unparseable timestamp, got {res.status_code}"

    # Every context table must contain zero rows
    db_path = server_dir / "telemetry_context.db"
    assert db_path.exists(), "telemetry_context.db should exist"
    conn = sqlite3.connect(str(db_path))
    for tbl in ("process_samples", "connection_events", "context_samples", "os_events"):
        count = conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
        assert count == 0, f"Table {tbl} must have 0 rows after 422 rollback, found {count}"
    conn.close()


def test_l3_pinning_strong_trait_in_explained_window_stays_investigate_at_k2(tmp_path: Path):
    """
    L3 Pinning test: A strong-trait process (temp, unsigned) in an explained window
    stays tier investigate even at k>=2 (known limit pending real telemetry).
    """
    db_path = setup_db(tmp_path)
    conn = sqlite3.connect(str(db_path))

    # W1: 10:00 - 10:05
    for i in range(1, 21):
        ts = f"2026-10-18T10:{i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO context_samples (device_id, ts, foreground_pid, foreground_process, user_idle_s, is_user_active)
            VALUES ('laptop-aviral', ?, 100, 'code.exe', 5.0, 1)
        """, (ts,))
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 1000, 1700000000.0, 'MsMpEng.exe', 85.0, 200.0, 0.0, 0.0, 'h1', 'signed', 'system', 'os_maintenance', 'services.exe', 0, 0)
        """, (ts,))
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 2000, 1700000000.0, 'dropper.exe', 1.0, 20.0, 0.0, 0.0, 'h2', 'unsigned', 'temp', 'unknown', 'cmd.exe', 0, 0)
        """, (ts,))

    conn.execute("""
        INSERT INTO os_events (device_id, ts, provider, event_id, event_name, level)
        VALUES ('laptop-aviral', '2026-10-18T10:02:00Z', 'Microsoft-Windows-Windows Defender', 1000, 'Scan Started', 'Information')
    """)
    conn.commit()
    conn.close()

    res1 = triage("laptop-aviral", "2026-10-18T10:00:00Z", "2026-10-18T10:05:00Z", ["cpu_percent"], db_path)
    assert res1["verdict"] == "explained_os"
    assert res1["tier"] == "investigate"
    assert res1["secondary_finding"] is not None
    assert "dropper.exe" in res1["secondary_finding"]
    assert res1["persistence_k"] == 1

    # W2: 10:05 - 10:10 (adjacent)
    conn = sqlite3.connect(str(db_path))
    for i in range(1, 21):
        ts = f"2026-10-18T10:{5 + i*15//60:02d}:{i*15%60:02d}Z"
        conn.execute("""
            INSERT INTO context_samples (device_id, ts, foreground_pid, foreground_process, user_idle_s, is_user_active)
            VALUES ('laptop-aviral', ?, 100, 'code.exe', 5.0, 1)
        """, (ts,))
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 1000, 1700000000.0, 'MsMpEng.exe', 85.0, 200.0, 0.0, 0.0, 'h1', 'signed', 'system', 'os_maintenance', 'services.exe', 0, 0)
        """, (ts,))
        conn.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES ('laptop-aviral', ?, 2000, 1700000000.0, 'dropper.exe', 1.0, 20.0, 0.0, 0.0, 'h2', 'unsigned', 'temp', 'unknown', 'cmd.exe', 0, 0)
        """, (ts,))

    conn.execute("""
        INSERT INTO os_events (device_id, ts, provider, event_id, event_name, level)
        VALUES ('laptop-aviral', '2026-10-18T10:07:00Z', 'Microsoft-Windows-Windows Defender', 1000, 'Scan Started', 'Information')
    """)
    conn.commit()
    conn.close()

    res2 = triage("laptop-aviral", "2026-10-18T10:05:00Z", "2026-10-18T10:10:00Z", ["cpu_percent"], db_path)
    # Pinning assertion: must stay tier investigate even at k>=2, and NOT escalate to critical/unexplained_threat
    assert res2["verdict"] == "explained_os"
    assert res2["tier"] == "investigate", f"Expected tier investigate at k>=2, got {res2['tier']}"
    assert res2["persistence_k"] == 2
    assert "dropper.exe" in res2["secondary_finding"]


def test_l3_triage_design_documents_strong_trait_k2_limit():
    """
    L3: TRIAGE_DESIGN.md must document the known limit that a strong-trait process
    in an explained window stays tier investigate even at k>=2 pending real telemetry.
    """
    design_path = Path(__file__).parent.parent / "TRIAGE_DESIGN.md"
    assert design_path.exists()
    content = design_path.read_text(encoding="utf-8")
    assert "strong-trait process in an explained window stays tier investigate even at k>=2" in content or \
           "strong-trait process in an explained window stays tier investigate even at k" in content, (
        "TRIAGE_DESIGN.md must document the strong-trait k>=2 tier investigate limit"
    )




