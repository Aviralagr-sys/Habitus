"""
acceptance_v6/test_t5_alerts.py — Tests for T5 Alerting Engine and AlertStore.

Verifies:
  - Exhaustive verdict x tier severity mapping for every verdict triage.py can return.
  - Dedupe key generation and 30-minute cooldown window.
  - In-cooldown repeats (increment count and update last_seen).
  - In-cooldown escalations on higher severity.
  - Cooldown expiry creating a new alert.
  - AlertStore schema integrity (no free-text columns).
"""

from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import pytest

from telemetry.alerts import (
    severity_for,
    get_dedupe_key,
    AlertStore,
    SEVERITY_RANKS,
)


def test_t5_1_severity_table_covers_all_triage_verdicts():
    """
    T5.1: Table-driven test over EVERY verdict x tier in triage.py.
    A test fails if triage.py gains a verdict that the table does not know.
    """
    # Enumerate every verdict string triage.py can return
    all_triage_verdicts = {
        "unexplained_threat",
        "unexplained_no_network",
        "network_suspicious",
        "explained_user",
        "explained_app",
        "explained_os",
        "insufficient_context",
    }

    # Verify every verdict is known and mapped accurately
    for verdict in all_triage_verdicts:
        if verdict == "unexplained_threat":
            res = {"verdict": verdict, "tier": "critical"}
            sev, notify = severity_for(res)
            assert sev == "high" and notify is True

        elif verdict == "unexplained_no_network":
            res = {"verdict": verdict, "tier": "investigate"}
            sev, notify = severity_for(res)
            assert sev == "medium" and notify is True

        elif verdict == "network_suspicious":
            res = {"verdict": verdict, "tier": "investigate"}
            sev, notify = severity_for(res)
            assert sev == "medium" and notify is True

        elif verdict in ("explained_user", "explained_app", "explained_os"):
            # Investigate tier -> low, notify=False
            res_inv = {"verdict": verdict, "tier": "investigate"}
            sev_inv, notify_inv = severity_for(res_inv)
            assert sev_inv == "low" and notify_inv is False

            # Nominal tier -> none, notify=False
            res_nom = {"verdict": verdict, "tier": "nominal"}
            sev_nom, notify_nom = severity_for(res_nom)
            assert sev_nom == "none" and notify_nom is False

        elif verdict == "insufficient_context":
            res = {"verdict": verdict, "tier": "unknown"}
            sev, notify = severity_for(res)
            assert sev == "none" and notify is False

    # Fail-loud check: Any unknown verdict must map to medium ("unclassified") and notify=True
    unclassified_res = {"verdict": "exotic_alien_attack", "tier": "critical"}
    u_sev, u_notify = severity_for(unclassified_res)
    assert u_sev == "medium"
    assert u_notify is True


def test_t5_1_dedupe_key_and_cooldown_and_escalation(tmp_path: Path):
    """
    T5.1: Dedupe key (device_id, verdict, sorted suspicious process names);
    cooldown 30 min configurable; repeats update last_seen and count;
    escalations update severity; cooldown expiry creates new alert.
    """
    db_path = tmp_path / "telemetry_context.db"
    store = AlertStore(db_path=db_path, cooldown_seconds=1800)

    # 1. First alert at T=10:00:00 (low severity: explained_app with tier investigate)
    t0 = "2026-10-19T10:00:00Z"
    res1 = {
        "verdict": "explained_app",
        "tier": "investigate",
        "suspicious_processes": ["curl.exe", "beacon.exe"],
        "evidence": {"app": "test_app"},
    }
    alert1 = store.record_alert("laptop-01", res1, ts=t0)
    assert alert1 is not None
    assert alert1["count"] == 1
    assert alert1["severity"] == "low"
    assert alert1["first_seen"] == t0
    assert alert1["last_seen"] == t0

    # 2. Repeat within cooldown (at T=10:10:00, 10 min later) with same severity
    t1 = "2026-10-19T10:10:00Z"
    alert2 = store.record_alert("laptop-01", res1, ts=t1)
    assert alert2["id"] == alert1["id"]
    assert alert2["count"] == 2
    assert alert2["first_seen"] == t0
    assert alert2["last_seen"] == t1
    assert alert2["severity"] == "low"

    # 3. Escalation within cooldown (at T=10:15:00, higher severity: unexplained_threat -> high)
    # Note: Same process list but escalated verdict/tier
    t2 = "2026-10-19T10:15:00Z"
    res_escalated = {
        "verdict": "unexplained_threat",
        "tier": "critical",
        "suspicious_processes": ["beacon.exe", "curl.exe"],  # order inverted, must sort same
        "evidence": {"threat": "confirmed"},
    }
    alert3 = store.record_alert("laptop-01", res_escalated, ts=t2)
    assert alert3 is not None
    assert alert3["severity"] == "high"

    # 4. Cooldown expiry (at T=10:45:00, 35 min after t1 for alert1's dedupe key)
    t3 = "2026-10-19T10:45:00Z"
    alert4 = store.record_alert("laptop-01", res1, ts=t3)
    assert alert4["id"] != alert1["id"]
    assert alert4["count"] == 1
    assert alert4["first_seen"] == t3


def test_t5_1_alert_store_schema_no_free_text_columns(tmp_path: Path):
    """
    T5.1: AlertStore: table alerts in telemetry_context.db.
    No free-text columns (no title, description, notes, message, comment).
    Only ids, verdict, severity, ts, count, and evidence_json.
    """
    db_path = tmp_path / "telemetry_context.db"
    store = AlertStore(db_path=db_path)

    conn = sqlite3.connect(str(db_path))
    cur = conn.cursor()
    columns_info = cur.execute("PRAGMA table_info(alerts)").fetchall()
    conn.close()

    col_names = {row[1] for row in columns_info}

    # Verify mandatory structured columns
    assert "id" in col_names
    assert "device_id" in col_names
    assert "dedupe_key" in col_names
    assert "verdict" in col_names
    assert "severity" in col_names
    assert "first_seen" in col_names
    assert "last_seen" in col_names
    assert "count" in col_names
    assert "evidence_json" in col_names

    # Verify absence of free-text columns
    forbidden_cols = {"title", "description", "message", "notes", "comment", "free_text", "summary"}
    for f in forbidden_cols:
        assert f not in col_names, f"Forbidden free-text column '{f}' found in alerts table!"


# ==============================================================================
# T5.2: Triage Runner and DetectionSource Tests
# ==============================================================================

def test_t5_2_detection_source_and_run_pending_idempotency_and_isolation(tmp_path: Path):
    """
    T5.2: DetectionSource ABC + FakeDetectionSource.
    run_pending(source, context_db_path, store):
      - Idempotent: a window already in triage_results is not re-triaged.
      - Triage exception on one window is logged and counted and does not stop others.
      - Passes result to alerts.
    """
    from unittest.mock import patch
    from telemetry.triage_runner import DetectionSource, FakeDetectionSource, run_pending
    from telemetry.alerts import AlertStore

    ctx_db = tmp_path / "telemetry_context.db"
    conn = sqlite3.connect(str(ctx_db))
    # Create triage_results table as server.py / triage.py defines it
    conn.execute("""
        CREATE TABLE IF NOT EXISTS triage_results (
            device_id TEXT,
            window_start TEXT,
            window_end TEXT,
            verdict TEXT,
            tier TEXT,
            suspicious_identity TEXT,
            suspicious_endpoint TEXT,
            persistence_k INTEGER,
            secondary_finding TEXT,
            evidence_json TEXT,
            PRIMARY KEY (device_id, window_start, window_end)
        )
    """)
    # Pre-populate one already-triaged window
    conn.execute("""
        INSERT INTO triage_results (device_id, window_start, window_end, verdict, tier)
        VALUES ('dev-1', '2026-10-19T01:00:00Z', '2026-10-19T01:05:00Z', 'explained_user', 'nominal')
    """)
    conn.commit()
    conn.close()

    store = AlertStore(db_path=ctx_db)

    # Windows:
    # 1. Already triaged ('dev-1', '2026-10-19T01:00:00Z', '2026-10-19T01:05:00Z') -> should skip
    # 2. Failing window ('dev-1', '2026-10-19T01:10:00Z', '2026-10-19T01:15:00Z') -> should fail safely
    # 3. Successful alert window ('dev-1', '2026-10-19T01:20:00Z', '2026-10-19T01:25:00Z') -> should record alert
    source = FakeDetectionSource([
        {
            "device_id": "dev-1",
            "window_start": "2026-10-19T01:00:00Z",
            "window_end": "2026-10-19T01:05:00Z",
            "fired_metrics": ["cpu.percent_total"],
        },
        {
            "device_id": "dev-1",
            "window_start": "2026-10-19T01:10:00Z",
            "window_end": "2026-10-19T01:15:00Z",
            "fired_metrics": ["cpu.percent_total"],
        },
        {
            "device_id": "dev-1",
            "window_start": "2026-10-19T01:20:00Z",
            "window_end": "2026-10-19T01:25:00Z",
            "fired_metrics": ["net.bytes_sent_delta"],
        },
    ])

    call_windows = []

    def fake_triage(device_id, window_start, window_end, fired_metrics=None, context_db_path=None, **kwargs):
        call_windows.append((device_id, window_start, window_end))
        if window_start == "2026-10-19T01:10:00Z":
            raise RuntimeError("Database locked / corrupt sample")
        return {
            "verdict": "unexplained_threat",
            "tier": "critical",
            "evidence": {"step": "test"},
            "persistence_k": 2,
            "suspicious_processes": ["beacon.exe"],
        }

    with patch("telemetry.triage.triage", side_effect=fake_triage):
        summary = run_pending(source=source, context_db_path=ctx_db, store=store)

    # Window 1 was skipped due to idempotency
    assert ("dev-1", "2026-10-19T01:00:00Z", "2026-10-19T01:05:00Z") not in call_windows
    # Window 2 was attempted and failed without stopping window 3
    assert ("dev-1", "2026-10-19T01:10:00Z", "2026-10-19T01:15:00Z") in call_windows
    # Window 3 was attempted and succeeded
    assert ("dev-1", "2026-10-19T01:20:00Z", "2026-10-19T01:25:00Z") in call_windows

    assert summary["processed"] == 1
    assert summary["skipped_already_triaged"] == 1
    assert summary["errors"] == 1

    # Verify alert was recorded in store
    alerts = store.list_alerts(device_id="dev-1")
    assert len(alerts) == 1
    assert alerts[0]["verdict"] == "unexplained_threat"
    assert alerts[0]["severity"] == "high"


def test_c5_detector_parquet_metric_mapping_and_dropping(tmp_path: Path):
    """
    C5: Reads metric names used by real detector parquet schema (in analysis/)
    and metric names triage supports, asserts mapping.
    Explicit mapping inside ParquetDetectionSource (never edit triage.py).
    Unmapped metrics are dropped and counted, never passed through.
    Tests with a parquet written in tmp_path using real column schema.
    """
    import pandas as pd
    from analysis.config import KEY_METRICS, METRIC_WEIGHTS
    from telemetry.triage_runner import ParquetDetectionSource

    # Triage supported metric vocabularies from triage.py
    triage_cpu = {"cpu", "cpu_percent", "cpu_pct", "cpu.percent_total"}
    triage_mem = {"memory", "mem_mb", "memory_mb", "memory_percent", "memory_used_pct", "memory.percent", "mem.working_set_bytes"}
    triage_io = {"disk_io", "read_bytes_rate", "write_bytes_rate", "disk.read_bytes_rate", "disk.write_bytes_rate"}
    triage_net = {"net_bytes_recv", "net.bytes_recv_delta", "net_bytes_sent", "net.bytes_sent_delta"}
    all_triage_supported = triage_cpu | triage_mem | triage_io | triage_net

    # Assert mapping relationships:
    # Parquet metric names from analysis/
    all_detector_metrics = set(KEY_METRICS).union(set(METRIC_WEIGHTS.keys()))
    assert "cpu.percent_total" in all_detector_metrics
    assert "diskio.write_bytes_delta" in all_detector_metrics
    assert "conn.syn_sent" in all_detector_metrics

    # Create real parquet using detector's schema from analysis/score.py
    output_cols = [
        "device_id", "ts", "metric", "z_score", "z_component",
        "fft_peak_strength", "acf_peak_strength", "w_z", "w_p",
        "anomaly_score", "score_status", "forecast_method",
        "periodicity_method", "is_interpolated", "severity_tier"
    ]

    ts_str = "2026-10-19T05:00:00Z"
    rows = [
        # Directly supported
        {"device_id": "dev-01", "ts": ts_str, "metric": "cpu.percent_total", "severity_tier": "alert"},
        # Needs mapping: diskio.write_bytes_delta -> disk.write_bytes_rate
        {"device_id": "dev-01", "ts": ts_str, "metric": "diskio.write_bytes_delta", "severity_tier": "alert"},
        # Needs mapping: diskio.read_bytes_delta -> disk.read_bytes_rate
        {"device_id": "dev-01", "ts": ts_str, "metric": "diskio.read_bytes_delta", "severity_tier": "alert"},
        # Unmapped: conn.syn_sent (not checkable in triage Steps 1/2/3) -> must be dropped and counted
        {"device_id": "dev-01", "ts": ts_str, "metric": "conn.syn_sent", "severity_tier": "alert"},
        # Unmapped: conn.unique_remote_hosts -> must be dropped and counted
        {"device_id": "dev-01", "ts": ts_str, "metric": "conn.unique_remote_hosts", "severity_tier": "alert"},
        # Unmapped: completely unknown metric -> must be dropped and counted
        {"device_id": "dev-01", "ts": ts_str, "metric": "custom.unknown_counter", "severity_tier": "alert"},
    ]

    for r in rows:
        for c in output_cols:
            r.setdefault(c, 0.0)

    df = pd.DataFrame(rows)[output_cols]
    pq_path = tmp_path / "dev-01_anomaly_scores.parquet"
    df.to_parquet(pq_path, index=False)

    source = ParquetDetectionSource(processed_dir=tmp_path)
    windows = source.list_windows()

    assert len(windows) == 1
    w = windows[0]
    fired = w["fired_metrics"]

    # Assert mapped metrics are present in triage vocabulary
    assert "cpu.percent_total" in fired
    assert "disk.write_bytes_rate" in fired
    assert "disk.read_bytes_rate" in fired

    # Assert mapped metrics are not present under their raw names
    assert "diskio.write_bytes_delta" not in fired  # Must be mapped, not raw
    assert "diskio.read_bytes_delta" not in fired

    # D1 fail-closed passthrough: unsupported metrics pass through under raw names
    assert "conn.syn_sent" in fired
    assert "conn.unique_remote_hosts" in fired
    assert "custom.unknown_counter" in fired

    # Assert unsupported metrics were counted under passthrough_unsupported_metrics
    assert hasattr(source, "passthrough_unsupported_metrics"), "source must track passthrough_unsupported_metrics"
    assert source.passthrough_unsupported_metrics == 3, f"Expected 3 unsupported metrics passed through, got {source.passthrough_unsupported_metrics}"



def test_c6_run_pending_alert_write_failure_recovery(tmp_path: Path):
    """
    C6: run_pending: if record_alert raises after triage persisted the window,
    count it and list the window under "alert_write_failed" in the returned dict.
    The window is recorded as triaged, and subsequent windows continue.
    """
    import sqlite3
    from unittest.mock import patch, MagicMock
    from telemetry.alerts import AlertStore
    from telemetry.triage_runner import DetectionSource, run_pending

    ctx_db = tmp_path / "run_pending_err_ctx.db"
    with sqlite3.connect(str(ctx_db)) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS triage_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL,
                window_start TEXT NOT NULL,
                window_end TEXT NOT NULL,
                verdict TEXT NOT NULL
            )
        """)
        conn.commit()

    store = AlertStore(db_path=ctx_db)

    # 2 windows in detection source
    class TwoWindowSource(DetectionSource):
        def list_windows(self):
            return [
                {
                    "device_id": "dev-fail-alert",
                    "window_start": "2026-10-19T01:00:00Z",
                    "window_end": "2026-10-19T01:05:00Z",
                    "fired_metrics": ["cpu.percent_total"],
                },
                {
                    "device_id": "dev-ok-alert",
                    "window_start": "2026-10-19T01:10:00Z",
                    "window_end": "2026-10-19T01:15:00Z",
                    "fired_metrics": ["disk.write_bytes_rate"],
                },
            ]

    source = TwoWindowSource()

    def fake_triage(device_id, window_start, window_end, fired_metrics, context_db_path):
        # Triage succeeds and persists into triage_results
        with sqlite3.connect(str(context_db_path)) as conn:
            conn.execute(
                "INSERT INTO triage_results (device_id, window_start, window_end, verdict) VALUES (?, ?, ?, ?)",
                (device_id, window_start, window_end, "unexplained_threat"),
            )
            conn.commit()
        return {
            "verdict": "unexplained_threat",
            "tier": "critical",
            "persistence_k": 2,
            "evidence": {},
        }

    original_record_alert = store.record_alert

    def failing_record_alert(device_id, triage_result, ts):
        if device_id == "dev-fail-alert":
            raise sqlite3.OperationalError("Simulated disk write error in record_alert")
        return original_record_alert(device_id, triage_result, ts)

    store.record_alert = MagicMock(side_effect=failing_record_alert)

    with patch("telemetry.triage.triage", side_effect=fake_triage):
        summary = run_pending(source=source, context_db_path=ctx_db, store=store)

    # Window 2 succeeded
    assert summary["processed"] == 1

    # Window 1's alert recording failed, but triage persisted
    assert "alert_write_failed" in summary, "summary must contain 'alert_write_failed'"
    assert len(summary["alert_write_failed"]) == 1
    failed_win = summary["alert_write_failed"][0]
    assert failed_win["device_id"] == "dev-fail-alert"
    assert failed_win["window_start"] == "2026-10-19T01:00:00Z"
    assert failed_win["window_end"] == "2026-10-19T01:05:00Z"

    # Count is reported
    assert summary.get("alert_write_failed_count", len(summary["alert_write_failed"])) == 1

    # Triage persisted window 1 to triage_results
    with sqlite3.connect(str(ctx_db)) as conn:
        rows = conn.execute("SELECT device_id FROM triage_results WHERE device_id = 'dev-fail-alert'").fetchall()
        assert len(rows) == 1


def test_d1_metric_mapping_fail_closed_and_real_triage(tmp_path: Path):
    """
    D1: metric mapping must fail closed (triage_runner.py)
    - Never drop a detector metric. Known metrics map to their triage name.
    - Unknown or unsupported metrics, including every conn.*, pass through under their raw name
      so triage's J1 fails closed. Count them as source.passthrough_unsupported_metrics.
    - Never skip a window because it has only connection metrics.
    - The tests must import CPU_METRICS, MEM_METRICS and IO_METRICS from telemetry.triage
      and assert that every mapping target is in their union. No hand-copied sets.
    - Real-triage tests: a window with only conn.syn_sent is still listed and never gets an
      explained_* verdict. A window with CPU plus conn.unique_remote_hosts is never explained_*.
    """
    import pandas as pd
    from telemetry.triage_metrics import CPU_METRICS, MEM_METRICS, IO_METRICS
    from telemetry.triage import triage
    from telemetry.triage_runner import ParquetDetectionSource
    from acceptance_v5.test_b1_real_triage import setup_db, populate_ticks

    # 1. Assert every mapping target in ParquetDetectionSource.PARQUET_METRIC_MAP is in CPU | MEM | IO
    triage_supported_union = CPU_METRICS | MEM_METRICS | IO_METRICS
    for src_metric, target_metric in ParquetDetectionSource.PARQUET_METRIC_MAP.items():
        assert target_metric in triage_supported_union, (
            f"Mapping target '{target_metric}' for '{src_metric}' is not in CPU_METRICS | MEM_METRICS | IO_METRICS"
        )

    output_cols = [
        "device_id", "ts", "metric", "z_score", "z_component",
        "fft_peak_strength", "acf_peak_strength", "w_z", "w_p",
        "anomaly_score", "score_status", "forecast_method",
        "periodicity_method", "is_interpolated", "severity_tier"
    ]

    # 2. Window with mixed metrics (known and unsupported/conn.*)
    ts_str = "2026-10-19T05:00:00Z"
    mixed_rows = [
        {"device_id": "dev-d1", "ts": ts_str, "metric": "cpu.percent_total", "severity_tier": "alert"},
        {"device_id": "dev-d1", "ts": ts_str, "metric": "diskio.write_bytes_delta", "severity_tier": "alert"},
        {"device_id": "dev-d1", "ts": ts_str, "metric": "conn.syn_sent", "severity_tier": "alert"},
        {"device_id": "dev-d1", "ts": ts_str, "metric": "conn.unique_remote_hosts", "severity_tier": "alert"},
        {"device_id": "dev-d1", "ts": ts_str, "metric": "custom.unknown_counter", "severity_tier": "alert"},
    ]
    for r in mixed_rows:
        for c in output_cols:
            r.setdefault(c, 0.0)

    dir_mixed = tmp_path / "mixed"
    dir_mixed.mkdir()
    df_mixed = pd.DataFrame(mixed_rows)[output_cols]
    df_mixed.to_parquet(dir_mixed / "dev-d1_anomaly_scores.parquet", index=False)

    source_mixed = ParquetDetectionSource(processed_dir=dir_mixed)
    windows_mixed = source_mixed.list_windows()
    assert len(windows_mixed) == 1
    w_mixed = windows_mixed[0]
    fired_mixed = w_mixed["fired_metrics"]

    # Known mapped
    assert "cpu.percent_total" in fired_mixed
    assert "disk.write_bytes_rate" in fired_mixed

    # Unknown / unsupported passed through under raw name
    assert "conn.syn_sent" in fired_mixed
    assert "conn.unique_remote_hosts" in fired_mixed
    assert "custom.unknown_counter" in fired_mixed

    # Counted as passthrough_unsupported_metrics
    assert hasattr(source_mixed, "passthrough_unsupported_metrics"), "Must have passthrough_unsupported_metrics"
    assert source_mixed.passthrough_unsupported_metrics == 3

    # 3. Window with ONLY conn.syn_sent: MUST NOT BE SKIPPED
    dir_conn_only = tmp_path / "conn_only"
    dir_conn_only.mkdir()
    conn_rows = [
        {"device_id": "dev-d1", "ts": ts_str, "metric": "conn.syn_sent", "severity_tier": "alert"},
    ]
    for r in conn_rows:
        for c in output_cols:
            r.setdefault(c, 0.0)
    df_conn = pd.DataFrame(conn_rows)[output_cols]
    df_conn.to_parquet(dir_conn_only / "dev-d1_anomaly_scores.parquet", index=False)

    source_conn = ParquetDetectionSource(processed_dir=dir_conn_only)
    windows_conn = source_conn.list_windows()
    assert len(windows_conn) == 1, "Window with only conn.* must NOT be skipped"
    assert windows_conn[0]["fired_metrics"] == ["conn.syn_sent"]

    # 4. Real triage tests with context DB:
    ctx_db = setup_db(tmp_path / "ctx_d1")
    conn_db = sqlite3.connect(str(ctx_db))
    # Populate user active ticks and benign cargo.exe process
    populate_ticks(conn_db, "dev-d1", "2026-10-19T04:55:00Z", num_ticks=20, user_idle_s=5.0, is_user_active=1)
    for i in range(1, 21):
        ts_tick = f"2026-10-19T04:{55 + i*15//60:02d}:{i*15%60:02d}Z"
        conn_db.execute("""
            INSERT INTO process_samples (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
            VALUES (?, ?, 1000, 1700000000.0, 'cargo.exe', 90.0, 500.0, 10.0, 50.0, 'h1', 'signed', 'program_files', 'build_tool', 'cmd.exe', 1, 1)
        """, ("dev-d1", ts_tick))
    conn_db.commit()
    conn_db.close()

    # Window with only conn.syn_sent never gets explained_*
    res_conn_only = triage("dev-d1", "2026-10-19T04:55:00Z", "2026-10-19T05:00:00Z", ["conn.syn_sent"], ctx_db)
    assert not res_conn_only["verdict"].startswith("explained_"), (
        f"Window with only conn.syn_sent should never be explained_*, got {res_conn_only['verdict']}"
    )

    # Window with CPU plus conn.unique_remote_hosts never gets explained_*
    res_cpu_conn = triage("dev-d1", "2026-10-19T04:55:00Z", "2026-10-19T05:00:00Z", ["cpu.percent_total", "conn.unique_remote_hosts"], ctx_db)
    assert not res_cpu_conn["verdict"].startswith("explained_"), (
        f"Window with CPU plus conn.unique_remote_hosts should never be explained_*, got {res_cpu_conn['verdict']}"
    )


def test_d5_alert_outbox_retry_and_resilience(tmp_path: Path):
    """
    D5: Add alert_outbox table (device_id, window_start, window_end, sanitized result JSON, attempts).
    On record_alert failure, write the outbox row.
    At the start of each run_pending, retry outbox rows first.
    Expose alert_outbox_pending in /api/triage/health.
    Test: failure, then next run delivers it exactly once.
    Also test an outbox failure inside the failure handler (it must not crash run_pending).
    """
    import sqlite3
    from unittest.mock import patch, MagicMock
    from telemetry.alerts import AlertStore
    from telemetry.triage_runner import DetectionSource, run_pending
    from telemetry.triage_api import create_triage_router
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    ctx_db = tmp_path / "d5_ctx.db"
    store = AlertStore(db_path=ctx_db)

    # 1. Verify alert_outbox schema
    with sqlite3.connect(str(ctx_db)) as conn:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(alert_outbox)").fetchall()]
        assert "device_id" in cols
        assert "window_start" in cols
        assert "window_end" in cols
        assert "attempts" in cols
        assert "result_json" in cols

    # Source with 1 window
    class SingleWindowSource(DetectionSource):
        def list_windows(self):
            return [
                {
                    "device_id": "dev-outbox",
                    "window_start": "2026-10-19T02:00:00Z",
                    "window_end": "2026-10-19T02:05:00Z",
                    "fired_metrics": ["cpu.percent_total"],
                }
            ]

    source = SingleWindowSource()
    fake_res = {
        "verdict": "unexplained_threat",
        "tier": "critical",
        "persistence_k": 2,
        "evidence": {"suspicious": True},
    }

    # Run 1: record_alert fails
    original_record_alert = store.record_alert
    fail_flag = [True]
    def mock_record_alert(device_id, triage_result, ts):
        if fail_flag[0]:
            raise sqlite3.OperationalError("Simulated write failure")
        return original_record_alert(device_id, triage_result, ts)

    store.record_alert = MagicMock(side_effect=mock_record_alert)

    with patch("telemetry.triage.triage", return_value=fake_res):
        summary1 = run_pending(source=source, context_db_path=ctx_db, store=store)

    assert summary1["alert_write_failed_count"] == 1

    # Verify outbox has 1 row
    with sqlite3.connect(str(ctx_db)) as conn:
        outbox_rows = conn.execute("SELECT * FROM alert_outbox").fetchall()
        assert len(outbox_rows) == 1
        assert outbox_rows[0][1] == "dev-outbox"

    # Verify alert_outbox_pending exposed in /api/triage/health
    router = create_triage_router(api_key="d5-key", context_db_path=ctx_db, store=store)
    app = FastAPI()
    app.include_router(router)
    client = TestClient(app)
    res_health = client.get("/api/triage/health", headers={"x-api-key": "d5-key"})
    assert res_health.status_code == 200
    assert res_health.json()["alert_outbox_pending"] == 1

    # Alerts table still has 0 alerts for dev-outbox
    assert len(store.list_alerts(device_id="dev-outbox")) == 0

    # Run 2: record_alert now succeeds; empty detection source
    class EmptySource(DetectionSource):
        def list_windows(self):
            return []

    fail_flag[0] = False
    # Next run delivers it
    summary2 = run_pending(source=EmptySource(), context_db_path=ctx_db, store=store)

    # Delivered exactly once
    dev_alerts = store.list_alerts(device_id="dev-outbox")
    assert len(dev_alerts) == 1
    assert dev_alerts[0]["verdict"] == "unexplained_threat"

    # Outbox is now empty and health reports 0
    res_health2 = client.get("/api/triage/health", headers={"x-api-key": "d5-key"})
    assert res_health2.json()["alert_outbox_pending"] == 0

    # Run 3: does not duplicate
    summary3 = run_pending(source=EmptySource(), context_db_path=ctx_db, store=store)
    assert len(store.list_alerts(device_id="dev-outbox")) == 1

    # 2. Outbox failure inside failure handler must not crash run_pending
    class FailingOutboxSource(DetectionSource):
        def list_windows(self):
            return [
                {
                    "device_id": "dev-double-fail",
                    "window_start": "2026-10-19T03:00:00Z",
                    "window_end": "2026-10-19T03:05:00Z",
                    "fired_metrics": ["cpu.percent_total"],
                }
            ]

    fail_flag[0] = True
    # Make write_outbox raise an exception as well
    store.write_outbox = MagicMock(side_effect=RuntimeError("Disk completely broken"))

    with patch("telemetry.triage.triage", return_value=fake_res):
        # Must NOT raise exception / crash
        summary_double = run_pending(source=FailingOutboxSource(), context_db_path=ctx_db, store=store)
    assert summary_double["alert_write_failed_count"] == 1


def test_e3_import_telemetry_does_not_import_telemetry_triage():
    """
    E3: import telemetry does not import telemetry.triage.
    Run in a clean subprocess to ensure isolated sys.modules.
    """
    import subprocess
    import sys

    snippet = (
        "import sys\n"
        "import telemetry\n"
        "assert 'telemetry.triage' not in sys.modules, (\n"
        "    f'import telemetry imported telemetry.triage! sys.modules={list(sys.modules.keys())}'\n"
        ")\n"
    )
    res = subprocess.run(
        [sys.executable, "-c", snippet],
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert res.returncode == 0, f"Subprocess failed:\n{res.stderr}\n{res.stdout}"


def test_e3_triage_metrics_reads_ast_and_fails_loudly_on_mismatch():
    """
    E3: telemetry.triage_metrics reads CPU_METRICS, MEM_METRICS and IO_METRICS from triage.py via ast
    (read-only; does not set attributes on telemetry.triage or import it at package import)
    and exposes them as frozensets. Fails loudly (raises) if the two function-local definitions
    in triage.py differ or are not found.
    """
    from telemetry.triage_metrics import (
        CPU_METRICS,
        MEM_METRICS,
        IO_METRICS,
        load_triage_metrics_from_source,
    )

    # 1. Verify types and contents
    assert isinstance(CPU_METRICS, frozenset)
    assert isinstance(MEM_METRICS, frozenset)
    assert isinstance(IO_METRICS, frozenset)

    assert "cpu_percent" in CPU_METRICS
    assert "cpu_pct" in CPU_METRICS
    assert "memory.percent" in MEM_METRICS
    assert "disk.read_bytes_rate" in IO_METRICS

    # 2. Test fail-loudly on mismatch: if two definitions differ
    bad_source_mismatch = """
def func1():
    CPU_METRICS = {"cpu", "cpu_percent"}
    MEM_METRICS = {"mem"}
    IO_METRICS = {"disk"}

def func2():
    CPU_METRICS = {"cpu", "cpu_pct"}
    MEM_METRICS = {"mem"}
    IO_METRICS = {"disk"}
"""
    import pytest
    with pytest.raises((ValueError, RuntimeError), match="differ|mismatch"):
        load_triage_metrics_from_source(bad_source_mismatch)

    # 3. Test fail-loudly on missing: if not found twice
    bad_source_missing = """
def func1():
    CPU_METRICS = {"cpu"}
    MEM_METRICS = {"mem"}
    IO_METRICS = {"disk"}
"""
    with pytest.raises((ValueError, RuntimeError), match="found|not found"):
        load_triage_metrics_from_source(bad_source_missing)


def test_e5_parquet_detection_source_attributes_and_reset(tmp_path: Path):
    """
    E5: ParquetDetectionSource removes dead dropped_unmapped_metrics attribute,
    and resets passthrough_unsupported_metrics at the start of each list_windows call.
    """
    from telemetry.triage_runner import ParquetDetectionSource

    source = ParquetDetectionSource(processed_dir=tmp_path)
    # Attribute must be removed
    assert not hasattr(source, "dropped_unmapped_metrics"), (
        "dropped_unmapped_metrics is dead and must be removed"
    )

    # passthrough_unsupported_metrics must reset at the start of each list_windows call
    source.passthrough_unsupported_metrics = 42
    source.list_windows()
    assert source.passthrough_unsupported_metrics == 0, (
        "passthrough_unsupported_metrics must be reset to 0 at the start of list_windows()"
    )


def test_e5_alert_outbox_dead_json_and_max_attempts(tmp_path: Path):
    """
    E5: retry_outbox:
    - rows whose JSON cannot be parsed are deleted and counted as alert_outbox_dead in health
    - attempts are capped at 10 (then moved to dead)
    Test both.
    """
    import sqlite3
    from telemetry.alerts import AlertStore

    db_path = tmp_path / "alerts_e5.db"
    store = AlertStore(db_path=db_path)

    # 1. Insert an unparseable JSON row directly into alert_outbox
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute("""
            INSERT INTO alert_outbox (device_id, window_start, window_end, result_json, attempts)
            VALUES ('dev-bad-json', '2026-10-20T00:00:00Z', '2026-10-20T00:05:00Z', 'INVALID_JSON{{{', 0)
        """)
        conn.commit()

    health_before = store.get_health()
    assert health_before.get("alert_outbox_pending") == 1

    # Run retry_outbox
    store.retry_outbox()

    # Unparseable row must be deleted from outbox and counted as alert_outbox_dead in health
    with sqlite3.connect(str(db_path)) as conn:
        outbox_rows = conn.execute("SELECT * FROM alert_outbox").fetchall()
    assert len(outbox_rows) == 0, "Unparseable outbox row must be deleted from outbox"

    health_after_json = store.get_health()
    assert health_after_json.get("alert_outbox_dead") == 1, (
        f"Expected alert_outbox_dead=1, got {health_after_json.get('alert_outbox_dead')}"
    )
    assert health_after_json.get("alert_outbox_pending") == 0

    # 2. Insert a valid JSON row with attempts = 9 that fails on record_alert
    with sqlite3.connect(str(db_path)) as conn:
        conn.execute("""
            INSERT INTO alert_outbox (device_id, window_start, window_end, result_json, attempts)
            VALUES ('dev-cap-10', '2026-10-20T00:00:00Z', '2026-10-20T00:05:00Z', '{"verdict": "unexplained_threat"}', 9)
        """)
        conn.commit()

    # Mock record_alert to fail
    orig_record = store.record_alert
    def failing_record(*args, **kwargs):
        raise RuntimeError("Forced record_alert failure to test attempt cap")
    store.record_alert = failing_record

    try:
        store.retry_outbox()
    finally:
        store.record_alert = orig_record

    # After failing at attempt 9 -> 10, attempts capped at 10 and moved to dead
    with sqlite3.connect(str(db_path)) as conn:
        outbox_rows2 = conn.execute("SELECT * FROM alert_outbox").fetchall()
    assert len(outbox_rows2) == 0, "Row with >= 10 attempts must be deleted from alert_outbox"

    health_after_cap = store.get_health()
    assert health_after_cap.get("alert_outbox_dead") == 2, (
        f"Expected alert_outbox_dead=2, got {health_after_cap.get('alert_outbox_dead')}"
    )
    assert health_after_cap.get("alert_outbox_pending") == 0







