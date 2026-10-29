"""
acceptance_v6/test_m2_telemetry_report.py — Tests for M2: tools/telemetry_report.py.

Verifies:
1. Exact numbers against a small SQLite fixture.
2. Read-only guarantee: file sha256 hash is unchanged, write attempts through connection fail.
3. Empty database prints zeros/none without crashing.
4. Privacy: no filesystem path separators ('/' or '\\') or process names in report output.
5. Markdown output (--md PATH) produces valid Markdown tables.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
import sqlite3
import pytest

from tools.telemetry_report import (
    generate_report,
    format_text_report,
    format_markdown_report,
    open_readonly_db,
    main,
)


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()


def test_m2_empty_db_prints_zeros_without_crashing(tmp_path, capsys):
    """Empty DB with no tables prints zeros without crashing or leaking paths."""
    db_file = tmp_path / "empty.db"
    conn = sqlite3.connect(db_file)
    conn.close()

    rc = main(argv=["--db", str(db_file)])
    assert rc == 0
    out = capsys.readouterr().out

    assert "devices_count: 0" in out
    assert "triage_windows:" in out
    assert "processed: 0" in out
    assert "blind_spots: 0" in out
    assert "alert_outbox_pending: 0" in out
    assert "alert_outbox_dead: 0" in out

    # Privacy check: no path separators or process names in stdout
    assert "/" not in out
    assert "\\" not in out
    assert "python" not in out.lower()
    assert ".exe" not in out.lower()


def test_m2_read_only_guarantee_and_file_hash_unchanged(tmp_path):
    """Assert database file hash is unchanged and write attempts fail."""
    db_file = tmp_path / "test_ro.db"
    conn = sqlite3.connect(db_file)
    conn.execute("CREATE TABLE sample_table (id INT, val TEXT)")
    conn.execute("INSERT INTO sample_table VALUES (1, 'val1')")
    conn.commit()
    conn.close()

    hash_before = compute_file_sha256(db_file)

    # Verify write attempt through opened connection fails
    ro_conn = open_readonly_db(db_file)
    try:
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            ro_conn.execute("INSERT INTO sample_table VALUES (2, 'val2')")
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            ro_conn.execute("CREATE TABLE write_test (x INT)")
    finally:
        ro_conn.close()

    # Generate report and verify hash is strictly unchanged
    data = generate_report(db_file)
    assert isinstance(data, dict)

    hash_after = compute_file_sha256(db_file)
    assert hash_before == hash_after, "Database file was modified despite read-only requirement"


def test_m2_exact_metrics_and_markdown_tables(tmp_path, capsys):
    """
    Test exact aggregate calculations across devices, alerts, triage windows, and health.
    Verifies text output and Markdown tables.
    """
    db_file = tmp_path / "telemetry_test.db"
    md_file = tmp_path / "report.md"

    conn = sqlite3.connect(db_file)
    conn.execute("""
        CREATE TABLE samples (
            device_id TEXT NOT NULL,
            ts TEXT NOT NULL,
            interval_s REAL,
            metrics TEXT NOT NULL,
            PRIMARY KEY (device_id, ts)
        )
    """)
    conn.execute("""
        CREATE TABLE alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL,
            dedupe_key TEXT NOT NULL,
            verdict TEXT NOT NULL,
            severity TEXT NOT NULL,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            count INTEGER NOT NULL DEFAULT 1,
            evidence_json TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE triage_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL,
            window_start TEXT NOT NULL,
            window_end TEXT NOT NULL,
            verdict TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE alert_outbox (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL,
            window_start TEXT NOT NULL,
            window_end TEXT NOT NULL,
            result_json TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE alert_outbox_dead (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL,
            reason TEXT NOT NULL
        )
    """)

    # Populate samples:
    # dev-1:
    # t0: 2026-10-19T00:00:00Z
    # t1: 2026-10-19T00:00:15Z (dt=15s)
    # t2: 2026-10-19T00:01:30Z (dt=75s > 45s -> gap 1, length 75s)
    # t3: 2026-10-21T00:00:00Z (dt=172710s > 45s -> gap 2, length 172710s)
    # t4: 2026-10-21T00:00:15Z (dt=15s)
    # dev-1 last sample: 2026-10-21T00:00:15Z. Cutoff 48h: 2026-10-19T00:00:15Z.
    # Samples in last 48h: t1, t2, t3, t4 -> count = 4. Rate = 4 / 48 = 0.08.
    samples_data = [
        ("dev-1", "2026-10-19T00:00:00Z", 15.0, "{}"),
        ("dev-1", "2026-10-19T00:00:15Z", 15.0, "{}"),
        ("dev-1", "2026-10-19T00:01:30Z", 15.0, "{}"),
        ("dev-1", "2026-10-21T00:00:00Z", 15.0, "{}"),
        ("dev-1", "2026-10-21T00:00:15Z", 15.0, "{}"),
        ("dev-2", "2026-10-20T12:00:00Z", 15.0, "{}"),
        ("dev-2", "2026-10-20T12:00:15Z", 15.0, "{}"),
    ]
    conn.executemany("INSERT INTO samples VALUES (?, ?, ?, ?)", samples_data)

    alerts_data = [
        ("dev-1", "k1", "malicious", "high", "2026-10-20T08:00:00Z", "2026-10-20T10:00:00Z", 1, "{}"),
        ("dev-1", "k2", "suspicious", "medium", "2026-10-20T11:00:00Z", "2026-10-20T12:00:00Z", 1, "{}"),
        ("dev-2", "k3", "suspicious", "medium", "2026-10-20T14:00:00Z", "2026-10-20T15:00:00Z", 1, "{}"),
    ]
    conn.executemany(
        "INSERT INTO alerts (device_id, dedupe_key, verdict, severity, first_seen, last_seen, count, evidence_json) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        alerts_data,
    )

    triage_data = [
        ("dev-1", "w1", "w2", "benign"),
        ("dev-1", "w2", "w3", "alert"),
        ("dev-1", "w3", "w4", "insufficient_context"),
        ("dev-2", "w1", "w2", "insufficient_context"),
        ("dev-2", "w2", "w3", "benign"),
    ]
    conn.executemany("INSERT INTO triage_results (device_id, window_start, window_end, verdict) VALUES (?, ?, ?, ?)", triage_data)

    conn.executemany("INSERT INTO alert_outbox (device_id, window_start, window_end, result_json) VALUES (?, ?, ?, ?)", [
        ("dev-1", "w1", "w2", "{}"),
        ("dev-2", "w1", "w2", "{}"),
    ])
    conn.executemany("INSERT INTO alert_outbox_dead (device_id, reason) VALUES (?, ?)", [
        ("dev-1", "bad_json"),
    ])
    conn.commit()
    conn.close()

    rc = main(argv=["--db", str(db_file), "--md", str(md_file)])
    assert rc == 0
    out = capsys.readouterr().out

    # Verify stdout metrics
    assert "devices_count: 2" in out
    assert "device_id: dev-1" in out
    assert "first_sample_time: 2026-10-19T00:00:00Z" in out
    assert "last_sample_time: 2026-10-21T00:00:15Z" in out
    assert "samples_last_48h: 4" in out
    assert "samples_per_hour_48h: 0.08" in out
    assert "gaps_gt_3_ticks: 2" in out
    assert "longest_gap_seconds: 172710.0" in out

    assert "device_id: dev-2" in out
    assert "gaps_gt_3_ticks: 0" in out
    assert "longest_gap_seconds: 0.0" in out

    assert "high: 1" in out
    assert "medium: 2" in out
    assert "malicious: 1" in out
    assert "suspicious: 2" in out
    assert "dev-1: 2026-10-20T12:00:00Z" in out
    assert "dev-2: 2026-10-20T15:00:00Z" in out

    assert "processed: 5" in out
    assert "blind_spots: 2" in out
    assert "alert_outbox_pending: 2" in out
    assert "alert_outbox_dead: 1" in out

    # Verify privacy on stdout
    assert "/" not in out
    assert "\\" not in out

    # Verify Markdown file
    assert md_file.exists()
    md_content = md_file.read_text(encoding="utf-8")
    assert "# Telemetry Summary Report" in md_content
    assert "| dev-1 | 2026-10-19T00:00:00Z | 2026-10-21T00:00:15Z | 4 | 0.08 | 2 | 172710.0 |" in md_content
    assert "| dev-2 | 2026-10-20T12:00:00Z | 2026-10-20T12:00:15Z | 2 | 0.04 | 0 | 0.0 |" in md_content
    assert "| high | 1 |" in md_content
    assert "| medium | 2 |" in md_content
    assert "| Processed | 5 |" in md_content
    assert "| Blind Spots | 2 |" in md_content
    assert "| alert_outbox_pending | 2 |" in md_content
    assert "| alert_outbox_dead | 1 |" in md_content

    # Verify Markdown tables do not leak process names or file paths
    assert "/" not in md_content
    assert "\\" not in md_content
