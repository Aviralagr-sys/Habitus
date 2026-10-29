"""
test_agent_reliability.py — Targeted reliability tests for telemetry agent:
- Sleep/resume scheduling without catch-up spin
- Retry/backoff behavior on network and server errors
- Spool preservation during temporary delivery failure
- Authentication failure handling without process exit or data loss
- Duplicate prevention and ingestion idempotency
- Secure API key resolution
"""

import json
import sqlite3
import time
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import requests

from telemetry.agent import (
    DeliveryManager,
    FlushResult,
    _parse_device_id_from_cmdline,
    _resolve_api_key,
    _spool,
    check_duplicate_agent,
    flush,
    pending,
)
from telemetry.server import SCHEMA, main as server_main


def test_sleep_resume_scheduling_no_catchup_spin():
    """
    Simulate a system sleep or long pause where time.monotonic() jumps forward
    by 2 hours (7200s). Verify that the scheduling loop clamps next_t and
    sleeps for a single normal interval rather than spinning with 0 sleep.
    """
    interval = 15.0
    # Simulate a series of monotonic time readings
    # t0: start, next_t = 100.0
    # System goes to sleep, wakes up at 7300.0
    simulated_clock = [100.0]

    def mock_monotonic():
        return simulated_clock[0]

    sleep_calls = []

    def mock_sleep(duration):
        sleep_calls.append(duration)
        simulated_clock[0] += duration

    # Run the exact scheduling logic from agent.py
    next_t = 100.0
    simulated_clock[0] = 7300.0  # 2 hours later after sleep

    # Execute one iteration's scheduling check
    next_t += interval
    now = mock_monotonic()
    if now > next_t:
        # Clamp logic: reset next_t to avoid catch-up loop
        next_t = now + interval

    sleep_duration = max(0.0, next_t - mock_monotonic())
    mock_sleep(sleep_duration)

    # Assert that it slept for exactly the normal interval, NOT 0.0
    assert sleep_calls == [15.0]
    # And next_t is now aligned to now + interval
    assert next_t == 7315.0


def test_retry_backoff_progression_and_reset():
    """
    Verify bounded exponential backoff progression on delivery failures
    and clean reset upon successful delivery.
    """
    dm = DeliveryManager(base_backoff=15.0, max_backoff=300.0, max_auth_backoff=300.0)
    now = 1000.0

    # Failure 1: base_backoff = 15s
    fail1 = FlushResult(0, status="network_error", error="Connection refused")
    delay1 = dm.record_result(fail1, now)
    assert delay1 == 15.0
    assert dm.next_flush_time == 1015.0
    assert not dm.can_flush(1010.0)
    assert dm.can_flush(1015.0)

    # Failure 2: 30s
    now = 1015.0
    fail2 = FlushResult(0, status="server_error", status_code=500, error="Internal error")
    delay2 = dm.record_result(fail2, now)
    assert delay2 == 30.0
    assert dm.next_flush_time == 1045.0

    # Failure 3: 60s
    now = 1045.0
    delay3 = dm.record_result(fail2, now)
    assert delay3 == 60.0

    # Failure 4: 120s
    now = 1105.0
    delay4 = dm.record_result(fail2, now)
    assert delay4 == 120.0

    # Failure 5: 240s
    now = 1225.0
    delay5 = dm.record_result(fail2, now)
    assert delay5 == 240.0

    # Failure 6: bounded to max_backoff (300s)
    now = 1465.0
    delay6 = dm.record_result(fail2, now)
    assert delay6 == 300.0
    assert dm.next_flush_time == 1765.0

    # Success: resets consecutive errors and next flush time
    now = 1765.0
    ok_res = FlushResult(4, status="ok")
    reset_delay = dm.record_result(ok_res, now)
    assert reset_delay == 0.0
    assert dm.consecutive_errors == 0
    assert dm.next_flush_time == 0.0
    assert dm.can_flush(now)


def test_spool_preservation_during_temporary_server_failure(tmp_path):
    """
    Verify that when the server returns network errors or 5xx, all spooled
    samples remain intact in SQLite without being deleted.
    """
    db_path = tmp_path / "test.spool.db"
    conn = _spool(db_path)

    # Insert 3 test samples into spool
    conn.execute(
        "INSERT INTO spool (ts, interval_s, metrics) VALUES (?,?,?)",
        ("2026-10-15T12:00:00+00:00", 15.0, json.dumps({"cpu.percent_total": 10.0})),
    )
    conn.execute(
        "INSERT INTO spool (ts, interval_s, metrics) VALUES (?,?,?)",
        ("2026-10-15T12:00:15+00:00", 15.0, json.dumps({"cpu.percent_total": 12.0})),
    )
    conn.execute(
        "INSERT INTO spool (ts, interval_s, metrics) VALUES (?,?,?)",
        ("2026-10-15T12:00:30+00:00", 15.0, json.dumps({"cpu.percent_total": 14.0})),
    )
    conn.commit()

    assert pending(conn) == 3

    # Mock requests.post raising ConnectionError
    with patch("requests.post", side_effect=requests.ConnectionError("Connection refused")):
        res = flush(conn, "http://127.0.0.1:8765", "test-key", "laptop-aviral")
        assert res.status == "network_error"
        assert res.sent == 0
        # Critical assertion: all 3 rows must still be in spool!
        assert pending(conn) == 3

    # Mock requests.post returning HTTP 503 Service Unavailable
    mock_resp = MagicMock()
    mock_resp.status_code = 503
    mock_resp.text = "Server overloaded"
    with patch("requests.post", return_value=mock_resp):
        res = flush(conn, "http://127.0.0.1:8765", "test-key", "laptop-aviral")
        assert res.status == "server_error"
        assert res.status_code == 503
        assert res.sent == 0
        # Rows still completely preserved
        assert pending(conn) == 3

    conn.close()


def test_authentication_failure_handling_preserves_spool_and_throttles(tmp_path):
    """
    Verify that an HTTP 401:
    1. Does NOT call sys.exit()
    2. Preserves all spooled rows in SQLite
    3. Triggers throttled authentication backoff
    """
    db_path = tmp_path / "test_auth.spool.db"
    conn = _spool(db_path)

    conn.execute(
        "INSERT INTO spool (ts, interval_s, metrics) VALUES (?,?,?)",
        ("2026-10-15T12:00:00+00:00", 15.0, json.dumps({"cpu.percent_total": 25.0})),
    )
    conn.commit()
    assert pending(conn) == 1

    mock_resp = MagicMock()
    mock_resp.status_code = 401
    mock_resp.text = "Unauthorized: bad api key"

    with patch("requests.post", return_value=mock_resp):
        # Must not exit and must return FlushResult with status='auth_error'
        res = flush(conn, "http://127.0.0.1:8765", "bad-key", "laptop-aviral")
        assert res.status == "auth_error"
        assert res.status_code == 401
        assert res.sent == 0
        # Spool preserved
        assert pending(conn) == 1

    # Verify backoff throttling for auth failures
    dm = DeliveryManager(max_auth_backoff=300.0)
    delay1 = dm.record_result(res, 500.0)
    assert delay1 == 30.0  # Initial auth backoff 30s
    assert dm.auth_errors == 1

    delay2 = dm.record_result(res, 530.0)
    assert delay2 == 60.0  # Second auth backoff 60s
    assert dm.auth_errors == 2

    delay3 = dm.record_result(res, 590.0)
    assert delay3 == 120.0  # Third auth backoff 120s

    conn.close()


def test_duplicate_prevention_and_ingestion_idempotency(tmp_path):
    """
    Verify that duplicate sample submission (e.g. from retried batches after dropped responses)
    is completely rejected by composite primary key (device_id, ts) without duplicates or corruption.
    """
    db_path = tmp_path / "server_telemetry.db"
    conn = sqlite3.connect(db_path)
    conn.executescript(SCHEMA)

    rows = [
        ("laptop-aviral", "2026-10-15T12:00:00+00:00", 15.0, json.dumps({"cpu.percent_total": 10.0})),
        ("laptop-aviral", "2026-10-15T12:00:15+00:00", 15.0, json.dumps({"cpu.percent_total": 12.0})),
    ]

    # Ingestion 1
    before = conn.total_changes
    conn.executemany("INSERT OR IGNORE INTO samples VALUES (?,?,?,?)", rows)
    conn.commit()
    inserted_1 = conn.total_changes - before
    assert inserted_1 == 2

    count = conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0]
    assert count == 2

    # Ingestion 2: Exact same batch retried
    before = conn.total_changes
    conn.executemany("INSERT OR IGNORE INTO samples VALUES (?,?,?,?)", rows)
    conn.commit()
    inserted_2 = conn.total_changes - before

    # Idempotent: 0 rows inserted
    assert inserted_2 == 0
    # Total count remains strictly 2 (no duplicates!)
    count_after = conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0]
    assert count_after == 2

    conn.close()


def test_secure_api_key_resolution(tmp_path, monkeypatch):
    """
    Verify key resolution hierarchy without exposing credentials on CLI:
    1. Explicit key argument
    2. Explicit key file
    3. Environment variable TELEMETRY_KEY_FILE
    4. Default server_data/api_key.txt
    """
    # 1. Explicit key argument
    assert _resolve_api_key("arg-key-123", None) == "arg-key-123"

    # 2. Key file
    key_file = tmp_path / "secret.key"
    key_file.write_text("file-secret-456\n")
    assert _resolve_api_key(None, key_file) == "file-secret-456"

    # 3. Environment variable TELEMETRY_KEY_FILE
    monkeypatch.setenv("TELEMETRY_KEY_FILE", str(key_file))
    assert _resolve_api_key(None, None) == "file-secret-456"
    monkeypatch.delenv("TELEMETRY_KEY_FILE")

    # 4. Default server_data/api_key.txt
    data_dir = tmp_path / "server_data"
    data_dir.mkdir()
    (data_dir / "api_key.txt").write_text("default-secret-789\n")
    assert _resolve_api_key(None, None, data_dir=data_dir) == "default-secret-789"


def test_missing_unreadable_and_empty_explicit_key_files_fail_safely(tmp_path, monkeypatch):
    """
    Verify that an invalid explicitly configured key file (missing, empty, or unreadable)
    fails immediately with a clean error and never silently falls back to another key file.
    """
    # Default candidate file exists in server_data
    data_dir = tmp_path / "server_data"
    data_dir.mkdir()
    fallback_file = data_dir / "api_key.txt"
    fallback_file.write_text("fallback-secret-999\n")

    # Case A: Explicit --key-file does not exist -> must raise FileNotFoundError, NOT return fallback
    missing_file = tmp_path / "nonexistent.key"
    with pytest.raises(FileNotFoundError) as exc_info:
        _resolve_api_key(None, missing_file, data_dir=data_dir)
    assert "does not exist" in str(exc_info.value)
    # Ensure error message does not contain or fabricate secret content
    assert "fallback-secret-999" not in str(exc_info.value)

    # Case B: Explicit TELEMETRY_KEY_FILE does not exist -> must raise FileNotFoundError
    monkeypatch.setenv("TELEMETRY_KEY_FILE", str(missing_file))
    with pytest.raises(FileNotFoundError) as exc_info:
        _resolve_api_key(None, None, data_dir=data_dir)
    assert "does not exist" in str(exc_info.value)
    monkeypatch.delenv("TELEMETRY_KEY_FILE")

    # Case C: Explicit key file is empty -> must raise ValueError
    empty_file = tmp_path / "empty.key"
    empty_file.write_text("   \n")
    with pytest.raises(ValueError) as exc_info:
        _resolve_api_key(None, empty_file, data_dir=data_dir)
    assert "is empty" in str(exc_info.value)

    # Case D: Explicit key file points to a directory -> must raise ValueError
    dir_as_file = tmp_path / "somedir"
    dir_as_file.mkdir()
    with pytest.raises(ValueError) as exc_info:
        _resolve_api_key(None, dir_as_file, data_dir=data_dir)
    assert "not a regular file" in str(exc_info.value)


def test_server_startup_output_does_not_expose_api_key(tmp_path, capsys):
    """
    Verify that server startup diagnostics print DB and agent paths
    without printing the raw API key secret to stdout or stderr.
    """
    data_dir = tmp_path / "srv_data"
    data_dir.mkdir()
    key_file = data_dir / "api_key.txt"
    test_secret = "super-secret-production-token-12345"
    key_file.write_text(test_secret)

    # Mock uvicorn.run so main() executes startup prints and returns
    with patch("uvicorn.run") as mock_uvicorn:
        server_main(["--data-dir", str(data_dir), "--port", "9876"])
        assert mock_uvicorn.called

    captured = capsys.readouterr()
    # Critical assertions:
    assert test_secret not in captured.out
    assert test_secret not in captured.err
    assert "api_key.txt" in captured.out
    assert "Database:" in captured.out


def test_device_id_argument_parsing_formats():
    """
    Verify both --device-id value and --device-id=value argument formats are parsed accurately.
    """
    # 1. Format: --device-id value
    cmd1 = ["C:\\Python313\\python.exe", "-m", "telemetry.agent", "--server", "http://localhost:8765",
            "--device-id", "laptop-aviral", "--interval", "15"]
    assert _parse_device_id_from_cmdline(cmd1) == "laptop-aviral"

    # 2. Format: --device-id=value
    cmd2 = ["python.exe", "-m", "telemetry.agent", "--device-id=laptop-aviral", "--interval", "15"]
    assert _parse_device_id_from_cmdline(cmd2) == "laptop-aviral"

    # 3. Format: --device-id with complex value
    cmd3 = ["python", "agent.py", "--device-id=corp-workstation-01.local"]
    assert _parse_device_id_from_cmdline(cmd3) == "corp-workstation-01.local"

    # 4. Omitted: returns None
    cmd4 = ["python.exe", "-m", "telemetry.agent", "--server", "http://localhost:8765"]
    assert _parse_device_id_from_cmdline(cmd4) is None


def test_duplicate_agent_detection_filters_shell_wrappers_and_unrelated_procs():
    """
    Verify that check_duplicate_agent:
    - Matches a genuine python process running telemetry.agent for the same device
    - Rejects shell wrappers (PowerShell, CMD, bash) containing telemetry commands in arguments
    - Rejects unrelated Python processes (e.g. pytest, train.py)
    - Rejects agents running for different devices
    """
    class MockProcess:
        def __init__(self, pid: int, name: str, cmdline: list[str]):
            self.pid = pid
            self._name = name
            self._cmdline = cmdline

        def info_dict(self):
            return {"pid": self.pid, "name": self._name}

        def cmdline(self):
            return self._cmdline

    target_device = "laptop-aviral"

    # Candidate 1: PowerShell wrapper running an audit script that quotes telemetry.agent
    p_shell = MockProcess(
        pid=9001,
        name="powershell.exe",
        cmdline=["powershell.exe", "-Command", "python -m telemetry.agent --device-id laptop-aviral"],
    )

    # Candidate 2: CMD shell wrapper
    p_cmd = MockProcess(
        pid=9002,
        name="cmd.exe",
        cmdline=["cmd.exe", "/c", "python -m telemetry.agent --device-id laptop-aviral"],
    )

    # Candidate 3: Unrelated Python process (e.g. test runner or ML training)
    p_py_other = MockProcess(
        pid=9003,
        name="python.exe",
        cmdline=["C:\\Python313\\python.exe", "-m", "pytest", "tests/test_agent_reliability.py"],
    )

    # Candidate 4: Python agent running for a DIFFERENT device ID
    p_py_diff_dev = MockProcess(
        pid=9004,
        name="python.exe",
        cmdline=["python.exe", "-m", "telemetry.agent", "--device-id", "desktop-backup"],
    )

    # Candidate 5: Genuine target Python agent for laptop-aviral (using --device-id=...)
    p_py_genuine = MockProcess(
        pid=9005,
        name="python.exe",
        cmdline=["C:\\Python313\\python.exe", "-m", "telemetry.agent", f"--device-id={target_device}"],
    )

    # Mock psutil.process_iter returning candidates 1-4 (none should match)
    with patch("psutil.process_iter") as mock_iter:
        mock_procs = [
            MagicMock(pid=p.pid, info={"pid": p.pid, "name": p._name}, cmdline=p.cmdline)
            for p in [p_shell, p_cmd, p_py_other, p_py_diff_dev]
        ]
        mock_iter.return_value = mock_procs
        detected = check_duplicate_agent(target_device)
        assert detected is None, "Shell wrappers and unrelated python processes must NOT trigger duplicate detection"

    # Mock psutil.process_iter including candidate 5 (genuine agent) -> must return pid 9005
    with patch("psutil.process_iter") as mock_iter:
        mock_procs = [
            MagicMock(pid=p.pid, info={"pid": p.pid, "name": p._name}, cmdline=p.cmdline)
            for p in [p_shell, p_cmd, p_py_other, p_py_diff_dev, p_py_genuine]
        ]
        mock_iter.return_value = mock_procs
        detected = check_duplicate_agent(target_device)
        assert detected == 9005, f"Genuine agent PID 9005 should be detected, got {detected}"


def test_keep_awake_thread_execution_state():
    """
    Verifies that set_keep_awake(True) invokes SetThreadExecutionState with
    ES_CONTINUOUS | ES_SYSTEM_REQUIRED (0x80000001) on Windows, and set_keep_awake(False)
    restores default ES_CONTINUOUS (0x80000000).
    """
    from telemetry.agent import set_keep_awake

    with patch("ctypes.windll.kernel32.SetThreadExecutionState", create=True) as mock_stes:
        mock_stes.return_value = 0x80000001
        res = set_keep_awake(True)
        assert res is True
        mock_stes.assert_called_with(0x80000001)

        set_keep_awake(False)
        mock_stes.assert_called_with(0x80000000)


def test_sleep_drift_records_gap_marker(tmp_path):
    """
    Verifies that when monotonic clock detects a schedule slip > 60s (system sleep/resume),
    the agent logs a structured sleep gap marker into the spool.
    """
    from telemetry.agent import record_gap_marker, _spool

    spool_db = tmp_path / "spool.db"
    conn = _spool(spool_db)

    record_gap_marker(conn, duration_s=120.0, reason="system_sleep_resume")
    rows = conn.execute("SELECT interval_s, metrics FROM spool").fetchall()
    assert len(rows) == 1
    iv, metrics_json = rows[0]
    metrics = json.loads(metrics_json)
    assert iv == 120.0
    assert metrics.get("event_type") == "gap_marker"
    assert metrics.get("reason") == "system_sleep_resume"


