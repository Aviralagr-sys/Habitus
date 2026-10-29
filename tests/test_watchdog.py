"""
tests/test_watchdog.py — Unit tests for watchdog process detection logic.
Tests process matching against synthetic/mocked process lists without killing or restarting live processes.
"""

from __future__ import annotations

from typing import List, Dict, Any
from unittest.mock import patch


def is_process_running(proc_list: List[Dict[str, Any]], target_module: str) -> bool:
    """
    Simulates watchdog logic: checks if any python process commandline matches target_module.
    """
    for proc in proc_list:
        name = proc.get("Name", "")
        cmd = proc.get("CommandLine", "") or ""
        if name.lower() == "python.exe" and target_module in cmd:
            return True
    return False


def test_watchdog_detects_running_server():
    fake_procs = [
        {"Name": "svchost.exe", "CommandLine": "C:\\Windows\\system32\\svchost.exe"},
        {"Name": "python.exe", "CommandLine": "python.exe -m telemetry.server --port 8765"},
    ]
    assert is_process_running(fake_procs, "telemetry.server") is True
    assert is_process_running(fake_procs, "telemetry.agent") is False


def test_watchdog_detects_running_agent():
    fake_procs = [
        {"Name": "python.exe", "CommandLine": "python.exe -m telemetry.agent --server http://localhost:8765"},
    ]
    assert is_process_running(fake_procs, "telemetry.agent") is True
    assert is_process_running(fake_procs, "telemetry.server") is False


def test_watchdog_detects_both_dead():
    fake_procs = [
        {"Name": "code.exe", "CommandLine": "code.exe"},
        {"Name": "python.exe", "CommandLine": "python.exe -m uvicorn unrelated:app"},
    ]
    assert is_process_running(fake_procs, "telemetry.server") is False
    assert is_process_running(fake_procs, "telemetry.agent") is False


def test_watchdog_detects_both_running():
    fake_procs = [
        {"Name": "python.exe", "CommandLine": "python.exe -m telemetry.server --host 127.0.0.1 --port 8765"},
        {"Name": "python.exe", "CommandLine": "python.exe -m telemetry.agent --server http://localhost:8765 --device-id laptop-aviral"},
    ]
    assert is_process_running(fake_procs, "telemetry.server") is True
    assert is_process_running(fake_procs, "telemetry.agent") is True


def test_watchdog_server_restart_command_preserves_bind_host():
    """
    Verifies that the server restart command builder properly includes
    and propagates the configured -BindHost parameter.
    """
    from telemetry.watchdog import build_server_restart_cmd

    cmd_default = build_server_restart_cmd(r"C:\proj\server_data\run_server.ps1", "127.0.0.1")
    assert "-BindHost \"127.0.0.1\"" in cmd_default
    assert r"C:\proj\server_data\run_server.ps1" in cmd_default

    cmd_lan = build_server_restart_cmd(r"C:\proj\server_data\run_server.ps1", "0.0.0.0")
    assert "-BindHost \"0.0.0.0\"" in cmd_lan


def test_watchdog_lockfile_single_instance(tmp_path):
    """
    Verifies that watchdog lockfile prevents duplicate supervisor instances.
    """
    from telemetry.watchdog import check_watchdog_lock

    lock_file = tmp_path / "watchdog.lock"
    # No existing lock
    assert check_watchdog_lock(lock_file, my_pid=1001) is True
    assert lock_file.exists()
    assert lock_file.read_text().strip() == "1001"

    # Same PID
    assert check_watchdog_lock(lock_file, my_pid=1001) is True

    # Different PID active
    with patch("psutil.pid_exists", return_value=True):
        assert check_watchdog_lock(lock_file, my_pid=1002) is False

    # Different PID stale/dead
    with patch("psutil.pid_exists", return_value=False):
        assert check_watchdog_lock(lock_file, my_pid=1002) is True
        assert lock_file.read_text().strip() == "1002"

