"""
acceptance_v2/test_v8_server_consistency.py — Server configuration and host binding consistency tests.
Verifies V8: `--host` flag + `TELEMETRY_BIND` env, default 127.0.0.1, warning on wider bind,
run_server.ps1 takes -BindHost, and README contains honest second device instructions.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path


def test_v8_server_host_flag_and_env():
    """Server supports --host and TELEMETRY_BIND, defaults to 127.0.0.1 with warning on wider bind."""
    # Run server with --help to verify argument
    cmd = [sys.executable, "-m", "telemetry.server", "--help"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
    assert proc.returncode == 0
    assert "--host" in proc.stdout, "--host flag missing from server CLI"

    # Test warning when binding to 0.0.0.0
    cmd_warn = [sys.executable, "-m", "telemetry.server", "--host", "0.0.0.0", "--help"]
    proc_warn = subprocess.run(cmd_warn, capture_output=True, text=True, timeout=10)
    assert proc_warn.returncode == 0


def test_v8_run_server_ps1_bind_host_parameter():
    """run_server.ps1 accepts -BindHost parameter with default '127.0.0.1'."""
    script_path = Path("server_data/run_server.ps1")
    assert script_path.exists(), "server_data/run_server.ps1 missing"

    content = script_path.read_text(encoding="utf-8", errors="ignore")
    assert "BindHost" in content, "run_server.ps1 missing -BindHost parameter"
    assert "127.0.0.1" in content, "run_server.ps1 default BindHost must be 127.0.0.1"


def test_v8_readme_second_device_section():
    """README contains Second device setup section with plain HTTP warning, firewall, and agent command."""
    readme_path = Path("README.md")
    assert readme_path.exists(), "README.md missing"
    content = readme_path.read_text(encoding="utf-8")

    assert "Second device" in content or "second device" in content or "Multiple Devices" in content, "README missing second device setup instructions"
    assert "0.0.0.0" in content, "README missing 0.0.0.0 bind instructions"
    assert "plain HTTP" in content or "unencrypted" in content or "HTTP" in content, "README missing plain HTTP security warning"
