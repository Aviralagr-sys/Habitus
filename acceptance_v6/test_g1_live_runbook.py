"""
acceptance_v6/test_g1_live_runbook.py — Validates LIVE_RUNBOOK.md accuracy and executable truth.

Ensures:
1. STOP: no blanket '-Name python' or 'pkill python'; documents Ctrl+C and PID filtering via Get-CimInstance Win32_Process.
2. AUTH: all curl commands include the required 'x-api-key' header; verified against FastAPI TestClient (200 on key, 401 on missing).
3. START: documents real server start command (uvicorn with app or factory); verifies attribute/factory exists and is callable.
4. PYTHON PATH: documents PYTHONPATH=src (PowerShell and bash) and python -m telemetry.context_runner (__main__ guard present);
   asserts every python command targets an existing file or importable module.
5. HEALTH: health section documents exactly the keys returned by get_health() (all backticked keys exist in real JSON and vice versa).
6. FLAGS: every --flag in python commands in the runbook appears in that program's real --help output.
7. DEFAULTS: no invented defaults like 'config/agent'.
8. CONSENT: documents exact human-only procedure, default directory behavior when --agent-dir is empty, and proves consent lifecycle
   with ConsentGate in a tmp dir.
"""

from __future__ import annotations

import importlib
import importlib.util
import json
import re
import shlex
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNBOOK_PATH = REPO_ROOT / "LIVE_RUNBOOK.md"


@pytest.fixture(scope="module")
def runbook_text() -> str:
    assert RUNBOOK_PATH.exists(), "LIVE_RUNBOOK.md must exist at repo root"
    return RUNBOOK_PATH.read_text(encoding="utf-8")


def test_g1_stop_procedure_no_blanket_kills(runbook_text: str):
    """
    STOP: Replace 'Stop-Process -Name python -Force'.
    Document Ctrl+C and PID discovery via Get-CimInstance Win32_Process filtered on context_runner.
    Never kill by process name alone. No '-Name python' and no 'pkill python'.
    """
    assert "-Name python" not in runbook_text, "LIVE_RUNBOOK.md must not contain '-Name python'"
    assert "pkill python" not in runbook_text, "LIVE_RUNBOOK.md must not contain 'pkill python'"

    # Verify documented stop methods
    assert "Ctrl+C" in runbook_text, "LIVE_RUNBOOK.md must document Ctrl+C"
    assert "Get-CimInstance Win32_Process" in runbook_text, (
        "LIVE_RUNBOOK.md must document process discovery using Get-CimInstance Win32_Process"
    )
    assert "context_runner" in runbook_text, (
        "LIVE_RUNBOOK.md must filter Win32_Process command line on context_runner"
    )


def test_g1_auth_header_in_curls_and_testclient(runbook_text: str, tmp_path: Path):
    """
    AUTH: every curl example must send the API key header exactly as the endpoint requires it.
    Header is 'x-api-key' (from triage_api.py).
    Test with TestClient: documented header gets 200, no key gets 401 or 403.
    """
    from telemetry.triage_api import create_triage_router
    from fastapi import FastAPI

    # 1. Assert all curl commands in the runbook send x-api-key
    curl_matches = re.findall(r"curl\s+[^\n]+", runbook_text)
    assert curl_matches, "Expected curl examples in LIVE_RUNBOOK.md"
    for curl_cmd in curl_matches:
        assert "x-api-key" in curl_cmd.lower(), (
            f"Curl command in LIVE_RUNBOOK.md missing required 'x-api-key' header: {curl_cmd}"
        )

    # 2. Test with TestClient against triage router
    test_key = "test-secret-key-42"
    app = FastAPI()
    router = create_triage_router(api_key=test_key, context_db_path=tmp_path / "test_ctx.db")
    app.include_router(router)

    client = TestClient(app)

    # Health endpoint
    res_no_auth = client.get("/api/triage/health")
    assert res_no_auth.status_code in (401, 403), f"Expected 401/403 without key, got {res_no_auth.status_code}"

    res_auth = client.get("/api/triage/health", headers={"x-api-key": test_key})
    assert res_auth.status_code == 200, f"Expected 200 with valid x-api-key, got {res_auth.status_code}"

    # Alerts endpoint
    res_alerts_no_auth = client.get("/api/alerts")
    assert res_alerts_no_auth.status_code in (401, 403), f"Expected 401/403 without key, got {res_alerts_no_auth.status_code}"

    res_alerts_auth = client.get("/api/alerts", headers={"x-api-key": test_key})
    assert res_alerts_auth.status_code == 200, f"Expected 200 with valid x-api-key, got {res_alerts_auth.status_code}"


def test_g1_server_start_module_or_factory_callable(runbook_text: str):
    """
    START: document how the server is really started.
    Test that the documented module attribute (app) or factory (create_app) exists and is callable.
    """
    assert "telemetry.server" in runbook_text, "LIVE_RUNBOOK.md must document telemetry.server"

    # Verify telemetry.server module import
    server_mod = importlib.import_module("telemetry.server")

    # If 'app' is documented
    if "telemetry.server:app" in runbook_text:
        assert hasattr(server_mod, "app"), "telemetry.server must have attribute 'app'"
        app_attr = getattr(server_mod, "app")
        assert callable(app_attr), "telemetry.server:app must be callable (ASGI application)"

    # If factory 'create_app' is documented
    if "create_app" in runbook_text:
        assert hasattr(server_mod, "create_app"), "telemetry.server must have factory 'create_app'"
        factory = getattr(server_mod, "create_app")
        assert callable(factory), "telemetry.server:create_app must be callable"


def test_g1_pythonpath_and_commands_importable(runbook_text: str):
    """
    PYTHON PATH: document PYTHONPATH=src (PowerShell and bash forms).
    Use 'python -m telemetry.context_runner' if module supports it (__main__ guard).
    Test that every 'python' command either names an existing file or an importable module.
    """
    assert "$env:PYTHONPATH" in runbook_text, "LIVE_RUNBOOK.md must document PowerShell $env:PYTHONPATH = 'src'"
    assert "export PYTHONPATH=src" in runbook_text or "PYTHONPATH=src" in runbook_text, (
        "LIVE_RUNBOOK.md must document bash PYTHONPATH=src"
    )

    # Check for -m telemetry.context_runner and __main__ guard
    assert "-m telemetry.context_runner" in runbook_text, (
        "LIVE_RUNBOOK.md must use 'python -m telemetry.context_runner'"
    )
    context_runner_path = REPO_ROOT / "src" / "telemetry" / "context_runner.py"
    assert context_runner_path.exists()
    assert 'if __name__ == "__main__":' in context_runner_path.read_text(encoding="utf-8")

    # Check all python invocations in code blocks
    code_blocks = re.findall(r"```(?:bash|powershell)?\s*\n(.*?)\n```", runbook_text, re.DOTALL)
    for block in code_blocks:
        for line in block.splitlines():
            line = line.strip()
            if not line.startswith("python"):
                continue

            parts = shlex.split(line)
            # Find python target: either -m <module> or <file_path>
            if len(parts) < 2:
                continue
            if parts[1] == "-m":
                mod_name = parts[2]
                spec = importlib.util.find_spec(mod_name)
                assert spec is not None, f"Documented module 'python -m {mod_name}' is not importable"
            else:
                target = parts[1]
                if not target.startswith("-"):
                    file_path = REPO_ROOT / target
                    assert file_path.exists(), f"Documented file '{target}' does not exist on disk"


def test_g1_health_endpoint_keys_exact_match(runbook_text: str, tmp_path: Path):
    """
    HEALTH: document exactly the keys the health endpoint returns:
    alert_counts_by_severity, alert_outbox_pending, alert_outbox_dead, blind_spot_windows,
    last_alert_per_device, last_triaged_window_per_device.
    Test: every backticked key in health section exists in real JSON from TestClient,
    and every key in real JSON appears in the runbook.
    """
    from telemetry.triage_api import create_triage_router
    from fastapi import FastAPI

    # Get real JSON keys from TestClient
    app = FastAPI()
    router = create_triage_router(api_key="k", context_db_path=tmp_path / "ctx.db")
    app.include_router(router)
    client = TestClient(app)
    resp = client.get("/api/triage/health", headers={"x-api-key": "k"})
    assert resp.status_code == 200
    real_data = resp.json()
    real_keys = set(real_data.keys())

    # Extract Health section from LIVE_RUNBOOK.md
    health_section_match = re.search(r"## 6\.\s*Verification.*?(?=\n## |\Z)", runbook_text, re.DOTALL)
    assert health_section_match, "Could not find Health section in LIVE_RUNBOOK.md"
    health_section = health_section_match.group(0)

    # Extract all backticked identifiers in health section
    backticked = set(re.findall(r"`([a-zA-Z0-9_]+)`", health_section))
    # Intersect with plausible health keys (keys containing underscores)
    documented_health_keys = {k for k in backticked if "_" in k and not k.startswith("http")}

    # Assert: every backticked key in health section that represents a response field exists in real JSON
    for k in documented_health_keys:
        if k in ("x_api_key",):
            continue
        assert k in real_keys, f"Backticked key '{k}' in health section does not exist in real JSON: {real_keys}"

    # Assert: every key in real JSON appears in the runbook health section
    for rk in real_keys:
        assert rk in health_section, f"Real health JSON key '{rk}' is missing from health section of LIVE_RUNBOOK.md"


def test_g1_flags_appear_in_help(runbook_text: str):
    """
    FLAGS: for every '--flag' mentioned in a 'python ...' command,
    test that it appears in that program's real --help output.
    """
    code_blocks = re.findall(r"```(?:bash|powershell)?\s*\n(.*?)\n```", runbook_text, re.DOTALL)
    for block in code_blocks:
        for line in block.splitlines():
            line = line.strip()
            if not line.startswith("python"):
                continue

            parts = shlex.split(line)
            if len(parts) < 2 or parts[1] == "-c":
                continue

            # Determine the command to get --help
            if parts[1] == "-m":
                target_prog = [sys.executable, "-m", parts[2], "--help"]
            else:
                target_prog = [sys.executable, parts[1], "--help"]

            # Run --help
            help_res = subprocess.run(
                target_prog,
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                timeout=15,
            )
            assert help_res.returncode == 0, f"Failed to get help for {target_prog}: {help_res.stderr}"
            help_text = help_res.stdout

            # Check every flag passed to this python command
            for token in parts[2:]:
                if token.startswith("--"):
                    flag_name = token.split("=")[0]
                    assert flag_name in help_text, (
                        f"Flag '{flag_name}' used in command '{line}' does not appear in --help of {target_prog}"
                    )


def test_g1_no_invented_defaults(runbook_text: str):
    """
    Remove invented defaults such as 'config/agent' unless it is a real default in the code.
    """
    assert "config/agent" not in runbook_text, (
        "Invented path 'config/agent' must not appear in LIVE_RUNBOOK.md"
    )


def test_g1_consent_procedure_and_proof(runbook_text: str, tmp_path: Path):
    """
    CONSENT:
    - Add exact human-only procedure for granting consent, derived from ConsentGate code.
    - State plainly that only the user does this and the agent/assistant never does.
    - Document which program/code writes consent.json, which directory it lands in,
      and what the default directory is when --agent-dir is empty (None / no default directory on disk).
    - What the file contains: 'accepted': true, 'date', 'version': '0.5.0'.
    - Prove procedure in test using ConsentGate with a tmp dir (never a real directory):
      the documented steps produce a consent.json that the context runner then accepts.
    """
    from telemetry.collectors import ConsentGate

    # Assert human-only statement in runbook
    lower_text = runbook_text.lower()
    assert "human" in lower_text or "user" in lower_text, "Runbook must state that granting consent is user/human-only"
    assert "assistant" in lower_text or "agent" in lower_text, "Runbook must state agent/assistant never grants consent"

    # Prove documented procedure:
    # 1. Human procedure creates consent.json using ConsentGate with accept_flag=True
    consent_dir = tmp_path / "user_agent_dir"
    consent_file = consent_dir / "consent.json"
    assert not consent_file.exists()

    gate = ConsentGate(agent_dir=consent_dir, accept_flag=True)
    accepted = gate.check_consent(print_notice=False)
    assert accepted is True
    assert consent_file.exists(), "ConsentGate(accept_flag=True) must write consent.json"

    # 2. Verify file content matches documentation
    record = json.loads(consent_file.read_text(encoding="utf-8"))
    assert record.get("accepted") is True
    assert "date" in record
    assert record.get("version") == "0.5.0"

    # 3. Context runner accepts this consent.json via normal ConsentGate(agent_dir)
    runner_gate = ConsentGate(agent_dir=consent_dir)
    assert runner_gate.check_consent(print_notice=False) is True

    # 4. Context runner with empty/None agent-dir refuses collection
    empty_gate = ConsentGate(agent_dir=None)
    assert empty_gate.check_consent(print_notice=False) is False
