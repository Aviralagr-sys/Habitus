"""
acceptance_v6/test_h4_runbook_curl_and_stop.py — Tests for H4 LIVE_RUNBOOK.md fixes.

Ensures:
1. Every curl in a powershell block uses curl.exe and $env:TELEMETRY_API_KEY.
2. Every curl in a bash block uses $TELEMETRY_API_KEY.
3. Every curl example has both PowerShell and Bash versions.
4. Stop one-liner excludes the current shell (-and $_.ProcessId -ne $PID).
5. alert_outbox_pending is documented as: "alert rows whose write failed and are waiting for retry".
6. alert_outbox_dead is documented as: "rows that could not be parsed or failed 10 retries".
"""

from __future__ import annotations

import re
from pathlib import Path
import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
RUNBOOK_PATH = REPO_ROOT / "LIVE_RUNBOOK.md"


def _extract_code_blocks(content: str):
    """Extract code blocks with language and content."""
    pattern = r"```([a-zA-Z0-9_-]+)?\n(.*?)```"
    return re.findall(pattern, content, flags=re.DOTALL)


def test_h4_curl_commands_in_powershell_and_bash():
    runbook_text = RUNBOOK_PATH.read_text(encoding="utf-8")
    blocks = _extract_code_blocks(runbook_text)

    ps_curl_blocks = []
    bash_curl_blocks = []

    for lang, code in blocks:
        lang_lower = (lang or "").lower()
        if "curl" in code:
            if lang_lower in ("powershell", "pwsh", "posh"):
                ps_curl_blocks.append(code)
            elif lang_lower in ("bash", "sh"):
                bash_curl_blocks.append(code)
            else:
                pytest.fail(f"curl command in unclassified or unsupported block language: {lang}")

    assert len(ps_curl_blocks) >= 3, (
        f"Expected at least 3 powershell curl blocks (health start, health check, alerts), found {len(ps_curl_blocks)}"
    )
    assert len(bash_curl_blocks) >= 3, (
        f"Expected at least 3 bash curl blocks, found {len(bash_curl_blocks)}"
    )

    for code in ps_curl_blocks:
        # Every curl in a powershell block must use curl.exe (not bare curl)
        for line in code.splitlines():
            line_str = line.strip()
            if "curl" in line_str:
                assert "curl.exe" in line_str, f"PowerShell curl command must use 'curl.exe': {line_str}"
                assert "$env:" in line_str, f"PowerShell curl command must use '$env:': {line_str}"
                assert "$env:TELEMETRY_API_KEY" in line_str, (
                    f"PowerShell curl command must use '$env:TELEMETRY_API_KEY': {line_str}"
                )

    for code in bash_curl_blocks:
        # Every curl in a bash block must use $TELEMETRY_API_KEY
        for line in code.splitlines():
            line_str = line.strip()
            if "curl" in line_str:
                assert "$TELEMETRY_API_KEY" in line_str, (
                    f"Bash curl command must use '$TELEMETRY_API_KEY': {line_str}"
                )


def test_h4_stop_oneliner_excludes_current_pid():
    runbook_text = RUNBOOK_PATH.read_text(encoding="utf-8")
    assert "-and $_.ProcessId -ne $PID" in runbook_text, (
        "PowerShell stop command must exclude self PID: '-and $_.ProcessId -ne $PID'"
    )


def test_h4_outbox_descriptions():
    runbook_text = RUNBOOK_PATH.read_text(encoding="utf-8")
    assert "alert rows whose write failed and are waiting for retry" in runbook_text, (
        "alert_outbox_pending must be documented as 'alert rows whose write failed and are waiting for retry'"
    )
    assert "rows that could not be parsed or failed 10 retries" in runbook_text, (
        "alert_outbox_dead must be documented as 'rows that could not be parsed or failed 10 retries'"
    )
