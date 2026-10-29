"""
acceptance_v6/test_h1_signature_decode.py — Tests for H1 SignatureResolver non-ASCII decode handling.

Ensures:
1. SignatureResolver._default_runner decodes child process output using UTF-8 with errors='replace',
   preventing UnicodeDecodeError crashes when non-ASCII / invalid code-page bytes (such as 0x81) are emitted.
2. AUTHENTICODE_SCRIPT sets [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; at script startup.
3. Status line 'Valid' followed by a non-ASCII subject (including replacement characters) parses to 'signed'
   or 'microsoft' as appropriate, never 'unknown'.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, List, Optional

import pytest

from telemetry.collectors_live import (
    AUTHENTICODE_SCRIPT,
    SignatureResolver,
    parse_subject_for_microsoft,
)


def test_h1_default_runner_handles_non_ascii_and_invalid_bytes(capfd):
    """
    H1: RED test using a REAL child process but NOT PowerShell.
    Run _default_runner with cmd writing raw non-ASCII bytes b'Valid\\n\\xc3\\xbc\\x81 Corp\\n'.
    Assert it returns normally with stdout starting with 'Valid', and no exception text on stderr.
    """
    code = "import sys; sys.stdout.buffer.write(b'Valid\\n\\xc3\\xbc\\x81 Corp\\n')"
    cmd = [sys.executable, "-c", code]

    res = SignatureResolver._default_runner(cmd, timeout=5.0)

    # 1. Must return normally with stdout starting with 'Valid'
    assert hasattr(res, "stdout"), "Expected CompletedProcess with stdout"
    assert res.stdout.startswith("Valid"), f"Expected stdout to start with 'Valid', got: {res.stdout!r}"

    # 2. No exception text in stderr or unhandled thread exceptions
    captured = capfd.readouterr()
    combined_stderr = (res.stderr or "") + captured.err
    assert "UnicodeDecodeError" not in combined_stderr, (
        f"UnicodeDecodeError detected in child reader stderr: {combined_stderr}"
    )
    assert "Exception" not in combined_stderr, (
        f"Unhandled exception text in stderr: {combined_stderr}"
    )


def test_h1_authenticode_script_has_utf8_output_encoding():
    """
    H1: AUTHENTICODE_SCRIPT must configure UTF-8 output encoding at startup:
    [Console]::OutputEncoding = [System.Text.Encoding]::UTF8;
    """
    expected_prefix = "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
    assert AUTHENTICODE_SCRIPT.startswith(expected_prefix), (
        f"AUTHENTICODE_SCRIPT must start with '{expected_prefix}', got:\n{AUTHENTICODE_SCRIPT[:80]}..."
    )


def test_h1_non_ascii_subject_parsed_to_signed_or_microsoft_never_unknown():
    """
    H1: A status line 'Valid' followed by a non-ASCII subject (with replacement character)
    is parsed to 'signed' or 'microsoft' as appropriate, never 'unknown'.
    """
    # Case A: Third-party non-ASCII subject -> 'signed'
    non_ascii_subject = "CN=Acme Ü\ufffd Corp, O=Acme Inc"
    mock_out_third_party = f"Valid\n{non_ascii_subject}\n"

    def mock_runner_third_party(cmd: List[str], timeout: float = 3.0, env: Optional[Dict[str, str]] = None) -> Any:
        import subprocess
        return subprocess.CompletedProcess(cmd, 0, stdout=mock_out_third_party, stderr="")

    resolver_third_party = SignatureResolver(runner=mock_runner_third_party)
    stat_third_party = ("dummy_path_1.exe", 1000, 1.0)
    resolver_third_party._resolve(stat_third_party)
    status_tp = resolver_third_party._cache.get(stat_third_party)

    assert status_tp == "signed", f"Expected 'signed', got: {status_tp!r} (must never be 'unknown')"

    # Case B: Microsoft non-ASCII subject -> 'microsoft'
    ms_subject = "CN=Microsoft Windows Component Ü\ufffd, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
    mock_out_ms = f"Valid\n{ms_subject}\n"

    def mock_runner_ms(cmd: List[str], timeout: float = 3.0, env: Optional[Dict[str, str]] = None) -> Any:
        import subprocess
        return subprocess.CompletedProcess(cmd, 0, stdout=mock_out_ms, stderr="")

    resolver_ms = SignatureResolver(runner=mock_runner_ms)
    stat_ms = ("dummy_path_2.exe", 2000, 2.0)
    resolver_ms._resolve(stat_ms)
    status_ms = resolver_ms._cache.get(stat_ms)

    assert status_ms == "microsoft", f"Expected 'microsoft', got: {status_ms!r} (must never be 'unknown')"
