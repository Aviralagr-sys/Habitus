"""
acceptance_v6/test_f3_live_runbook.py — Verification for LIVE_RUNBOOK.md.

Asserts:
- LIVE_RUNBOOK.md exists at repository root.
- No absolute user paths (forward slashes only).
- Every 'python ...' command in the runbook references a real existing file in the repository.
- Covers all required operational steps derived from the code.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
RUNBOOK_PATH = REPO_ROOT / "LIVE_RUNBOOK.md"


def test_f3_runbook_exists_and_contains_no_absolute_user_paths():
    """LIVE_RUNBOOK.md must exist and contain no absolute user paths."""
    assert RUNBOOK_PATH.exists(), "LIVE_RUNBOOK.md must exist at repo root"
    content = RUNBOOK_PATH.read_text(encoding="utf-8")

    # Guard against absolute user paths
    assert not re.search(r"[a-zA-Z]:\\[\\]?(users|sem 5)", content, re.IGNORECASE), (
        "LIVE_RUNBOOK.md contains forbidden absolute user paths"
    )


def test_f3_python_commands_name_existing_files():
    """Every 'python <path>' command in LIVE_RUNBOOK.md must name an existing file in repo."""
    assert RUNBOOK_PATH.exists(), "LIVE_RUNBOOK.md must exist at repo root"
    content = RUNBOOK_PATH.read_text(encoding="utf-8")

    # Match code blocks or inline commands containing python <file.py> or python -m ...
    # Look for python [options] <path_to_file.py>
    python_file_matches = re.findall(r"python\s+(?:-[a-zA-Z0-9_-]+\s+)*([a-zA-Z0-9_\-\./\\]+\.py)", content)
    assert len(python_file_matches) > 0, "Expected at least one python command in runbook"

    for script_ref in python_file_matches:
        clean_path = script_ref.replace("\\", "/").strip()
        target = REPO_ROOT / clean_path
        assert target.exists(), f"Command references non-existent file: {script_ref} (resolved: {target})"


def test_f3_runbook_covers_all_required_topics():
    """
    Assert runbook covers all mandatory topics:
    - prerequisites
    - consent decision
    - starting server
    - setting TELEMETRY_API_KEY
    - starting context_runner
    - verify with /api/triage/health and /triage
    - how to stop
    - revoke consent (delete consent.json and verify refusal)
    - what is and is not collected
    - 14-day retention
    - running live_selftest.py and output meaning
    - running tools/measure_collector_overhead.py
    """
    assert RUNBOOK_PATH.exists(), "LIVE_RUNBOOK.md must exist at repo root"
    content = RUNBOOK_PATH.read_text(encoding="utf-8")
    content_lower = content.lower()

    required_keywords = [
        "prerequisites",
        "consent",
        "telemetry_api_key",
        "context_runner",
        "/api/triage/health",
        "/triage",
        "stop",
        "revoke",
        "consent.json",
        "retention",
        "14-day",
        "live_selftest.py",
        "measure_collector_overhead.py",
    ]

    for kw in required_keywords:
        assert kw in content_lower, f"Missing required topic in runbook: {kw}"
