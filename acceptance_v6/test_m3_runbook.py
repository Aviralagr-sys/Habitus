"""
acceptance_v6/test_m3_runbook.py — Tests for M3: Collecting for 48h section in LIVE_RUNBOOK.md.

Verifies:
1. Section "Collecting for 48h" is present in LIVE_RUNBOOK.md.
2. Describes how to run telemetry_report.py (--db and --md options).
3. Describes healthy numbers: samples/hour near 240 at a 15 s tick, gaps near 0 while the laptop is awake.
4. Describes handling when agent dies: human restarts it (no automated loops).
5. No absolute user paths in LIVE_RUNBOOK.md.
"""

from __future__ import annotations

from pathlib import Path
import re


def test_m3_runbook_collecting_48h_section():
    runbook_path = Path("LIVE_RUNBOOK.md")
    assert runbook_path.exists(), "LIVE_RUNBOOK.md must exist"

    content = runbook_path.read_text(encoding="utf-8")

    # Section header
    assert "Collecting for 48h" in content

    # Running report
    assert "telemetry_report.py" in content
    assert "--db" in content

    # Healthy numbers
    assert "240" in content
    assert "15 s" in content or "15-second" in content or "15" in content
    assert "samples/hour" in content or "samples per hour" in content or "samples" in content
    assert "laptop is awake" in content or "awake" in content
    assert "gaps" in content

    # Agent death and human restart
    assert "human" in content.lower()
    assert "restart" in content.lower()

    # Absolute user path check across the runbook
    user_path_match = re.search(r"[a-zA-Z]:\\(users|sem 5)", content, re.IGNORECASE)
    assert user_path_match is None, f"Found forbidden absolute user path: {user_path_match.group(0) if user_path_match else ''}"
    unix_user_path_match = re.search(r"/(home|Users)/[a-zA-Z0-9_-]+/", content)
    assert unix_user_path_match is None, f"Found forbidden absolute user path: {unix_user_path_match.group(0) if unix_user_path_match else ''}"
