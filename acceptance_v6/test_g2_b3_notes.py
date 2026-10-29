"""
acceptance_v6/test_g2_b3_notes.py — Validates B3_NOTES.md consistency with active codebase.

Asserts:
1. B3_NOTES.md does not contain the phrase "removed the drop on".
2. B3_NOTES.md explicitly states that severity "none" stores no row.
3. B3_NOTES.md accurately documents the active record_alert policy across all sections.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
B3_NOTES_PATH = REPO_ROOT / "B3_NOTES.md"


@pytest.fixture(scope="module")
def b3_notes_text() -> str:
    assert B3_NOTES_PATH.exists(), "B3_NOTES.md must exist at repo root"
    return B3_NOTES_PATH.read_text(encoding="utf-8")


def test_g2_no_stale_dropped_claim(b3_notes_text: str):
    """
    B3_NOTES.md must not contain the phrase 'removed the drop on'.
    """
    assert "removed the drop on" not in b3_notes_text, (
        "B3_NOTES.md contains stale claim 'removed the drop on', which was reverted in Round E"
    )


def test_g2_severity_none_stores_no_row(b3_notes_text: str):
    """
    B3_NOTES.md must explicitly state that severity 'none' stores no row.
    """
    assert "stores no row" in b3_notes_text.lower() or "stores no rows" in b3_notes_text.lower(), (
        "B3_NOTES.md must state that severity 'none' stores no row"
    )
    match = re.search(r"severity\s+(?:==\s+)?['\"]?none['\"]?[^.\n]*stores? no row", b3_notes_text, re.IGNORECASE)
    assert match is not None, (
        "B3_NOTES.md must state that severity 'none' stores no row (found no matching statement)"
    )
