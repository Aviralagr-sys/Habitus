"""
acceptance_v2/test_v12_docs_honesty.py — Documentation honesty & limitation disclosure tests.
Verifies V12: Single device, cross-device untested, fallback limits, exfil-vs-upload ambiguity,
uncalibrated thresholds, and 0 forbidden promotional words.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path


FORBIDDEN_WORDS = [
    "enterprise-ready",
    "production-ready",
    "zero-trust",
    "comprehensive",
    "military",
]


def test_v12_forbidden_words_scan():
    """Tracked files must contain 0 occurrences of forbidden promotional words."""
    out = subprocess.check_output(["git", "ls-files"], text=True)
    tracked_files = [f.strip() for f in out.splitlines() if f.strip()]

    hits = []
    word_pattern = re.compile(r"\b(" + "|".join(FORBIDDEN_WORDS) + r")\b", re.IGNORECASE)

    for fpath in tracked_files:
        if fpath.endswith((".png", ".ico", ".svg", ".lock", "package-lock.json")):
            continue
        if not os.path.isfile(fpath):
            continue
        # Skip acceptance test suites that test for forbidden words
        if fpath.replace("\\", "/").startswith(("acceptance/", "acceptance_v2/", "acceptance_v3/", "acceptance_v4/")):
            continue
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
                matches = word_pattern.findall(content)
                if matches:
                    hits.append((fpath, matches))
        except Exception:
            pass

    assert len(hits) == 0, f"Found forbidden promotional words: {hits}"


def test_v12_required_limitation_statements():
    """README, LIMITATIONS_AND_HARDENING.md must disclose operational limits."""
    docs_path = Path("docs/LIMITATIONS_AND_HARDENING.md")
    assert docs_path.exists(), "docs/LIMITATIONS_AND_HARDENING.md missing"
    content = docs_path.read_text(encoding="utf-8").lower()

    assert "single device" in content or "one device" in content, "Missing single device disclosure"
    assert "cross-device" in content and "untested" in content, "Missing untested cross-device disclosure"
    assert "fallback" in content, "Missing fallback state limitations"
    assert "ambiguous" in content or "exfiltration" in content, "Missing exfiltration vs legitimate upload ambiguity disclosure"
    assert "uncalibrated" in content or "calibration" in content, "Missing uncalibrated thresholds disclosure"
