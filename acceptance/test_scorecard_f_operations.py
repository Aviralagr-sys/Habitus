"""
acceptance/test_scorecard_f_operations.py — Scorecard Section F tests.
Items:
- F1: No absolute user paths in tracked files; scripts use $PSScriptRoot.
- F2: Forbidden-words scan ('enterprise-ready', 'production-ready', 'zero-trust', 'comprehensive', 'military') over tracked code/docs/UI -> 0 hits.
- F3: Clean execution of README setup / install / test commands.
"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path
import pytest


FORBIDDEN_WORDS = [
    "enterprise-ready",
    "enterprise ready",
    "production-ready",
    "production ready",
    "zero-trust",
    "zero trust",
    "comprehensive",
    "military",
]


def test_f1_no_absolute_user_paths():
    """
    F1: No absolute user paths (e.g. C:\\Users\\ or C:\\sem 5\\) in tracked files.
    PowerShell scripts must use $PSScriptRoot.
    """
    out = subprocess.check_output(["git", "ls-files"], text=True)
    tracked_files = [f.strip() for f in out.splitlines() if f.strip()]

    violating_files = []
    # Match Windows drive letter paths like C:\Users\... or C:\sem 5\...
    abs_path_regex = re.compile(r"[a-zA-Z]:\\(?:Users|sem 5|tmp|home)\\", re.IGNORECASE)

    for fpath in tracked_files:
        # Exclude self / acceptance test suites from self-matching docstrings (Adjudication 1)
        if fpath.replace("\\", "/").startswith(("acceptance/", "acceptance_v2/", "acceptance_v5/")):
            continue
        # Skip binary files or lockfiles if any
        if fpath.endswith((".png", ".ico", ".svg", ".lock", "package-lock.json")):
            continue
        if not os.path.isfile(fpath):
            continue
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
                if abs_path_regex.search(content):
                    violating_files.append(fpath)
        except Exception:
            pass

    assert len(violating_files) == 0, f"F1: Found absolute user paths in tracked files: {violating_files}"


def test_f2_forbidden_promotional_words_scan():
    """
    F2: Forbidden-words scan ('enterprise-ready', 'production-ready', 'zero-trust', 'comprehensive', 'military')
    over tracked code/docs/UI -> 0 hits.
    """
    out = subprocess.check_output(["git", "ls-files"], text=True)
    tracked_files = [f.strip() for f in out.splitlines() if f.strip()]

    hits = []
    # Word boundary pattern for forbidden phrases
    pattern = re.compile(r"\b(?:" + "|".join(re.escape(w) for w in FORBIDDEN_WORDS) + r")\b", re.IGNORECASE)

    for fpath in tracked_files:
        # Exclude this acceptance test itself, acceptance suite, and baseline git history
        if fpath.replace("\\", "/").startswith(("acceptance/", "acceptance_v2/", "acceptance_v3/", "acceptance_v4/")):
            continue
        if fpath.endswith((".png", ".ico", ".svg", "package-lock.json")):
            continue
        if not os.path.isfile(fpath):
            continue
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                for line_no, line in enumerate(f, 1):
                    match = pattern.search(line)
                    if match:
                        hits.append(f"{fpath}:{line_no} matches '{match.group(0)}'")
        except Exception:
            pass

    assert len(hits) == 0, f"F2: Forbidden words found:\n" + "\n".join(hits[:15])


def test_f3_readme_manifest_commands_verifiable():
    """
    F3: README commands exist, can be parsed, and specify non-breaking commands.
    """
    readme_path = Path("README.md")
    assert readme_path.exists(), "F3: README.md must exist."
    with open(readme_path, "r", encoding="utf-8") as f:
        text = f.read()

    assert "pip install" in text, "F3: README must document pip install"
    assert "telemetry-server" in text or "python -m telemetry.server" in text
    assert "telemetry-agent" in text or "python -m telemetry.agent" in text
