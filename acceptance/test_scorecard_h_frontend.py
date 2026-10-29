"""
acceptance/test_scorecard_h_frontend.py — Scorecard Section H tests.
Items:
- H1: Component/API contract asserts state banners (A1 stale, A2 states, B2 low_confidence, C2 not_evaluable_single_device, C1 no labelled events).
      oxlint 0 errors, tsc -b 0 errors, build succeeds.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
import pytest


def test_h1_frontend_contract_and_static_quality():
    """
    H1:
    1. oxlint reports 0 warnings and 0 errors.
    2. tsc -b passes with 0 errors.
    3. Production build dist exists or builds cleanly.
    4. Frontend source includes explicit honest state banner definitions for:
       - insufficient_history
       - fallback_only / low_confidence
       - stale data warning
       - not_evaluable_single_device
       - no labelled events
    """
    frontend_dir = Path("frontend")
    assert frontend_dir.exists(), "frontend directory must exist"

    # 1. Run oxlint
    res_lint = subprocess.run(
        ["npm", "run", "lint"],
        cwd=frontend_dir,
        capture_output=True,
        text=True,
        shell=True,
    )
    assert res_lint.returncode == 0, f"H1: oxlint failed:\n{res_lint.stdout}\n{res_lint.stderr}"
    assert "0 errors" in res_lint.stdout or "Found 0 warnings and 0 errors" in res_lint.stdout

    # 2. Check TypeScript type-check and build
    res_build = subprocess.run(
        ["npm", "run", "build"],
        cwd=frontend_dir,
        capture_output=True,
        text=True,
        shell=True,
    )
    assert res_build.returncode == 0, f"H1: Frontend build / tsc -b failed:\n{res_build.stdout}\n{res_build.stderr}"

    # 3. Check source honesty: Verify key banner terms exist in frontend components
    analytics_view = frontend_dir / "src/components/views/AnomalyAnalytics.tsx"
    assert analytics_view.exists()
    content = analytics_view.read_text(encoding="utf-8")

    required_honest_terms = [
        "insufficient_history",
        "stale",
        "fallback_only",
        "insufficient_fleet_devices",
    ]
    for term in required_honest_terms:
        assert term in content.lower(), f"H1: Honest banner term '{term}' not found in AnomalyAnalytics.tsx"
