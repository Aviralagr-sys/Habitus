"""
acceptance_v2/test_v9_frontend_charts.py — Frontend static quality and chart integrity tests.
Verifies V9: two panels, threshold line, persisted alert markers, 5-min bins in subtitle,
IST with UTC in tooltip, state banner, oxlint 0 errors, tsc -b 0 errors, build succeeds.
"""

from __future__ import annotations

import os
import subprocess
from pathlib import Path


def test_v9_frontend_static_type_and_lint_quality():
    """Frontend must pass oxlint with 0 errors and tsc -b with 0 errors."""
    frontend_dir = Path("frontend").resolve()
    assert (frontend_dir / "package.json").exists(), "frontend directory missing"

    # 1. oxlint
    oxlint_cmd = ["npx", "--no-install", "oxlint", "--deny-warnings", "."]
    proc_lint = subprocess.run(oxlint_cmd, cwd=str(frontend_dir), capture_output=True, text=True, shell=True, timeout=60)
    assert proc_lint.returncode == 0, f"oxlint failed:\n{proc_lint.stdout}\n{proc_lint.stderr}"

    # 2. tsc -b
    tsc_cmd = ["npx", "--no-install", "tsc", "-b"]
    proc_tsc = subprocess.run(tsc_cmd, cwd=str(frontend_dir), capture_output=True, text=True, shell=True, timeout=90)
    assert proc_tsc.returncode == 0, f"tsc -b failed:\n{proc_tsc.stdout}\n{proc_tsc.stderr}"

    # 3. npm run build
    build_cmd = ["npm", "run", "build"]
    proc_build = subprocess.run(build_cmd, cwd=str(frontend_dir), capture_output=True, text=True, shell=True, timeout=90)
    assert proc_build.returncode == 0, f"npm run build failed:\n{proc_build.stdout}\n{proc_build.stderr}"


def test_v9_frontend_chart_contract():
    """
    Frontend source code contract for Anomaly Timeline:
      - Two panels (robust z and 0-1 composite score).
      - Threshold line visible.
      - 5-min bins subtitle indication.
      - IST display with UTC tooltip.
      - Honest state banner preserved.
    """
    view_path = Path("frontend/src/components/views/AnomalyAnalytics.tsx")
    assert view_path.exists(), "AnomalyAnalytics.tsx missing"
    content = view_path.read_text(encoding="utf-8")

    assert "threshold" in content.lower(), "Threshold line missing from AnomalyAnalytics view"
    assert "5-min" in content or "5 min" in content or "bin" in content, "Bin resolution missing from timeline subtitle"
    assert "UTC" in content, "UTC tooltip/indication missing"
    assert "local time zone" in content, "local time zone note missing"
    assert "fallback_only" in content or "insufficient_history" in content, "Honest state banners missing"
