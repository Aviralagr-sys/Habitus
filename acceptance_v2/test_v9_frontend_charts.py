"""
acceptance_v2/test_v9_frontend_charts.py — Frontend static quality tests.
Verifies oxlint 0 errors, tsc -b 0 errors, build succeeds. (The source-contract test for the removed
Anomaly analytics page was dropped with the page; see AMENDMENTS.md, Amendment 11.)
"""

from __future__ import annotations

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
