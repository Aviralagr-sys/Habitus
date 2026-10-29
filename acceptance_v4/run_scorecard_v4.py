"""
acceptance_v4/run_scorecard_v4.py — Runs the complete Acceptance V4 test suite (P0..P5).
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


def run():
    print("================================================================================")
    print("                    PLATFORM V4 ACCEPTANCE SUITE (P0 - P5)                      ")
    print("================================================================================")

    test_files = [
        "acceptance_v4/test_p0_freshness.py",
        "acceptance_v4/test_p1_tasks_preview.py",
        "acceptance_v4/test_p2_events_validation.py",
        "acceptance_v4/test_p3_anomaly_landscape.py",
        "acceptance_v4/test_p4_logs.py",
        "acceptance_v4/test_p5_peers_namespaces.py",
    ]

    results = {}
    all_passed = True

    for tf in test_files:
        cmd = [sys.executable, "-m", "pytest", tf, "-v", "--tb=short"]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        passed = (proc.returncode == 0)
        results[tf] = {
            "passed": passed,
            "returncode": proc.returncode,
            "output": proc.stdout[-500:] if proc.stdout else proc.stderr[-500:],
        }
        status_str = "PASS" if passed else "FAIL"
        print(f"[{status_str}] {tf}")
        if not passed:
            all_passed = False

    print("--------------------------------------------------------------------------------")
    print(f"OVERALL RESULT: {'PASS' if all_passed else 'FAIL (RED)'}")
    print("================================================================================")
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(run())
