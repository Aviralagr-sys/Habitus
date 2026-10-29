"""
acceptance/run_scorecard.py — Master runner for the frozen acceptance scorecard.
Runs all checks programmatically, measures status, outputs the scorecard table,
and appends the result to loop_state/scorecard_history.jsonl.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Dict, Any, List, Tuple


SCORECARD_ITEMS = [
    # Category A: Pipeline integrity
    ("A1", "acceptance/test_scorecard_a_pipeline.py::test_a1_run_all_and_stale_detection", "Pipeline run_all & stale detection"),
    ("A2", "acceptance/test_scorecard_a_pipeline.py::test_a2_state_machine_boundaries", "State machine boundaries (29/30/575/576/4031/4032)"),
    ("A3", "acceptance/test_scorecard_a_pipeline.py::test_a3_deterministic_reproducibility", "Deterministic pipeline outputs across runs"),

    # Category B: Methodology correctness
    ("B-leak", "acceptance/test_scorecard_b_methodology.py::test_b_leak_property", "Zero look-ahead leakage property test"),
    ("B-delta", "acceptance/test_scorecard_b_methodology.py::test_b_delta_resampling", "Resample sums _delta, averages gauges, empty=NaN"),
    ("B-gap", "acceptance/test_scorecard_b_methodology.py::test_b_gap_handling", "Gap > 15min stays NaN; <= 15min interpolated"),
    ("B-const", "acceptance/test_scorecard_b_methodology.py::test_b_const_degenerate_series", "Constant series std=0 handled without inf/NaN"),
    ("B-multi", "acceptance/test_scorecard_b_methodology.py::test_b_multi_device_isolation", "Multiple devices do not contaminate baselines"),

    # Category C: Detection capability
    ("C-beacon", "acceptance/test_scorecard_c_detection.py::test_c_beacon_detection", "Beacon periodicity recovery (60s, 120s, 300s)"),
    ("C-shift", "acceptance/test_scorecard_c_detection.py::test_c_shift_sustained_level_shift", "Sustained level-shift detection (>=80% duration)"),
    ("C-spike", "acceptance/test_scorecard_c_detection.py::test_c_spike_benign_pattern", "Benign spike download under alert threshold"),
    ("C-sigma", "acceptance/test_scorecard_c_detection.py::test_c_sigma_attack_contamination_resilience", "Sigma rise during attack <= 25% (robust stats)"),
    ("C-fp", "acceptance/test_scorecard_c_detection.py::test_c_fp_rate_on_attack_free_data", "False positives on attack-free data <= 3/day"),

    # Category D: Data hygiene
    ("D1", "acceptance/test_scorecard_d_hygiene.py::test_d1_dropped_columns_manifest", "dropped_columns.json exists with reasons"),
    ("D2", "acceptance/test_scorecard_d_hygiene.py::test_d2_privacy_scan_live_database_sample", "Privacy regex scan on telemetry columns and values"),

    # Category E: Evaluation protocol
    ("E1", "acceptance/test_scorecard_e_evaluation.py::test_e1_event_stratified_split", "Stratified deterministic event split (calibration/test)"),
    ("E2", "acceptance/test_scorecard_e_evaluation.py::test_e2_calibration_isolation", "Threshold tuned on calibration only (test protected)"),
    ("E3", "acceptance/test_scorecard_e_evaluation.py::test_e3_wilson_intervals_and_test_reporting", "Test reporting with Wilson 95% intervals & counts"),
    ("E4", "acceptance/test_scorecard_e_evaluation.py::test_e4_insufficient_labelled_events_honesty", "Honest insufficient_labelled_events when < 10"),
    ("E5", "acceptance/test_scorecard_e_evaluation.py::test_e5_cross_device_single_device_block", "Single-device reports not_evaluable_single_device"),

    # Category F: Operations & portability
    ("F1", "acceptance/test_scorecard_f_operations.py::test_f1_no_absolute_user_paths", "Zero absolute user paths in tracked files"),
    ("F2", "acceptance/test_scorecard_f_operations.py::test_f2_forbidden_promotional_words_scan", "Forbidden promotional words scan (0 hits)"),
    ("F3", "acceptance/test_scorecard_f_operations.py::test_f3_readme_manifest_commands_verifiable", "README clean setup commands verifiable"),

    # Category G: Security
    ("G1", "acceptance/test_scorecard_g_security.py::test_g1_ingest_validation_and_security_limits", "Ingest validation limits, health minimal, no key in dist"),
    ("G2", "acceptance/test_scorecard_g_security.py::test_g2_backup_command_creates_valid_copy", "Online database backup integrity verified"),

    # Category H: Frontend honesty
    ("H1", "acceptance/test_scorecard_h_frontend.py::test_h1_frontend_contract_and_static_quality", "Frontend honest state banners, oxlint 0, tsc 0, build ok"),
]

BLOCKED_ITEMS = [
    ("BLOCKED-1", "Weekly seasonality verification on real data (needs >= 14 days of data)"),
    ("BLOCKED-2", "Daily-SARIMA verification on real data (needs >= 48 hours of data; live is ~10h)"),
    ("BLOCKED-3", "Cross-device fleet corroboration evaluation (needs >= 2 physical streaming hosts)"),
    ("BLOCKED-4", "Real attack/legit event evaluation (needs staged human events)"),
]


def run_item(target: str) -> Tuple[str, str]:
    """Runs a single test target with pytest and returns (STATUS, EVIDENCE)."""
    cmd = [sys.executable, "-m", "pytest", "-q", "--tb=short", target]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=90)
        out = (proc.stdout + "\n" + proc.stderr).strip()
        last_line = out.splitlines()[-1] if out.splitlines() else "no output"
        if proc.returncode == 0:
            return "PASS", last_line
        else:
            return "FAIL", last_line
    except subprocess.TimeoutExpired:
        return "FAIL", "Timed out after 90s"
    except Exception as e:
        return "FAIL", f"Error: {e}"


def main():
    parser = argparse.ArgumentParser(description="Run the acceptance scorecard.")
    parser.add_argument("--save", action="store_true", help="Append result to loop_state/scorecard_history.jsonl")
    args = parser.parse_args()

    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    results = {}
    print("\n" + "="*80)
    print(f"RUNNING ACCEPTANCE SCORECARD — {now}")
    print("="*80 + "\n")

    print(f"{'ID':<10} | {'STATUS':<8} | {'ITEM':<45} | {'EVIDENCE'}")
    print("-" * 100)

    for item_id, target, desc in SCORECARD_ITEMS:
        status, evidence = run_item(target)
        results[item_id] = {
            "status": status,
            "description": desc,
            "evidence": evidence
        }
        print(f"{item_id:<10} | {status:<8} | {desc:<45} | {evidence[:40]}")

    for item_id, desc in BLOCKED_ITEMS:
        results[item_id] = {
            "status": "BLOCKED",
            "description": desc,
            "evidence": "BLOCKED: Requires human / physical hardware / time accumulation"
        }
        print(f"{item_id:<10} | {'BLOCKED':<8} | {desc:<45} | BLOCKED")

    pass_count = sum(1 for r in results.values() if r["status"] == "PASS")
    fail_count = sum(1 for r in results.values() if r["status"] == "FAIL")
    blocked_count = sum(1 for r in results.values() if r["status"] == "BLOCKED")

    print("-" * 100)
    print(f"SUMMARY: PASS = {pass_count} | FAIL = {fail_count} | BLOCKED = {blocked_count} | TOTAL = {len(results)}\n")

    if args.save:
        record = {
            "timestamp": now,
            "pass_count": pass_count,
            "fail_count": fail_count,
            "blocked_count": blocked_count,
            "results": {k: v["status"] for k, v in results.items()}
        }
        history_path = Path("loop_state/scorecard_history.jsonl")
        history_path.parent.mkdir(exist_ok=True)
        with open(history_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")
        print(f"Saved scorecard measurement to {history_path}")

    # Return exit code: 0 if all non-blocked passed, 1 if any non-blocked failed
    sys.exit(1 if fail_count > 0 else 0)


if __name__ == "__main__":
    main()
