"""
acceptance_v3/run_scorecard.py — Master runner for the Loop 3 Acceptance Scorecard (W1–W7).
Evaluates each requirement, measures status, prints the scorecard table,
and appends records to loop_state/scorecard_history.jsonl.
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


SCORECARD_V3_ITEMS = [
    ("W1", "acceptance_v3/test_w1_inbound_tiers_reachability.py", "Inbound is not structurally blind (tiers, reachability, triage)"),
    ("W2", "acceptance_v3/test_w2_causal_level_shift.py", "Causal level-shift detector (trailing window, 30m/20m shifts, 5 metrics)"),
    ("W3", "acceptance_v3/test_w3_alert_rate_report_contract.py", "Honest alert-rate report (hours by state, raw/dedup, Poisson CI, fallback)"),
    ("W4", "acceptance_v3/test_w4_valid_bin_state_machine.py", "Valid-bin state machine (non-empty bins, 6h gap, 29/30/575/576/4031/4032)"),
    ("W5", "acceptance_v3/test_w5_w7_frontend_docs_integrity.py::test_w5_frontend_chart_and_tier_components", "Chart evidence (two-panel, threshold, persisted markers, tiers, IST axis)"),
    ("W6", "acceptance_v3/test_w6_errata.py", "Errata appended to OVERNIGHT_REPORT_2.md (acknowledged stop & retraction)"),
    ("W7", "acceptance_v3/test_w5_w7_frontend_docs_integrity.py::test_w7_docs_honesty_and_disclosures", "Docs & UI honesty (limits disclosed, zero promotional buzzwords)"),
    ("M-v3", "acceptance_v3/test_mutations_m11_m15.py", "Mutation tests M11-M15 (each mutation must fail matching test)"),
]

BLOCKED_ITEMS = [
    ("BLOCKED-1", "Weekly seasonality verification on real data (needs >= 14 days of data)"),
    ("BLOCKED-2", "Daily-SARIMA verification on real data (needs >= 48 hours of valid bins)"),
    ("BLOCKED-3", "Cross-device fleet corroboration evaluation (needs >= 2 physical streaming hosts)"),
    ("BLOCKED-4", "Real attack/legit event evaluation (needs human-labelled ground-truth events)"),
]


def run_item(target: str) -> Tuple[str, str]:
    cmd = [sys.executable, "-m", "pytest", "-q", "--tb=short", target]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        out = (proc.stdout + "\n" + proc.stderr).strip()
        last_line = out.splitlines()[-1] if out.splitlines() else "no output"
        if proc.returncode == 0:
            return "PASS", last_line
        else:
            return "FAIL", last_line
    except subprocess.TimeoutExpired:
        return "FAIL", "Timed out after 120s"
    except Exception as e:
        return "FAIL", f"Error: {e}"


def main():
    parser = argparse.ArgumentParser(description="Run the Loop 3 Acceptance Scorecard.")
    parser.add_argument("--save", action="store_true", help="Append result to loop_state/scorecard_history.jsonl")
    args = parser.parse_args()

    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    results = {}
    print("\n" + "=" * 80)
    print(f"RUNNING LOOP 3 ACCEPTANCE SCORECARD (W1-W7) — {now}")
    print("=" * 80 + "\n")

    print(f"{'ID':<10} | {'STATUS':<8} | {'ITEM':<50} | {'EVIDENCE'}")
    print("-" * 110)

    for item_id, target, desc in SCORECARD_V3_ITEMS:
        status, evidence = run_item(target)
        results[item_id] = {
            "status": status,
            "description": desc,
            "evidence": evidence
        }
        print(f"{item_id:<10} | {status:<8} | {desc:<50} | {evidence[:40]}")

    for item_id, desc in BLOCKED_ITEMS:
        results[item_id] = {
            "status": "BLOCKED",
            "description": desc,
            "evidence": "BLOCKED: Requires human / physical hardware / time accumulation"
        }
        print(f"{item_id:<10} | {'BLOCKED':<8} | {desc:<50} | BLOCKED")

    pass_count = sum(1 for r in results.values() if r["status"] == "PASS")
    fail_count = sum(1 for r in results.values() if r["status"] == "FAIL")
    blocked_count = sum(1 for r in results.values() if r["status"] == "BLOCKED")
    total_count = len(results)

    print("-" * 110)
    print(f"SUMMARY: PASS = {pass_count} | FAIL = {fail_count} | BLOCKED = {blocked_count} | TOTAL = {total_count}\n")

    if args.save:
        history_file = Path("loop_state/scorecard_history.jsonl")
        history_file.parent.mkdir(parents=True, exist_ok=True)
        rec = {
            "timestamp": now,
            "suite": "acceptance_v3",
            "pass_count": pass_count,
            "fail_count": fail_count,
            "blocked_count": blocked_count,
            "results": {k: v["status"] for k, v in results.items()}
        }
        with open(history_file, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec) + "\n")
        print(f"Appended scorecard results to {history_file}")


if __name__ == "__main__":
    main()
