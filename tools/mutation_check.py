"""
tools/mutation_check.py — Mutation testing harness for V5 spike triage engine hardening.

Takes a list of (name, exact_old_string, new_string, test_id), applies one mutation
to src/telemetry/triage.py at a time, runs only that test with -rA, writes the full
output to mutation_logs/<name>.txt, restores with `git checkout -- src/telemetry/triage.py`,
and asserts `git diff --quiet`.
"""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys
from typing import List, Tuple

# Base repository root
REPO_ROOT = Path(__file__).resolve().parent.parent
TRIAGE_FILE = REPO_ROOT / "src" / "telemetry" / "triage.py"
CATALOG_FILE = REPO_ROOT / "src" / "telemetry" / "catalog.py"
SERVER_FILE = REPO_ROOT / "src" / "telemetry" / "server.py"
LOG_DIR = REPO_ROOT / "mutation_logs"

# List of (name, exact_old_string, new_string, test_id)
MUTATIONS: List[Tuple[str, str, str, str]] = [
    (
        "coverage_gate",
        "if coverage_ratio < min_tick_coverage_ratio:",
        "if False:",
        "acceptance_v5/test_b1_real_triage.py::test_b1_case9_one_row_window_insufficient_context",
    ),
    (
        "strong_trait_step1_g7",
        "# E3: a process with any weak trait or strong trait cannot explain in Step 1\n                if traits[\"strong_traits\"] or traits[\"weak_traits\"]:\n                    continue",
        "# E3: a process with any weak trait or strong trait cannot explain in Step 1\n                if traits[\"weak_traits\"]:\n                    continue",
        "acceptance_v5/test_g_engine_phase2.py::test_g7_temp_folder_unsigned_user_category_never_explained_user",
    ),
    (
        "weak_trait_step2_g3",
        "# G3: Weak traits also disqualify from Step 2\n                if traits[\"strong_traits\"] or traits[\"weak_traits\"]:\n                    continue",
        "# G3: Weak traits also disqualify from Step 2\n                if traits[\"strong_traits\"]:\n                    continue",
        "acceptance_v5/test_g_engine_phase2.py::test_g3_weak_trait_process_not_explained_app_despite_normal_history",
    ),
    (
        "never_explain_case13",
        "if pname.lower() in get_never_explain_apps():\n                    continue",
        "if False and pname.lower() in get_never_explain_apps():\n                    continue",
        "acceptance_v5/test_b1_real_triage.py::test_b1_case13_idle_node_powershell_not_explained_app",
    ),
    (
        "clean_baseline_exclusion_case16",
        "tr.verdict IN ('unexplained_threat', 'network_suspicious', 'unexplained_no_network')",
        "tr.verdict IN ('nominal')",
        "acceptance_v5/test_b1_real_triage.py::test_b1_case16_median_mad_ignoring_previously_flagged_windows",
    ),
    (
        "self_exclusion_case15",
        "if not is_self_process(pid, ctime, pname, self_registry):\n            filtered_procs.append(p)",
        "if True:\n            filtered_procs.append(p)",
        "acceptance_v5/test_b1_real_triage.py::test_b1_case15_self_processes_excluded",
    ),
    (
        "provider_match_e6",
        "if provider == DEFENDER_PROVIDER:",
        "if True:",
        "acceptance_v5/test_e_engine_hardening.py::test_e6_defender_rules_require_defender_provider",
    ),
    (
        "adjacency_e5",
        "if gap_s <= 30.0:\n                    is_adjacent = True",
        "if True:\n                    is_adjacent = True",
        "acceptance_v5/test_e_engine_hardening.py::test_e5_persistence_resets_to_1_on_time_gap",
    ),
    (
        "source_health_lookback_g4",
        "source_lookback_hours = int(config.get(\"source_lookback_hours\", 48)) if config else 48",
        "source_lookback_hours = 999999",
        "acceptance_v5/test_g_engine_phase2.py::test_g4_stale_os_events_outside_lookback_counts_as_missing",
    ),
    (
        "mad_floor_h1",
        "effective_mad = max(mad, floor_val)\n                    mod_z = (0.6745 * abs(curr_val - med) / effective_mad)",
        "mod_z = (0.6745 * abs(curr_val - med) / mad) if mad > 0 else 0.0",
        "acceptance_v5/test_e_engine_hardening.py::test_e2_constant_history_spike_not_explained_app",
    ),
    (
        "dev_root_path_class_h2",
        """            dev_root_lifted = (
                exe_class == "dev_root"
                and has_roots
                and ancestor_interactive
                and spawn_user_active
            )""",
        """            dev_root_lifted = (
                has_roots
                and ancestor_interactive
                and spawn_user_active
            )""",
        "acceptance_v5/test_g_engine_phase2.py::test_g1_non_dev_root_class_not_lifted_by_roots",
    ),
    # K1 additions for J-series engine hardening
    (
        "j1_step2_not_fired_metrics",
        "if not fired_metrics or not all(m in supported_metrics for m in fired_metrics):",
        "if not all(m in supported_metrics for m in fired_metrics):",
        "acceptance_v5/test_j_engine_hardening.py::test_j1_empty_fired_metrics_not_explained_app",
    ),
    (
        "j1_step3_not_fired_metrics",
        "if not fired_metrics or not all(m in supported_metrics_os for m in fired_metrics):",
        "if not all(m in supported_metrics_os for m in fired_metrics):",
        "acceptance_v5/test_j_engine_hardening.py::test_j1_empty_fired_metrics_not_explained_os",
    ),
    (
        "j2_boundary_prefix_match",
        'if norm_path == norm_root or norm_path.startswith(norm_root + "\\\\"):',
        "if norm_path.startswith(norm_root):",
        "acceptance_v5/test_j_engine_hardening.py::test_j2_classify_exe_path_boundary_safety_and_precedence",
    ),
    (
        "j2_dev_root_temp_precedence",
        (
            '    # J2: Check temp and downloads BEFORE dev_root so roots never lift strong classes\n'
            '    if "\\\\temp\\\\" in norm_path or "\\\\tmp\\\\" in norm_path or norm_path.endswith("\\\\temp") or norm_path.endswith("\\\\tmp"):\n'
            '        return "temp"\n\n'
            '    if "\\\\downloads\\\\" in norm_path or norm_path.endswith("\\\\downloads"):\n'
            '        return "downloads"\n\n'
            '    # J2: Boundary-safe root match (root + "\\\\" or exact)\n'
            '    if device_roots:\n'
            '        for root in device_roots:\n'
            '            norm_root = os.path.normpath(root).replace("/", "\\\\").lower().rstrip("\\\\")\n'
            '            if norm_path == norm_root or norm_path.startswith(norm_root + "\\\\"):\n'
            '                return "dev_root"'
        ),
        (
            '    # J2: Boundary-safe root match (root + "\\\\" or exact)\n'
            '    if device_roots:\n'
            '        for root in device_roots:\n'
            '            norm_root = os.path.normpath(root).replace("/", "\\\\").lower().rstrip("\\\\")\n'
            '            if norm_path == norm_root or norm_path.startswith(norm_root + "\\\\"):\n'
            '                return "dev_root"\n\n'
            '    if "\\\\temp\\\\" in norm_path or "\\\\tmp\\\\" in norm_path or norm_path.endswith("\\\\temp") or norm_path.endswith("\\\\tmp"):\n'
            '        return "temp"\n\n'
            '    if "\\\\downloads\\\\" in norm_path or norm_path.endswith("\\\\downloads"):\n'
            '        return "downloads"'
        ),
        "acceptance_v5/test_j_engine_hardening.py::test_j2_classify_exe_path_boundary_safety_and_precedence",
    ),
    (
        "j4a_secondary_finding_baseline_exclusion",
        (
            "                                    OR (tr.secondary_finding IS NOT NULL AND tr.secondary_finding != '')\n"
            "                                    OR (tr.tier = 'investigate')"
        ),
        "",
        "acceptance_v5/test_j_engine_hardening.py::test_j4_a_baseline_excludes_secondary_finding_windows",
    ),
    (
        "j4b_side_scan_k2_threat_escalation",
        (
            '            # J4 (b): Secondary finding persisting k>=2 on same endpoint escalates to unexplained_threat\n'
            '            # under the same data-availability gating.\n'
            '            if current_k >= 2 and not os_missing and not conn_missing and suspicious_network_findings:\n'
            '                final_verdict = "unexplained_threat"\n'
            '                final_tier = "critical"\n'
            '            else:\n'
            '                final_verdict = candidate_verdict\n'
            '                final_tier = "investigate"'
        ),
        (
            '            # J4 (b): Secondary finding persisting k>=2 on same endpoint escalates to unexplained_threat\n'
            '            # under the same data-availability gating.\n'
            '            if False and current_k >= 2 and not os_missing and not conn_missing and suspicious_network_findings:\n'
            '                final_verdict = "unexplained_threat"\n'
            '                final_tier = "critical"\n'
            '            else:\n'
            '                final_verdict = candidate_verdict\n'
            '                final_tier = "investigate"'
        ),
        "acceptance_v5/test_j_engine_hardening.py::test_j4_b_secondary_finding_k2_escalates_to_unexplained_threat",
    ),
    (
        "j4c_strong_trait_zero_net_no_network",
        (
            '        # J4 (c): Strong trait with zero network evidence => unexplained_no_network at k=1\n'
            '        if current_k >= 2 and not os_missing and not conn_missing:\n'
            '            final_verdict = "unexplained_threat"\n'
            '            final_tier = "critical"\n'
            '        else:\n'
            '            final_verdict = "unexplained_no_network"\n'
            '            final_tier = "investigate"'
        ),
        (
            '        # J4 (c): Strong trait with zero network evidence => unexplained_no_network at k=1\n'
            '        if current_k >= 2 and not os_missing and not conn_missing:\n'
            '            final_verdict = "unexplained_threat"\n'
            '            final_tier = "critical"\n'
            '        else:\n'
            '            final_verdict = "network_suspicious"\n'
            '            final_tier = "investigate"'
        ),
        "acceptance_v5/test_j_engine_hardening.py::test_j4_c_strong_trait_zero_network_unexplained_no_network",
    ),
    (
        "j5_all_row_filters_inclusive",
        (
            '    ctx_rows = [r for r in ctx_rows if min_bucket <= floor_to_tick_bucket(r["ts"], tick_interval_s) < max_bucket]\n'
            '    proc_rows = [r for r in proc_rows if min_bucket <= floor_to_tick_bucket(r["ts"], tick_interval_s) < max_bucket]\n'
            '    conn_rows = [r for r in conn_rows if min_bucket <= floor_to_tick_bucket(r["ts"], tick_interval_s) < max_bucket]\n'
            '    os_rows = [r for r in os_rows if min_bucket <= floor_to_tick_bucket(r["ts"], tick_interval_s) < max_bucket]'
        ),
        (
            '    ctx_rows = [r for r in ctx_rows if min_bucket <= floor_to_tick_bucket(r["ts"], tick_interval_s) <= max_bucket]\n'
            '    proc_rows = [r for r in proc_rows if min_bucket <= floor_to_tick_bucket(r["ts"], tick_interval_s) <= max_bucket]\n'
            '    conn_rows = [r for r in conn_rows if min_bucket <= floor_to_tick_bucket(r["ts"], tick_interval_s) <= max_bucket]\n'
            '    os_rows = [r for r in os_rows if min_bucket <= floor_to_tick_bucket(r["ts"], tick_interval_s) <= max_bucket]'
        ),
        "acceptance_v5/test_j_engine_hardening.py::test_j5_half_open_window_boundary_tick_belongs_to_one_window",
    ),
    (
        "j5_proc_rows_inclusive",
        '    proc_rows = [r for r in proc_rows if min_bucket <= floor_to_tick_bucket(r["ts"], tick_interval_s) < max_bucket]',
        '    proc_rows = [r for r in proc_rows if min_bucket <= floor_to_tick_bucket(r["ts"], tick_interval_s) <= max_bucket]',
        "acceptance_v5/test_j_engine_hardening.py::test_j5_proc_rows_boundary_excluded_from_prior_window",
    ),
    (
        "j6_retention_days_30",
        '    cutoff = (now - timedelta(days=14)).strftime("%Y-%m-%dT%H:%M:%SZ")',
        '    cutoff = (now - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")',
        "acceptance_v5/test_j_engine_hardening.py::test_j6_retention_purge_20_day_old_row_deleted",
    ),
    (
        "j6_retention_days_7",
        '    cutoff = (now - timedelta(days=14)).strftime("%Y-%m-%dT%H:%M:%SZ")',
        '    cutoff = (now - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")',
        "acceptance_v5/test_j_engine_hardening.py::test_j6_retention_purge_10_day_old_row_survives",
    ),
]


def precheck_mutations(
    mutations: List[Tuple[str, str, str, str]] | None = None
) -> dict[str, str]:
    """
    Prechecks all entries before running any.
    Returns a dict mapping mutation_name -> error_description.
    Does not abort.
    """
    if mutations is None:
        mutations = MUTATIONS

    errors: dict[str, str] = {}
    for name, exact_old, exact_new, test_id in mutations:
        if exact_old == exact_new:
            errors[name] = f"[{name}] exact_new is identical to exact_old"
            continue

        target_file = None
        for candidate in (TRIAGE_FILE, CATALOG_FILE, SERVER_FILE):
            if candidate.exists() and exact_old in candidate.read_text(encoding="utf-8"):
                target_file = candidate
                break

        if target_file is None:
            errors[name] = f"[{name}] exact_old_string not found in triage.py, catalog.py, or server.py"
            continue

        content = target_file.read_text(encoding="utf-8")
        occurrences = content.count(exact_old)
        if occurrences != 1:
            errors[name] = f"[{name}] exact_old_string must appear exactly once in {target_file.name}, found {occurrences}"
            continue

    return errors


def run_mutation_check(
    mutations: List[Tuple[str, str, str, str]] | None = None,
    log_dir: Path | None = None
) -> None:
    if mutations is None:
        mutations = MUTATIONS
    if log_dir is None:
        log_dir = LOG_DIR

    log_dir.mkdir(parents=True, exist_ok=True)

    # Pre-check working tree clean
    pre_diff = subprocess.run(["git", "diff", "--quiet"], cwd=str(REPO_ROOT))
    if pre_diff.returncode != 0:
        print("Warning: git working tree has unstaged changes before mutation check.")

    print(f"Starting mutation check across {len(mutations)} targets...")

    # L1: Harness prechecks all entries before running any
    precheck_errors = precheck_mutations(mutations)

    for idx, (name, exact_old, exact_new, test_id) in enumerate(mutations, start=1):
        # L1: Continue past a bad entry as ERROR instead of aborting
        if name in precheck_errors:
            err_msg = precheck_errors[name]
            log_file = log_dir / f"{name}.txt"
            log_output = f"Mutation: {name}\nStatus: ERROR\nError Detail: {err_msg}\n"
            log_file.write_text(log_output, encoding="utf-8")
            print(f"[{idx}/{len(mutations)}] {name}: ERROR ({err_msg}) -> continuing past bad entry")
            continue

        target_file = None
        for candidate in (TRIAGE_FILE, CATALOG_FILE, SERVER_FILE):
            if candidate.exists() and exact_old in candidate.read_text(encoding="utf-8"):
                target_file = candidate
                break

        if target_file is None:
            # Fallback guard
            print(f"[{idx}/{len(mutations)}] {name}: ERROR (target file not found) -> continuing past bad entry")
            continue

        content = target_file.read_text(encoding="utf-8")
        mutated_content = content.replace(exact_old, exact_new)
        target_file.write_text(mutated_content, encoding="utf-8")

        try:
            cmd = [sys.executable, "-m", "pytest", test_id, "-rA"]
            res = subprocess.run(cmd, cwd=str(REPO_ROOT), capture_output=True, text=True)

            log_file = log_dir / f"{name}.txt"
            log_output = f"Command: {' '.join(cmd)}\nExit Code: {res.returncode}\n\nSTDOUT:\n{res.stdout}\n\nSTDERR:\n{res.stderr}"
            log_file.write_text(log_output, encoding="utf-8")

            killed = (res.returncode != 0)
            status = "KILLED (failed as expected)" if killed else "SURVIVED (unexpected pass)"
            print(f"[{idx}/{len(mutations)}] {name}: {status} (code {res.returncode}) -> {log_file.name}")
        finally:
            # Restore target file
            checkout_res = subprocess.run(
                ["git", "checkout", "--", str(target_file)],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True
            )
            if checkout_res.returncode != 0:
                raise RuntimeError(f"Failed to restore {target_file}: {checkout_res.stderr}")

            # Assert git diff --quiet on target_file
            diff_res = subprocess.run(
                ["git", "diff", "--quiet", str(target_file)],
                cwd=str(REPO_ROOT)
            )
            assert diff_res.returncode == 0, f"git diff --quiet failed after restoring {name}"

    print(f"Completed mutation check: all {len(mutations)} mutations processed and working tree restored clean.")


if __name__ == "__main__":
    run_mutation_check()
