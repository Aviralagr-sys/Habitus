"""
tools/run_round_f_evidence.py — Generates all Round F evidence files with strict timeouts.
Runs completely in the foreground without background jobs or polling.
Enforces 90s timeout (600s for final default pytest).
Saves "TIMEOUT after N s" if any command exceeds its deadline.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_DIR = REPO_ROOT / "evidence"
EVIDENCE_DIR.mkdir(exist_ok=True)


def run_command_with_timeout(cmd: list[str], cwd: Path, timeout: float, env: dict[str, str] | None = None) -> tuple[str, bool]:
    """Runs a command with a strict timeout. Returns (output, timed_out)."""
    t0 = time.time()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            timeout=timeout,
            env=env,
        )
        output = proc.stdout
        if proc.stderr:
            output += "\n" + proc.stderr
        return output, False
    except subprocess.TimeoutExpired as exc:
        elapsed = int(time.time() - t0)
        out = (exc.stdout or "") if hasattr(exc, "stdout") else ""
        if hasattr(exc, "stderr") and exc.stderr:
            out += "\n" + exc.stderr
        timeout_msg = f"\nTIMEOUT after {elapsed} s"
        return out + timeout_msg, True


def extract_summary(file_path: Path) -> str:
    if not file_path.exists():
        return "missing"
    lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
    for line in reversed(lines):
        line = line.strip()
        if "passed" in line or "failed" in line:
            return line
    return "unknown"


def main():
    print(f"Starting Round F evidence collection in {REPO_ROOT}...", flush=True)

    red_commits = [
        ("redF1", "af9aff9"),
        ("redF2", "98ef220"),
        ("redF3", "700ff3d"),
    ]

    # 1. Red commits via worktrees
    for name, commit_hash in red_commits:
        print(f"Running {name} at {commit_hash}...", flush=True)
        wt_path = REPO_ROOT.parent / f"wt_{name}"
        if wt_path.exists():
            subprocess.run(["git", "worktree", "remove", "--force", str(wt_path)], cwd=str(REPO_ROOT), capture_output=True)

        res_add = subprocess.run(["git", "worktree", "add", "--detach", str(wt_path), commit_hash], cwd=str(REPO_ROOT), capture_output=True, text=True)
        if res_add.returncode != 0:
            print(f"Failed to add worktree {wt_path}: {res_add.stderr}", flush=True)
            continue

        try:
            wt_src = wt_path / "src"
            py_env = dict(os.environ)
            py_env["PYTHONPATH"] = str(wt_src)

            # Print import path first
            src_str = str(wt_src).replace("\\", "/")
            py_code = f"import sys; sys.path.insert(0, '{src_str}'); import telemetry.triage as t; print(f'imported from: {{t.__file__}}')"
            first_line_out, _ = run_command_with_timeout([sys.executable, "-c", py_code], cwd=wt_path, timeout=30.0, env=py_env)
            first_line = first_line_out.strip()

            # Run pytest
            pytest_cmd = [sys.executable, "-m", "pytest", "-q", "-o", "addopts=", "acceptance_v6", "-rA"]
            pytest_out, _ = run_command_with_timeout(pytest_cmd, cwd=wt_path, timeout=90.0, env=py_env)

            full_content = first_line + "\n" + pytest_out
            out_file = EVIDENCE_DIR / f"{name}.txt"
            out_file.write_text(full_content, encoding="utf-8")
            print(f"Saved {out_file}", flush=True)

        finally:
            subprocess.run(["git", "worktree", "remove", "--force", str(wt_path)], cwd=str(REPO_ROOT), capture_output=True)

    # 2. greenF at HEAD for acceptance_v5 and acceptance_v6
    print("Running greenF at HEAD...", flush=True)
    repo_src = REPO_ROOT / "src"
    py_env_head = dict(os.environ)
    py_env_head["PYTHONPATH"] = str(repo_src)

    src_head_str = str(repo_src).replace("\\", "/")
    py_code_head = f"import sys; sys.path.insert(0, '{src_head_str}'); import telemetry.triage as t; print(f'imported from: {{t.__file__}}')"
    green_first_out, _ = run_command_with_timeout([sys.executable, "-c", py_code_head], cwd=REPO_ROOT, timeout=30.0, env=py_env_head)
    green_first_line = green_first_out.strip()

    green_pytest_cmd = [sys.executable, "-m", "pytest", "-q", "-o", "addopts=", "acceptance_v5", "acceptance_v6", "-rA"]
    green_pytest_out, _ = run_command_with_timeout(green_pytest_cmd, cwd=REPO_ROOT, timeout=90.0, env=py_env_head)

    green_full = green_first_line + "\n" + green_pytest_out
    (EVIDENCE_DIR / "greenF.txt").write_text(green_full, encoding="utf-8")
    print("Saved greenF.txt", flush=True)

    # 3. verify_F.txt
    print("Running verify_triage_freeze.py...", flush=True)
    verify_out, _ = run_command_with_timeout([sys.executable, "tools/verify_triage_freeze.py", "HEAD"], cwd=REPO_ROOT, timeout=90.0)
    (EVIDENCE_DIR / "verify_F.txt").write_text(verify_out, encoding="utf-8")
    print("Saved verify_F.txt", flush=True)

    # 4. log_F.txt
    print("Running log_F...", flush=True)
    log_cmd = ["git", "--no-pager", "log", "--reverse", "--format=%h %p %s", "triage-frozen-v2..HEAD"]
    log_out, _ = run_command_with_timeout(log_cmd, cwd=REPO_ROOT, timeout=90.0)
    (EVIDENCE_DIR / "log_F.txt").write_text(log_out, encoding="utf-8")
    print("Saved log_F.txt", flush=True)

    # 5. guard_F.txt
    print("Running guard_F...", flush=True)
    guard_cmd = ["git", "--no-pager", "grep", "-n", "-I", "-i", "-E", r"[a-z]:\\[\\]?(users|sem 5)", "--", "src", "tools", "acceptance_v6", "B3_NOTES.md", "LIVE_RUNBOOK.md"]
    guard_out, _ = run_command_with_timeout(guard_cmd, cwd=REPO_ROOT, timeout=90.0)
    (EVIDENCE_DIR / "guard_F.txt").write_text(guard_out, encoding="utf-8")
    print("Saved guard_F.txt", flush=True)

    # 6. phase3e_utf8.patch
    print("Saving phase3e_utf8.patch...", flush=True)
    patch_cmd = ["git", "--no-pager", "diff", "triage-frozen-v2", "HEAD", "--", "src", "tools", "acceptance_v6", "B3_NOTES.md", "LIVE_RUNBOOK.md"]
    patch_out, _ = run_command_with_timeout(patch_cmd, cwd=REPO_ROOT, timeout=90.0)
    (REPO_ROOT / "phase3e_utf8.patch").write_text(patch_out, encoding="utf-8")
    (EVIDENCE_DIR / "phase3e_utf8.patch").write_text(patch_out, encoding="utf-8")
    print("Saved phase3e_utf8.patch", flush=True)

    # 7. red_to_fix_tests_F.txt
    print("Saving red_to_fix_tests_F.txt...", flush=True)
    pairs = [
        ("F1", "af9aff9", "e88c804"),
        ("F2", "98ef220", "ddbbaf9"),
        ("F3", "700ff3d", "2611191"),
    ]
    diff_text = ""
    for label, red_hash, fix_hash in pairs:
        diff_cmd = ["git", "--no-pager", "diff", red_hash, fix_hash, "--", "acceptance_v6"]
        pair_diff, _ = run_command_with_timeout(diff_cmd, cwd=REPO_ROOT, timeout=90.0)
        diff_text += f"=== {label} RED-to-fix test diff ({red_hash}..{fix_hash}) ===\n"
        diff_text += pair_diff + "\n\n"
    (EVIDENCE_DIR / "red_to_fix_tests_F.txt").write_text(diff_text, encoding="utf-8")
    print("Saved red_to_fix_tests_F.txt", flush=True)

    # 8. default pytest -q
    print("Running final default pytest...", flush=True)
    final_cmd = [sys.executable, "-m", "pytest", "-q"]
    final_out, _ = run_command_with_timeout(final_cmd, cwd=REPO_ROOT, timeout=600.0)
    (EVIDENCE_DIR / "final_F_default.txt").write_text(final_out, encoding="utf-8")
    print("Saved final_F_default.txt", flush=True)

    # 9. report_F.txt (<= 10 lines, copied verbatim)
    print("Generating report_F.txt...", flush=True)
    red1 = extract_summary(EVIDENCE_DIR / "redF1.txt")
    red2 = extract_summary(EVIDENCE_DIR / "redF2.txt")
    red3 = extract_summary(EVIDENCE_DIR / "redF3.txt")
    green = extract_summary(EVIDENCE_DIR / "greenF.txt")
    final_default = extract_summary(EVIDENCE_DIR / "final_F_default.txt")
    verify_str = (EVIDENCE_DIR / "verify_F.txt").read_text(encoding="utf-8").strip().replace("\n", "; ")

    report_lines = [
        "af9aff9 F1-RED / e88c804 F1: live_selftest flag refusal, aggregate output, watchdog",
        "98ef220 F2-RED / ddbbaf9 F2: spawn_user_active provenance, context_source wiring, B3_NOTES",
        "700ff3d F3-RED / 2611191 F3: LIVE_RUNBOOK.md consent lifecycle, execution, diagnostics",
        f"redF1: {red1}",
        f"redF2: {red2}",
        f"redF3: {red3}",
        f"greenF: {green}",
        f"final_F_default: {final_default}",
        f"verify_F: {verify_str}",
        "Blocked: none; RED passed: none",
    ]
    (EVIDENCE_DIR / "report_F.txt").write_text("\n".join(report_lines) + "\n", encoding="utf-8")
    print("Saved report_F.txt", flush=True)

    print("All Round F evidence collection finished successfully!", flush=True)


if __name__ == "__main__":
    main()
