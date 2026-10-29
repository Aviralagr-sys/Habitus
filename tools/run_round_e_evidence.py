"""
tools/run_round_e_evidence.py — Generates all Round E evidence files with strict timeouts.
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


def main():
    print(f"Starting Round E evidence collection in {REPO_ROOT}...", flush=True)

    red_commits = [
        ("redE1", "d97f538"),
        ("redE2", "3da60e0"),
        ("redE3", "0d8b5da"),
        ("redE4", "537076f"),
        ("redE5", "c241a56"),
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

    # 2. greenE at HEAD for acceptance_v5 and acceptance_v6
    print("Running greenE at HEAD...", flush=True)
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
    (EVIDENCE_DIR / "greenE.txt").write_text(green_full, encoding="utf-8")
    print("Saved greenE.txt", flush=True)

    # 3. verify_E.txt
    print("Running verify_triage_freeze.py...", flush=True)
    verify_out, _ = run_command_with_timeout([sys.executable, "tools/verify_triage_freeze.py", "HEAD"], cwd=REPO_ROOT, timeout=90.0)
    (EVIDENCE_DIR / "verify_E.txt").write_text(verify_out, encoding="utf-8")
    print("Saved verify_E.txt", flush=True)

    # 4. log_E.txt
    print("Running log_E...", flush=True)
    log_cmd = ["git", "--no-pager", "log", "--reverse", "--format=%h %p %s", "28f0fb9..HEAD"]
    log_out, _ = run_command_with_timeout(log_cmd, cwd=REPO_ROOT, timeout=90.0)
    (EVIDENCE_DIR / "log_E.txt").write_text(log_out, encoding="utf-8")
    print("Saved log_E.txt", flush=True)

    # 5. guard_E.txt
    print("Running guard_E...", flush=True)
    guard_cmd = ["git", "--no-pager", "grep", "-n", "-I", "-i", "-E", r"[a-z]:\\[\\]?(users|sem 5)", "--", "src", "tools", "acceptance_v6", "B3_NOTES.md", "AMENDMENTS.md"]
    guard_out, _ = run_command_with_timeout(guard_cmd, cwd=REPO_ROOT, timeout=90.0)
    (EVIDENCE_DIR / "guard_E.txt").write_text(guard_out, encoding="utf-8")
    print("Saved guard_E.txt", flush=True)

    # 6. phase3d_utf8.patch
    print("Saving phase3d_utf8.patch...", flush=True)
    patch_cmd = ["git", "--no-pager", "diff", "c7bb654", "HEAD", "--", "src", "tools", "acceptance_v6", "B3_NOTES.md"]
    patch_out, _ = run_command_with_timeout(patch_cmd, cwd=REPO_ROOT, timeout=90.0)
    (REPO_ROOT / "phase3d_utf8.patch").write_text(patch_out, encoding="utf-8")
    (EVIDENCE_DIR / "phase3d_utf8.patch").write_text(patch_out, encoding="utf-8")
    print("Saved phase3d_utf8.patch", flush=True)

    # 7. red_to_fix_tests_E.txt
    print("Saving red_to_fix_tests_E.txt...", flush=True)
    pairs = [
        ("E1", "d97f538", "5bbca26"),
        ("E2", "3da60e0", "6ede428"),
        ("E3", "0d8b5da", "04b42e1"),
        ("E4", "537076f", "9269e91"),
        ("E5", "c241a56", "9ab6d89"),
    ]
    diff_text = ""
    for label, red_hash, fix_hash in pairs:
        diff_cmd = ["git", "--no-pager", "diff", red_hash, fix_hash, "--", "acceptance_v6"]
        pair_diff, _ = run_command_with_timeout(diff_cmd, cwd=REPO_ROOT, timeout=90.0)
        diff_text += f"=== {label} RED-to-fix test diff ({red_hash}..{fix_hash}) ===\n"
        diff_text += pair_diff + "\n\n"
    (EVIDENCE_DIR / "red_to_fix_tests_E.txt").write_text(diff_text, encoding="utf-8")
    print("Saved red_to_fix_tests_E.txt", flush=True)

    # 8. default pytest -q
    print("Running final default pytest...", flush=True)
    final_cmd = [sys.executable, "-m", "pytest", "-q"]
    final_out, _ = run_command_with_timeout(final_cmd, cwd=REPO_ROOT, timeout=600.0)
    (EVIDENCE_DIR / "final_E_default.txt").write_text(final_out, encoding="utf-8")
    print("Saved final_E_default.txt", flush=True)

    print("All Round E evidence collection finished successfully!", flush=True)


if __name__ == "__main__":
    main()
