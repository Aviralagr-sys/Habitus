"""
tools/sig_real_check.py — SignatureResolver verification on real host files.
Checks %WINDIR%/explorer.exe, a signed exe under Program Files, sys.executable,
a missing file, a copy of a signed exe in a temp dir with ';' and space in its name,
and verifies command-injection resilience.
Prints only labels, statuses, and whether an injection marker exists.
Exits cleanly on its own within 40 s without os._exit.
"""

from __future__ import annotations

import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "src"))

from telemetry.collectors_live import SignatureResolver


def find_program_files_exe() -> str:
    candidates = [
        Path("C:/Program Files/Windows Defender/MpCmdRun.exe"),
        Path("C:/Program Files/Windows NT/Accessories/wordpad.exe"),
        Path("C:/Program Files (x86)/Windows Defender/MpCmdRun.exe"),
    ]
    for c in candidates:
        if c.exists():
            return str(c)
    return ""


def main():
    resolver = SignatureResolver()

    windir = os.environ.get("WINDIR", "C:/Windows")
    explorer_path = str(Path(windir) / "explorer.exe")
    pf_exe = find_program_files_exe()
    python_path = sys.executable
    missing_path = str(Path(windir) / "non_existent_file_xyz_123.exe")

    with tempfile.TemporaryDirectory() as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        temp_signed_file = tmp_dir / "signed ; test copy.exe"
        try:
            shutil.copy2(explorer_path, temp_signed_file)
            temp_signed_path = str(temp_signed_file)
        except Exception:
            temp_signed_path = ""

        marker_file = tmp_dir / "injection_marker.txt"
        injection_path = str(tmp_dir / f"test.exe; New-Item -LiteralPath '{marker_file}' -ItemType File")

        # Request statuses asynchronously
        resolver.get_signature_status(explorer_path)
        if pf_exe:
            resolver.get_signature_status(pf_exe)
        resolver.get_signature_status(python_path)
        resolver.get_signature_status(missing_path)
        if temp_signed_path:
            resolver.get_signature_status(temp_signed_path)
        resolver.get_signature_status(injection_path)

        # Wait up to 25s for background workers to resolve
        deadline = time.time() + 25.0
        while time.time() < deadline:
            s_exp = resolver.get_signature_status(explorer_path)
            s_py = resolver.get_signature_status(python_path)
            s_temp = resolver.get_signature_status(temp_signed_path) if temp_signed_path else "ok"
            if s_exp != "unknown" and s_py != "unknown" and s_temp != "unknown":
                break
            time.sleep(0.5)

        # Fetch final resolved statuses
        res_explorer = resolver.get_signature_status(explorer_path)
        res_pf = resolver.get_signature_status(pf_exe) if pf_exe else "missing"
        res_python = resolver.get_signature_status(python_path)
        res_missing = resolver.get_signature_status(missing_path)
        res_temp = resolver.get_signature_status(temp_signed_path) if temp_signed_path else "unknown"

        # Check injection marker
        marker_exists = marker_file.exists()

        # Print ONLY labels and statuses, and injection marker status
        print(f"explorer: {res_explorer}", flush=True)
        print(f"program_files: {res_pf}", flush=True)
        print(f"python: {res_python}", flush=True)
        print(f"missing: {res_missing}", flush=True)
        print(f"temp_semicolon_space: {res_temp}", flush=True)
        print(f"injection_marker_exists: {marker_exists}", flush=True)

        resolver.shutdown(wait=False)


if __name__ == "__main__":
    main()
