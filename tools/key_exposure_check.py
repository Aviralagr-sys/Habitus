#!/usr/bin/env python3
"""
tools/key_exposure_check.py: where did a committed key go, and could it still be accepted?  Read-only; never prints a secret.

  python tools/key_exposure_check.py                      # this repository + this machine's usual key files
  python tools/key_exposure_check.py --live-file server_data/api_key.txt --live-file ~/.telemetry-agent/api_key.txt
  python tools/key_exposure_check.py --json out.json

1. Candidates are the secret-looking values the history scan finds outside test/fixture folders (same rules as tools/secret_scan.py).
2. "Live" values are what the key files on this machine contain right now (api_key*.txt, device_key*.txt, and any --live-file).
   They are compared with the candidates IN MEMORY. Nothing is sent anywhere and nothing is tried against a running server:
   a candidate that equals a live value is reported as "still current", which is the only thing that matters for rotation.
3. Every value (candidate or live) is searched for in the working tree (ignored files included) and in every commit of every ref.
Each value is shown only as a fingerprint (first 10 hex of its SHA-256) and a length. Paths and short commit ids are printed;
the value, and any prefix of it, are not.

Exit code: 2 = a key that is current today appears in the repository or its history (rotate now);
           1 = an old key exists in history or in a working file but is not current (rotate anything that still shares it, then decide on history);
           0 = nothing found.
Not covered: unreachable git objects (counted, not read), other machines and clones, backups outside the folder, a key someone pasted elsewhere.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Set

sys.path.insert(0, str(Path(__file__).resolve().parent))
import secret_scan as ss  # noqa: E402

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".pytest_cache"}
KEY_FILE_GLOBS = ("api_key*.txt", "device_key*.txt")
MAX_FILE = 2_000_000


def fp(v: str) -> str:
    return hashlib.sha256(v.encode("utf-8")).hexdigest()[:10]


def git_lines(root: Path, args: List[str]) -> Iterator[str]:
    p = subprocess.Popen(["git", *args], cwd=root, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace")
    assert p.stdout is not None
    yield from p.stdout
    p.wait()


def walk(root: Path) -> Iterator[Path]:
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        for f in fn:
            yield Path(dp) / f


def history(root: Path) -> Iterator[tuple]:
    """(commit, path, sign, line) for every added or removed line in every ref."""
    commit, path = "", ""
    for raw in git_lines(root, ["log", "--all", "--no-color", "--no-ext-diff", "-p", "-U0", "--format=@@COMMIT %h"]):
        line = raw.rstrip("\n")
        if line.startswith("@@COMMIT "):
            commit, path = line[9:], ""
        elif line.startswith("+++ b/"):
            path = line[6:]
        elif line.startswith("--- a/"):
            path = line[6:]                                    # a deleted file has no "+++ b/" line, so this one names it
        elif line and line[0] in "+-" and not line.startswith(("+++", "---")) and path and not path.endswith(ss.SKIP_SUFFIX):
            yield commit, path, line[0], line[1:]


def candidates(root: Path) -> Set[str]:
    """Full values of secret-looking strings in non-fixture files of any commit. In memory only."""
    out: Set[str] = set()
    for _commit, path, sign, text in history(root):
        if sign != "+" or any(p in path for p in ss.FIXTURE_PARTS) or any(p in path for p in ss.SKIP_PARTS):
            continue
        r = ss.find_secret(text)
        if r and r[0] != "forbidden_file_name":
            out.add(r[1])
    return out


def live_values(root: Path, extra: List[Path]) -> Dict[str, List[str]]:
    """value -> [file it is the current content of]."""
    files: List[Path] = list(extra)
    home_agent = Path(os.environ.get("TELEMETRY_AGENT_DIR", Path.home() / ".telemetry-agent"))
    for base in (root, home_agent):
        if base.exists():
            for g in KEY_FILE_GLOBS:
                files += [f for f in base.rglob(g) if not (set(f.parts) & SKIP_DIRS)]
    out: Dict[str, List[str]] = {}
    for f in files:
        try:
            first = f.read_text(encoding="utf-8", errors="ignore").strip().splitlines()[0].strip()
        except (OSError, IndexError):
            continue
        if len(first) >= 16 and " " not in first:
            out.setdefault(first, []).append(_rel(f, root))
    return out


def _rel(p: Path, root: Path) -> str:
    try:
        return p.resolve().relative_to(root).as_posix()
    except ValueError:
        return "<outside repo>/" + p.name


def check(root: Path, extra_live: List[Path], with_history: bool = True) -> Dict[str, object]:
    root = root.resolve()
    cands = candidates(root) if with_history else set()
    live = live_values(root, extra_live)
    values = cands | set(live)
    info: Dict[str, Dict[str, object]] = {
        fp(v): {"fingerprint": fp(v), "length": len(v), "candidate_in_history": v in cands, "current_in": sorted(set(live.get(v, []))),
                "tree_files": [], "history": {}} for v in values}
    by_fp = {fp(v): v for v in values}
    enc = {f: v.encode("utf-8") for f, v in by_fp.items()}
    live_files = {p for ps in live.values() for p in ps}
    for f in walk(root):
        try:
            if f.stat().st_size > MAX_FILE:
                continue
            data = f.read_bytes()
        except OSError:
            continue
        for k, b in enc.items():
            if b in data:
                rel = _rel(f, root)
                if rel not in live_files:                       # the key file itself is where a live key belongs
                    info[k]["tree_files"].append(rel)  # type: ignore[union-attr]
    if with_history:
        for commit, path, sign, text in history(root):
            for k, v in by_fp.items():
                if v in text:
                    h = info[k]["history"].setdefault(commit, {"file": path, "added": False, "removed": False})  # type: ignore[union-attr,attr-defined]
                    h["added" if sign == "+" else "removed"] = True
    unreachable = sum(1 for _ in git_lines(root, ["fsck", "--unreachable", "--no-reflogs", "--no-progress"])) if with_history else 0
    findings = sorted(info.values(), key=lambda d: (not d["current_in"], str(d["fingerprint"])))
    current_exposed = any(d["current_in"] and (d["history"] or d["tree_files"]) for d in findings)
    old_present = any(not d["current_in"] and (d["history"] or d["tree_files"]) for d in findings)
    return {"findings": findings, "unreachable_objects": unreachable, "current_exposed": current_exposed, "old_key_present": old_present}


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Find where a committed key lives and whether it is still current (read-only, never prints a secret).")
    ap.add_argument("--root", default=".")
    ap.add_argument("--live-file", action="append", default=[], type=Path, help="a key file whose current content counts as live (repeatable)")
    ap.add_argument("--no-history", action="store_true")
    ap.add_argument("--json")
    a = ap.parse_args(argv)
    res = check(Path(a.root), a.live_file, not a.no_history)
    for d in res["findings"]:  # type: ignore[union-attr]
        exposed = bool(d["history"] or d["tree_files"])
        state = ("CURRENT KEY IS EXPOSED" if exposed else "current key, found nowhere else") if d["current_in"] else "not current"
        print(f"key fp={d['fingerprint']} len={d['length']}  {state}" + (f" (is the content of: {', '.join(d['current_in'])})" if d["current_in"] else ""))
        if d["tree_files"]:
            print("   in working files: " + ", ".join(sorted(d["tree_files"])))
        for c, h in d["history"].items():
            print(f"   commit {c}: {h['file']} ({'added' if h['added'] else ''}{' and ' if h['added'] and h['removed'] else ''}{'removed' if h['removed'] else ''})")
    print(f"unreachable git objects (not read): {res['unreachable_objects']}")
    code = 2 if res["current_exposed"] else 1 if res["old_key_present"] else 0
    print("RESULT:", {2: "a CURRENT key is in the repository or its history: rotate now",
                      1: "an OLD key is in history or working files and is not current: see docs/PREDEPLOY_HARDENING.md",
                      0: "no committed key found"}[code])
    if a.json:
        Path(a.json).write_text(json.dumps(res, indent=1), encoding="utf-8")
    return code


if __name__ == "__main__":
    sys.exit(main())
