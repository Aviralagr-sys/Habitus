#!/usr/bin/env python3
"""
tools/secret_scan.py: look for committed secrets in the working tree and in the whole git history. Standard library only; read-only.

  python tools/secret_scan.py                 # tree + history of the repository in the current directory
  python tools/secret_scan.py --no-history    # tree only (fast)
  python tools/secret_scan.py --json out.json

It never prints a full secret: a hit shows the rule, commit, file, line number and the first four characters. Hits inside tests and
acceptance folders are reported separately as "fixture" because those files are full of made-up keys on purpose; a real key pasted
into a test would still show up there, so read that list once too. Exit code 1 when a non-fixture hit exists.

This is a pattern scan, not a proof: a secret that looks like ordinary text will not be found, and a hit can be a false positive.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

RULES: List[Tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("stripe_key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("project_device_key", re.compile(r"\bcop_dev_[A-Za-z0-9_\-]{20,}\b")),
    ("project_peer_key", re.compile(r"\bpeer_[A-Za-z0-9_\-]{24,}\b")),
    ("url_with_password", re.compile(r"\b[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^/\s:@]{6,}@[^/\s]+")),
    ("assigned_secret", re.compile(r"""(?i)\b(?:api[_-]?key|secret|token|passwd|password|smtp_pass\w*|admin_key)\b["']?\s*[:=]\s*["']([^"'\s]{16,})["']""")),
]
PLACEHOLDER = re.compile(r"(?i)(change.?me|example|placeholder|your[_-]|<[^>]+>|xxxx|\*\*\*|dummy|sample|test|fake|unit|secret-key|not-a-real|\$\{|\{\{|os\.environ|getenv|process\.env|default)")
SKIP_SUFFIX = (".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".ttf", ".pdf", ".zip", ".gz", ".db", ".sqlite", ".lock", ".map", ".svg", ".exe")
SKIP_PARTS = ("node_modules/", "frontend/dist/", "package-lock.json", "static/vendor/", "__pycache__/")
FIXTURE_PARTS = ("tests/", "acceptance", "evidence/", "docs/", "scratch/")
FORBIDDEN_NAMES = re.compile(r"(^|/)(api_key\.txt|\.env(\..+)?|id_rsa|id_ed25519|.*\.pem|.*\.pfx|.*\.p12|.*\.key|accounts\.db|peers\.db|telemetry(_context)?\.db|smtp\.json|credentials\.json)$")
ALLOWED_NAMES = re.compile(r"(\.env\.example|\.env\.sample|example\.key)$")


def run(args: List[str], cwd: Path) -> Iterator[str]:
    p = subprocess.Popen(args, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8", errors="replace")
    assert p.stdout is not None
    yield from p.stdout
    p.wait()


def redact(s: str) -> str:
    """A fingerprint and a length, never any part of the value (the same fingerprint tools/key_exposure_check.py prints)."""
    s = s.strip()
    return f"fp={hashlib.sha256(s.encode('utf-8')).hexdigest()[:10]} ({len(s)} chars)"


def scan_line(line: str) -> Optional[Tuple[str, str]]:
    r = find_secret(line)
    return (r[0], redact(r[1])) if r else None


def find_secret(line: str) -> Optional[Tuple[str, str]]:
    """(rule, FULL value). Only for callers that must compare a value in memory (tools/key_exposure_check.py); never print it."""
    if len(line) > 4000:
        return None
    for name, rx in RULES:
        m = rx.search(line)
        if not m:
            continue
        value = m.group(1) if m.groups() else m.group(0)
        if name in ("assigned_secret", "url_with_password") and PLACEHOLDER.search(value if name == "assigned_secret" else m.group(0)):
            continue
        if name == "assigned_secret" and (re.fullmatch(r"[a-z_]+", value) or "/" in value[:3] or value.count(".") >= 2 and value.islower()):
            continue                                                # a word or a dotted name, not a random-looking value
        return name, value
    return None


def scan_tree(root: Path) -> List[Dict[str, object]]:
    hits = []
    files = [f for f in run(["git", "ls-files"], root)]
    for rel in (f.strip() for f in files):
        if not rel or rel.endswith(SKIP_SUFFIX) or any(p in rel for p in SKIP_PARTS):
            continue
        if FORBIDDEN_NAMES.search(rel) and not ALLOWED_NAMES.search(rel):
            hits.append({"where": "tree", "commit": "", "file": rel, "line": 0, "rule": "forbidden_file_name", "sample": rel})
        try:
            text = (root / rel).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            r = scan_line(line)
            if r:
                hits.append({"where": "tree", "commit": "", "file": rel, "line": i, "rule": r[0], "sample": r[1]})
    return hits


def scan_local(root: Path) -> List[Dict[str, object]]:
    """Files git does not track (untracked and ignored): where a pasted key survives without ever being committed. Contents only."""
    hits = []
    names = [f.strip() for f in run(["git", "ls-files", "-o"], root)] + [f.strip() for f in run(["git", "ls-files", "-o", "-i", "--exclude-standard"], root)]
    for rel in dict.fromkeys(n for n in names if n):
        if rel.endswith(SKIP_SUFFIX) or any(p in rel for p in SKIP_PARTS) or "node_modules" in rel:
            continue
        try:
            if (root / rel).stat().st_size > 2_000_000:
                continue
            text = (root / rel).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            r = scan_line(line)
            if r:
                hits.append({"where": "local", "commit": "", "file": rel, "line": i, "rule": r[0], "sample": r[1]})
    return hits


def scan_history(root: Path, limit: Optional[int]) -> Tuple[List[Dict[str, object]], int]:
    hits, commits = [], 0
    commit, path, line_no = "", "", 0
    seen_names = set()
    args = ["git", "log", "--all", "--no-color", "--no-ext-diff", "--diff-filter=AM", "-p", "-U0", "--format=@@COMMIT %h"]
    if limit:
        args += [f"-n{limit}"]
    for raw in run(args, root):
        line = raw.rstrip("\n")
        if line.startswith("@@COMMIT "):
            commit, commits, path = line[9:], commits + 1, ""
            continue
        if line.startswith("+++ b/"):
            path = line[6:]
            if FORBIDDEN_NAMES.search(path) and not ALLOWED_NAMES.search(path) and (commit, path) not in seen_names:
                seen_names.add((commit, path))
                hits.append({"where": "history", "commit": commit, "file": path, "line": 0, "rule": "forbidden_file_name", "sample": path})
            continue
        if line.startswith("@@ "):
            m = re.search(r"\+(\d+)", line)
            line_no = int(m.group(1)) - 1 if m else 0
            continue
        if not line.startswith("+") or line.startswith("+++"):
            continue
        line_no += 1
        if not path or path.endswith(SKIP_SUFFIX) or any(p in path for p in SKIP_PARTS):
            continue
        r = scan_line(line[1:])
        if r:
            hits.append({"where": "history", "commit": commit, "file": path, "line": line_no, "rule": r[0], "sample": r[1]})
    return hits, commits


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Scan the working tree and git history for committed secrets (read-only).")
    ap.add_argument("--root", default=".")
    ap.add_argument("--no-history", action="store_true")
    ap.add_argument("--limit", type=int, default=0, help="only the newest N commits")
    ap.add_argument("--json", help="write the full result here")
    ap.add_argument("--local", action="store_true", help="also read untracked and git-ignored files (report only; a key file inside an ignored data folder is normal)")
    a = ap.parse_args(argv)
    root = Path(a.root).resolve()
    hits = scan_tree(root)
    local = scan_local(root) if a.local else []
    commits = 0
    if not a.no_history:
        h, commits = scan_history(root, a.limit or None)
        hits += h
    for h in hits:
        h["class"] = "fixture" if any(p in str(h["file"]) for p in FIXTURE_PARTS) else "REVIEW"
    # one finding per (rule, file, sample): the same value in many commits is one thing to rotate, not many
    uniq: Dict[Tuple[str, str, str], Dict[str, object]] = {}
    for h in hits:
        k = (str(h["rule"]), str(h["file"]), str(h["sample"]))
        uniq.setdefault(k, {**h, "occurrences": 0})["occurrences"] += 1  # type: ignore[operator]
    out = sorted(uniq.values(), key=lambda h: (h["class"] != "REVIEW", str(h["file"])))
    review = [h for h in out if h["class"] == "REVIEW"]
    print(f"scanned: {len(list(run(['git', 'ls-files'], root)))} tracked files, {commits} commits in history")
    print(f"findings: {len(review)} to review, {len(out) - len(review)} in test/fixture/doc files")
    for h in review:
        print(f"  REVIEW {h['rule']:<20} {h['file']}:{h['line']} commit={h['commit'] or 'tree'} sample={h['sample']} x{h['occurrences']}")
    print("by rule (fixtures):", dict(Counter(str(h["rule"]) for h in out if h["class"] == "fixture")))
    if a.local:
        seen = {(h["rule"], h["file"], h["sample"]) for h in local}
        print(f"local files (untracked or ignored, report only): {len(seen)} finding(s)")
        for rule, f, sample in sorted(seen, key=str):
            print(f"  LOCAL  {rule:<20} {f} sample={sample}")
        for h in local:
            h["class"] = "LOCAL"
        out += local
    if a.json:
        Path(a.json).write_text(json.dumps({"commits": commits, "findings": out}, indent=1), encoding="utf-8")
    return 1 if review else 0


if __name__ == "__main__":
    sys.exit(main())
