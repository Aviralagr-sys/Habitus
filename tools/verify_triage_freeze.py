"""Verify the triage freeze: hashes git blobs at REF against acceptance_v5/FROZEN_SHA256.txt."""
import hashlib, subprocess, sys
ref = sys.argv[1] if len(sys.argv) > 1 else "triage-frozen-v1"
def show(p): return subprocess.check_output(["git", "show", f"{ref}:{p}"])
ok = bad = 0
for line in show("acceptance_v5/FROZEN_SHA256.txt").decode("utf-8-sig").splitlines():
    if not line.strip(): continue
    h, p = line.split("  ", 1)
    p = p.strip()
    if p.startswith(".\\"): p = p[2:]
    p = p.replace("\\", "/")
    if hashlib.sha256(show(p)).hexdigest() == h.lower(): ok += 1
    else: bad += 1; print("MISMATCH", p)
print(f"ok={ok} mismatch={bad}")
sys.exit(1 if bad else 0)
