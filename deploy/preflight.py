"""Run before deploying: python deploy/preflight.py  (exit 1 = not ready)"""
import json, os, pathlib, re, sys
bad = []
v = json.load(open("vercel.json"))["rewrites"][0]["destination"]
if "YOUR-BACKEND-HOST" in v: bad.append("vercel.json still has YOUR-BACKEND-HOST (run deploy/set_backend.py)")
env = pathlib.Path("deploy/.env")
if not env.exists(): bad.append("deploy/.env missing (copy deploy/.env.example)")
else:
    t = env.read_text()
    for k in ("DOMAIN", "TELEMETRY_PUBLIC_URL"):
        m = re.search(rf"^{k}=(.*)$", t, re.M)
        if not m or not m.group(1).strip() or "example" in m.group(1): bad.append(f"{k} not set in deploy/.env")
for f in ("deploy/Dockerfile", "deploy/docker-compose.yml", "frontend/package-lock.json"):
    if not pathlib.Path(f).exists(): bad.append(f"{f} missing")
print("\n".join("NOT READY: " + b for b in bad) or "preflight ok")
sys.exit(1 if bad else 0)
