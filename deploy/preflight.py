"""Run before deploying: python deploy/preflight.py  (exit 1 = not ready)"""
import json, os, pathlib, re, sys
from urllib.parse import urlparse
bad = []
env = pathlib.Path("deploy/.env")
vals = {}
if not env.exists(): bad.append("deploy/.env missing (copy deploy/.env.example)")
else:
    t = env.read_text()
    for k in ("DOMAIN", "TELEMETRY_PUBLIC_URL"):
        m = re.search(rf"^{k}=(.*)$", t, re.M)
        vals[k] = m.group(1).strip() if m else ""
        if not vals[k] or "example" in vals[k]: bad.append(f"{k} not set in deploy/.env")
# vercel.json only matters when the dashboard lives on another host than the backend (DEPLOY_VERCEL.md); with one host (DEPLOY.md, path A) it is unused.
if urlparse(vals.get("TELEMETRY_PUBLIC_URL", "")).hostname != vals.get("DOMAIN"):
    v = json.load(open("vercel.json"))["rewrites"][0]["destination"]
    if "YOUR-BACKEND-HOST" in v: bad.append("vercel.json still has YOUR-BACKEND-HOST (run deploy/set_backend.py)")
for f in ("deploy/Dockerfile", "deploy/docker-compose.yml", "frontend/package-lock.json"):
    if not pathlib.Path(f).exists(): bad.append(f"{f} missing")
print("\n".join("NOT READY: " + b for b in bad) or "preflight ok")
sys.exit(1 if bad else 0)
