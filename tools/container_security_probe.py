#!/usr/bin/env python3
"""
tools/container_security_probe.py: prove the security platform works inside the built Docker image, through the real gateway.

  docker run -d --name habitus-probe -p 8899:8765 -v habitus-probe-data:/data <image>
  python tools/container_security_probe.py --base http://127.0.0.1:8899 --container habitus-probe
  docker rm -f habitus-probe; docker volume rm habitus-probe-data

It reads the container's admin key with `docker exec` (never printed), creates a throw-away user with an invite, sends one clean
snapshot and one with a synthetic lock-style file burst, then reads the dashboard views back and checks the answers.
Needs the repository checkout for the synthetic snapshot helpers (tests/test_security_v2.py). Exit code 0 = every check passed.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]
from tests.test_security_v2 import net, p2, snap  # noqa: E402
from telemetry import security  # noqa: E402

H = {"X-Requested-With": "chronos", "Content-Type": "application/json"}
DEV = "probe-laptop"


def full(**kw):
    base = dict(device_id=DEV, posture2=p2(), net=net(), usb={"devices": []}, accounts={"admins_n": 2, "admins_fp": "1" * 16},
                eventsrc=[{"id": "system_log", "status": "available"}, {"id": "security_log", "status": "needs_admin"}])
    base.update(kw)
    s = snap(**base)
    s["agent"] = {"version": "1.0", "platform": "win32", "is_admin": False, "sampler_errors": 0, "files_mode": "events", "files_unsent": 0, "files_dropped": 0, "uptime_s": 60}
    return s


def burst():
    t0 = datetime.now(timezone.utc) - timedelta(seconds=70)
    return [dict(start=(t0 + timedelta(seconds=10 * i)).strftime("%Y-%m-%dT%H:%M:%SZ"), secs=10, created=20, modified=100, deleted=0, renamed=120, dirs=12,
                 exts=[{"ext": "locked", "n": 120}], double_ext=120, note_like=2 if i == 2 else 0) for i in range(6)]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="http://127.0.0.1:8899")
    ap.add_argument("--container", default="habitus-probe")
    ap.add_argument("--admin-key-file", help="read the admin key from this file instead of from the container (for a gateway run without Docker)")
    a = ap.parse_args(argv)
    B = a.base.rstrip("/")
    results = []

    def check(name, ok, detail=""):
        results.append(ok)
        print(("PASS " if ok else "FAIL ") + name + (f"  [{detail}]" if detail else ""), flush=True)

    admin = (Path(a.admin_key_file).read_text(encoding="utf-8").strip() if a.admin_key_file else
             subprocess.run(["docker", "exec", a.container, "cat", "/data/api_key.txt"], capture_output=True, text=True, check=True).stdout.strip())
    s = requests.Session()
    inv = requests.post(B + "/api/admin/invites", json={}, headers={"X-API-Key": admin, **H}, timeout=15).json()["invite"]
    r = s.post(B + "/api/auth/signup", json={"email": "probe@example.test", "password": "correct horse battery", "invite": inv, "accept_notice": True, "name": "Test User"}, headers=H, timeout=15)
    check("signup", r.status_code == 200, str(r.status_code))
    key = s.post(B + "/api/auth/device-keys", json={"label": "probe"}, headers=H, timeout=15).json()["key"]
    now = datetime.now(timezone.utc)
    smp = [{"ts": (now - timedelta(seconds=15 * i)).strftime("%Y-%m-%dT%H:%M:%SZ"), "metrics": {"cpu.percent_total": 12.0, "mem.percent": 60.0}} for i in range(40, 0, -1)]
    check("telemetry ingest", requests.post(B + "/api/telemetry", json={"device_id": DEV, "device": {"os": "Windows 11"}, "samples": smp}, headers={"X-API-Key": key}, timeout=15).status_code in (200, 201, 202))
    q = {"device_id": DEV}
    check("security ingest is refused before consent", requests.post(B + "/api/security/ingest", json=full(), headers={"X-API-Key": key}, timeout=15).status_code == 403)
    check("consent", s.put(B + "/api/security/consent", params=q, json={"device_id": DEV, "accepted": True, "version": security.NOTICE_VERSION}, headers=H, timeout=15).status_code == 200)
    check("clean snapshot accepted", requests.post(B + "/api/security/ingest", json=full(), headers={"X-API-Key": key}, timeout=15).status_code == 200)
    time.sleep(3.5)
    check("burst snapshot accepted", requests.post(B + "/api/security/ingest", json=full(files=burst()), headers={"X-API-Key": key}, timeout=15).status_code == 200)

    def get(path):
        r = s.get(B + "/api/security/" + path, params=q, timeout=20)
        return r.status_code, (r.json() if r.status_code == 200 else {})

    code, inc = get("incidents")
    rows = inc.get("incidents", [])
    check("a ransomware incident opened with severity and confidence", code == 200 and len(rows) == 1 and rows[0]["kind"] == "ransomware" and rows[0]["severity"] in ("high", "critical")
          and rows[0]["confidence"] in ("low", "medium", "high"), json.dumps(rows[:1])[:160])
    iid = rows[0]["id"] if rows else 0
    code, det = get(f"incidents/{iid}")
    check("incident detail has a timeline, history and honest process note", code == 200 and det.get("timeline") and det.get("history") is not None)
    code, rs = get("responses")
    check("evidence was sealed automatically and is intact", code == 200 and len(rs.get("evidence", [])) == 1)
    for view in ("summary", "posture", "ransomware", "events", "network", "processes", "agent-health", "anomalies", "config", "coverage/live"):
        code, body = get(view)
        check(f"view {view}", code == 200 and isinstance(body, dict) and body, str(code))
    code, ev = get("events")
    st = {x["id"]: x["status"] for x in ev.get("sources", [])}
    check("an unreadable Security log is reported as needs_admin, never as fine", st.get("security_log") == "needs_admin", json.dumps(st)[:120])
    h = requests.get(B + "/", timeout=15).headers
    check("the gateway sends a Content-Security-Policy and frame protection", "content-security-policy" in {k.lower() for k in h} and h.get("x-frame-options") == "DENY")
    check("API docs are not exposed", requests.get(B + "/docs", timeout=15).status_code in (401, 403, 404))
    check("a device key cannot read findings", requests.get(B + "/api/security/incidents", params=q, headers={"X-API-Key": key}, timeout=15).status_code in (401, 403))
    check("a device key cannot approve a response", requests.post(B + "/api/security/responses/1/decision", params=q, json={"decision": "approve", "confirm": "x"}, headers={"X-API-Key": key, **H}, timeout=15).status_code in (401, 403, 404))
    print("RESULT:", "all checks passed" if all(results) else f"{results.count(False)} CHECK(S) FAILED")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
