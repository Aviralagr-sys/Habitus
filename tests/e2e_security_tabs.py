"""Every Security tab loads real data in a browser. Throwaway server only (it sets consent and sends one snapshot).
Run: python tests/e2e_security_tabs.py <base_url> <admin_key_file> [shot_dir]"""
import sys
from datetime import datetime, timedelta, timezone

import requests
from playwright.sync_api import expect, sync_playwright

base, keyf = sys.argv[1], sys.argv[2]
shots = sys.argv[3] if len(sys.argv) > 3 else None
H = {"X-API-Key": open(keyf).read().strip(), "X-Requested-With": "chronos"}
DEV = "e2e-laptop"
TABS = ["Overview", "Incidents", "Threat coverage", "Resource anomalies", "Processes", "Network", "Windows events", "Posture", "Ransomware", "Agent health", "Response", "Configuration"]
now = datetime.now(timezone.utc)
iso = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")  # noqa: E731

# a device the page can select, with some telemetry
samples = [{"ts": (now - timedelta(seconds=15 * i)).isoformat(), "interval_s": 15, "metrics": {"cpu.percent_total": 12.0, "mem.percent": 50.0}} for i in range(40)]
assert requests.post(base + "/api/ingest", headers=H, json={"device_id": DEV, "device": {}, "samples": samples}).status_code == 200
v = requests.get(base + "/api/security/privacy", headers=H).json()["version"]
assert requests.put(base + "/api/security/consent", headers=H, json={"device_id": DEV, "accepted": True, "version": v}).status_code == 200
FIRST = ("posture", "persistence", "listeners", "chains", "beacons", "defender_events", "failed_logons")
V2 = ("files", "posture2", "events", "net", "usb", "accounts")
burst = [dict(start=iso(now - timedelta(seconds=60 - 10 * i)), secs=10, created=20, modified=100, deleted=0, renamed=120, dirs=12,
              exts=[{"ext": "locked", "n": 120}], double_ext=120, note_like=2 if i == 2 else 0) for i in range(6)]
snap = {"posture": {"defender_realtime": False, "defender_sig_age_days": 1, "firewall": {"domain": True, "private": True, "public": True}, "rdp_enabled": False},
        "persistence": [], "listeners": [], "chains": [], "beacons": [], "defender_events": [], "failed_logons": 0,
        "coverage": {k: True for k in FIRST + V2}, "files": burst, "events": [], "agent": {"version": "t", "platform": "win32", "is_admin": False}, "device_id": DEV}
r = requests.post(base + "/api/security/ingest", headers=H, json=snap)
assert r.status_code == 200, (r.status_code, r.text[:200])

errs, bad = [], []
with sync_playwright() as pw:
    b = pw.chromium.launch()
    p = b.new_context(viewport={"width": 1280, "height": 900}).new_page()
    p.on("console", lambda m: errs.append(m.text) if m.type == "error" else None)
    p.goto(base + "/")
    dlg = p.get_by_role("dialog")
    dlg.get_by_role("button", name="Admin key").first.click()
    p.get_by_label("Server API key").fill(H["X-API-Key"])      # the key of this throwaway server
    dlg.get_by_role("button", name="Authorize session").click()
    expect(dlg).to_be_hidden()
    p.goto(base + "/#/security")
    for name in TABS:
        p.get_by_role("tab", name=name).first.click()
        p.wait_for_timeout(1200)
        text = p.locator("body" if name == "Overview" else "#sec-panel").inner_text()
        for marker in ("Could not load", "Permission denied", "This server is older", "Something went wrong"):
            if marker in text:
                bad.append((name, marker))
        if shots:
            p.screenshot(path=f"{shots}/sec_{name.lower().replace(' ', '_')}.png", full_page=True)
        print("ok" if not [x for x in bad if x[0] == name] else "FAIL", name, len(text), "chars")
    # the incident the burst opened is listed, and opens
    p.get_by_role("tab", name="Incidents").first.click()
    p.wait_for_timeout(1000)
    body = p.locator("#sec-panel").inner_text().lower()
    assert "incident" in body and ("file" in body or "ransom" in body), "the burst did not become an incident"
    b.close()
real = [e for e in errs if "favicon" not in e and "401" not in e and "403" not in e]
print("console errors:", real[:5] if real else "none")
assert not bad, bad
print("SECURITY TABS E2E PASSED")
