"""Backend outage then recovery: the UI must survive and a new alert must still ring after reconnect. Run: python tests/e2e_outage.py <base_url> <admin_key_file>"""
import sys, time, requests
from playwright.sync_api import sync_playwright, expect
base, keyf = sys.argv[1], sys.argv[2]
H = {"X-API-Key": open(keyf).read().strip(), "X-Requested-With": "chronos"}
inv = requests.post(base + "/api/admin/invites", headers=H, json={}).json()["invite"]
ADV = lambda i, lvl: {"id": i, "device_id": "d1", "metric": "cpu.percent_total", "level": lvl, "state": "open", "first_seen": "2026-10-27T00:00:00Z",
                      "last_seen": "2026-10-27T00:00:00Z", "value": 99, "cause": "app", "verdict": None, "count": 1, "title": "CPU is high"}
STUB = """window.__n=[];window.__beeps=0;
Object.defineProperty(window,'Notification',{value:class{constructor(t,o){window.__n.push([t,o&&o.body])};close(){}; static permission='granted'; static requestPermission(){return Promise.resolve('granted')}}});
window.AudioContext=class{constructor(){this.currentTime=0;this.destination={}};resume(){return Promise.resolve()};
 createGain(){return{gain:{setValueAtTime(){},exponentialRampToValueAtTime(){}},connect(){}}};
 createOscillator(){return{frequency:{},connect(){},start(){window.__beeps++},stop(){}}}}"""
calls = {"n": 0}
def adv(route):
    calls["n"] += 1
    if 2 < calls["n"] <= 4: return route.abort()  # backend unreachable for two polls
    route.fulfill(json=[ADV(1, "warn")] if calls["n"] <= 2 else [ADV(1, "warn"), ADV(2, "crit")])
with sync_playwright() as pw:
    b = pw.chromium.launch(); p = b.new_context().new_page(); p.add_init_script(STUB)
    p.route("**/api/advisories**", adv)
    p.goto(base + "/"); dlg = p.get_by_role("dialog"); dlg.get_by_role("button", name="Create account").first.click()
    p.get_by_label("Invite code").fill(inv); p.get_by_label("Email").fill(f"snd{int(time.time())}@x.io"); p.get_by_label("Password").fill("correct-horse-9")
    dlg.get_by_label("I have read the privacy notice").check(); dlg.get_by_role("button", name="Create account").last.click()
    dlg.get_by_label("I have saved these codes").check(); dlg.get_by_role("button", name="Continue").click(); expect(dlg).to_be_hidden()
    p.get_by_role("button", name="Alerts: sound off").click(); beeps0 = p.evaluate("window.__beeps")
    print("ok toggled on, test beep:", beeps0 > 0)
    for _ in range(120):
        if p.evaluate("window.__n.length"): break
        time.sleep(1)
    n = p.evaluate("window.__n"); print("popups:", n)
    assert len(n) == 1 and "Critical" in n[0][0], n  # only the NEW crit alert, not the existing warn
    assert p.evaluate("window.__beeps") >= beeps0 + 3  # urgent = three tones
    assert calls["n"] >= 5, calls  # polls kept going through the outage
    p.get_by_role("button", name="Alerts: sound on").click(); expect(p.get_by_role("button", name="Alerts: sound off")).to_be_visible()
    b.close()
print("OUTAGE RECOVERY E2E PASSED")
