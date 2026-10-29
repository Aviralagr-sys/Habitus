"""Security page shows the honest coverage list; brand is Habitus. Run: python tests/e2e_security_coverage.py <base_url> <admin_key_file> [shot_dir]"""
import sys, time, requests
from playwright.sync_api import sync_playwright, expect
base, keyf = sys.argv[1], sys.argv[2]; shots = sys.argv[3] if len(sys.argv) > 3 else None
H = {"X-API-Key": open(keyf).read().strip(), "X-Requested-With": "chronos"}
inv = requests.post(base + "/api/admin/invites", headers=H, json={}).json()["invite"]
with sync_playwright() as pw:
    b = pw.chromium.launch(); p = b.new_context(viewport={"width": 1280, "height": 900}).new_page(); errs = []
    p.on("console", lambda m: errs.append(m.text) if m.type == "error" else None)
    p.goto(base + "/"); dlg = p.get_by_role("dialog"); expect(dlg.get_by_text("Sign in to Habitus")).to_be_visible()
    dlg.get_by_role("button", name="Create account").first.click()
    p.get_by_label("Invite code").fill(inv); p.get_by_label("Email").fill(f"cov{int(time.time())}@x.io"); p.get_by_label("Password").fill("correct-horse-9")
    dlg.get_by_label("I have read the privacy notice").check(); dlg.get_by_role("button", name="Create account").last.click()
    dlg.get_by_label("I have saved these codes").check(); dlg.get_by_role("button", name="Continue").click(); expect(dlg).to_be_hidden()
    assert "Habitus" in p.title(), p.title(); expect(p.get_by_role("button", name="Habitus")).to_be_visible(); print("ok brand Habitus in title and header")
    p.goto(base + "/#/security")
    box = p.get_by_label("What Habitus protects you from"); expect(box).to_be_visible()
    expect(box.get_by_text("threats detected")).to_be_visible(); box.locator("summary").click()
    expect(box.get_by_text("Ransomware").first).to_be_visible(); expect(box.get_by_text("Not covered").first).to_be_visible()
    expect(box.get_by_text("Antivirus real-time protection switched off")).to_be_visible(); print("ok coverage list shows detected and not-covered threats")
    if shots: box.screenshot(path=f"{shots}/coverage.png"); p.screenshot(path=f"{shots}/security.png")
    r = requests.get(base + "/api/security/coverage"); assert r.status_code in (401, 403), r.status_code; print("ok coverage endpoint needs sign-in")
    b.close()
print("console errors:", [e for e in errs if "401" not in e and "403" not in e][:3] or "none"); print("SECURITY COVERAGE E2E PASSED")
