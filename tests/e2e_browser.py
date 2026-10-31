"""Browser end-to-end check of the account screens. Run: python tests/e2e_browser.py <base_url> <admin_key_file> [shot_dir]"""
import re, sys, requests
from playwright.sync_api import sync_playwright, expect
base, keyf = sys.argv[1], sys.argv[2]
shots = sys.argv[3] if len(sys.argv) > 3 else None
admin = open(keyf).read().strip()
H = {"X-API-Key": admin, "X-Requested-With": "chronos"}
inv = [requests.post(base + "/api/admin/invites", headers=H, json={}).json()["invite"] for _ in range(2)]
import time; T = int(time.time())
PW = "correct-horse-9"
errs = []
def shot(p, n):
    if shots: p.screenshot(path=f"{shots}/{n}.png")
with sync_playwright() as pw:
    b = pw.chromium.launch(); ctx = b.new_context(viewport={"width": 1280, "height": 900}); p = ctx.new_page()
    p.on("console", lambda m: errs.append(m.text) if m.type == "error" else None)
    p.goto(base + "/"); dlg = p.get_by_role("dialog"); expect(dlg).to_be_visible(); shot(p, "1_signin")
    # wrong password
    p.get_by_label("Email").fill(f"e2e{T}@x.io"); p.get_by_label("Password").fill("nope-nope-1"); dlg.get_by_role("button", name="Sign in").last.click()
    expect(dlg.get_by_text(re.compile("wrong email or password", re.I))).to_be_visible(); print("ok wrong password message")
    # signup needs notice checkbox
    dlg.get_by_role("button", name="Create account").first.click()
    btn = dlg.get_by_role("button", name="Create account").last; expect(btn).to_be_disabled(); print("ok signup disabled until notice read")
    p.get_by_label("Name").fill("E2E Tester"); p.get_by_label("Phone number").fill("+91 98765 43210"); expect(p.get_by_label("Invite code")).to_have_attribute("placeholder", re.compile("optional")); p.get_by_label("Password").fill(PW); dlg.get_by_label("I have read the privacy notice").check(); shot(p, "2_signup")
    btn.click(); expect(dlg.get_by_text("Save your recovery codes")).to_be_visible()
    codes = dlg.locator("pre").inner_text().split(); assert len(codes) >= 5, codes; print("ok recovery codes shown:", len(codes)); shot(p, "3_codes")
    cont = dlg.get_by_role("button", name="Continue"); expect(cont).to_be_disabled(); dlg.get_by_label("I have saved these codes").check(); cont.click()
    expect(dlg).to_be_hidden(); print("ok signed in after codes")
    # account page
    p.get_by_role("button", name=re.compile("Authorized|Key")).first.click(); expect(p.get_by_role("heading", name="Your account", level=1)).to_be_visible(); shot(p, "4_account"); expect(p.get_by_label("Account")).to_contain_text("E2E Tester · +919876543210"); print("ok name and phone shown on the account page")
    p.get_by_text("Other ways: a key for running the agent yourself").click(); p.get_by_role("button", name="Create device key").click(); k = p.locator("pre").first; expect(k).to_contain_text("cop_dev_"); dk = k.inner_text().strip(); print("ok device key created")
    r = requests.get(base + "/api/devices", headers={"X-API-Key": dk}); assert r.status_code == 403, r.status_code; print("ok device key cannot read")
    # persists across reload, then sign out
    p.reload(); expect(p.get_by_role("button", name=re.compile("Authorized|Key")).first).to_be_visible(); expect(p.get_by_role("dialog")).to_have_count(0); print("ok session survives reload")
    p.get_by_role("button", name=re.compile("Authorized|Key")).first.click(); p.get_by_role("button", name="Sign out", exact=True).click(); expect(p.get_by_role("dialog")).to_be_visible(); print("ok sign out shows login")
    # sign in again, then recovery code reset
    p.get_by_label("Email").fill(f"e2e{T}@x.io"); p.get_by_label("Password").fill(PW); p.get_by_role("dialog").get_by_role("button", name="Sign in").last.click()
    expect(p.get_by_role("dialog")).to_be_hidden(); print("ok sign in again")
    p.get_by_role("button", name=re.compile("Authorized|Key")).first.click(); p.get_by_role("button", name="Sign out", exact=True).click()
    dlg = p.get_by_role("dialog"); dlg.get_by_role("button", name="Recovery code").first.click()
    p.get_by_label("Email").fill(f"e2e{T}@x.io"); p.get_by_label("Recovery code").fill(codes[0]); p.get_by_label("Password").fill("brand-new-pass-77")
    dlg.get_by_role("button", name="Reset password").click(); expect(dlg.get_by_text(re.compile("Password changed"))).to_be_visible(); shot(p, "5_recovered"); print("ok recovery code reset")
    p.get_by_label("Email").fill(f"e2e{T}@x.io"); p.get_by_label("Password").fill("brand-new-pass-77"); dlg.get_by_role("button", name="Sign in").last.click(); expect(dlg).to_be_hidden(); print("ok sign in with new password")
    # reused recovery code must fail
    p.get_by_role("button", name=re.compile("Authorized|Key")).first.click(); p.get_by_role("button", name="Sign out", exact=True).click(); dlg = p.get_by_role("dialog"); dlg.get_by_role("button", name="Recovery code").first.click()
    p.get_by_label("Email").fill(f"e2e{T}@x.io"); p.get_by_label("Recovery code").fill(codes[0]); p.get_by_label("Password").fill("another-pass-123"); dlg.get_by_role("button", name="Reset password").click()
    expect(dlg.get_by_text(re.compile("Password changed"))).to_have_count(0); print("ok used recovery code rejected")
    # admin key session sees invites panel
    dlg.get_by_role("button", name="Admin key").first.click(); p.get_by_label("Server API key").fill(admin); dlg.get_by_role("button", name="Authorize session").click(); expect(dlg).to_be_hidden()
    p.get_by_role("button", name=re.compile("Authorized|Key")).first.click(); expect(p.get_by_role("region", name="Administration")).to_be_visible(); shot(p, "6_admin"); print("ok admin panel visible")
    # mobile width: no horizontal scroll on the login dialog
    m = b.new_context(viewport={"width": 390, "height": 800}).new_page(); m.goto(base + "/"); expect(m.get_by_role("dialog")).to_be_visible()
    over = m.evaluate("document.documentElement.scrollWidth - window.innerWidth"); assert over <= 1, over; shot(m, "7_mobile"); print("ok mobile no horizontal scroll")
    b.close()
bad = [e for e in errs if "favicon" not in e and "401" not in e and "403" not in e]
print("console errors:", bad[:5] if bad else "none"); print("E2E PASSED")
