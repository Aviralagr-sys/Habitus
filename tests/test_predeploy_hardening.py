"""Pre-deployment hardening: things a release must not get wrong that were not covered before.
Each test names the failure it prevents. Synthetic data only; no network, no real keys."""
import io
import json
import re
import sqlite3
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware

from telemetry import response, response_agent, security
from telemetry import security_store as store
from telemetry.gateway import create_gateway

ROOT = Path(__file__).resolve().parents[1]
H = {"X-Requested-With": "chronos"}
ADMIN = {"X-API-Key": "admin-key-for-tests-123"}
PW = "correct horse battery"


def in_git() -> bool:
    return subprocess.run(["git", "rev-parse", "--is-inside-work-tree"], cwd=ROOT, capture_output=True).returncode == 0


# ---- deployment files --------------------------------------------------------------------------------

def test_the_documented_env_template_exists_is_not_git_ignored_and_holds_no_secret():
    f = ROOT / "deploy" / ".env.example"
    assert f.exists(), "DEPLOY.md and preflight.py tell the owner to copy this file"
    if in_git():
        assert subprocess.run(["git", "check-ignore", "-q", "deploy/.env.example"], cwd=ROOT).returncode == 1, ".gitignore must not swallow the template"
    sys.path.insert(0, str(ROOT / "tools"))
    import secret_scan
    for line in f.read_text(encoding="utf-8").splitlines():
        assert secret_scan.find_secret(line) is None, line
        if "PASSWORD=" in line:
            assert line.split("=", 1)[1].strip() == ""


COMPOSE_TRUST = "172.16.0.0/12,192.168.0.0/16,10.0.0.0/8"


def test_compose_trusts_the_private_docker_network_not_everyone_and_publishes_no_app_port():
    c = yaml.safe_load((ROOT / "deploy" / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    assert c["app"]["environment"]["FORWARDED_ALLOW_IPS"] == COMPOSE_TRUST != "*"
    assert "ports" not in c["app"] and "ports" not in c["monitor"] and c["caddy"]["ports"]


def _signup(c, email, forwarded=None):
    inv = c.post("/api/admin/invites", json={}, headers=ADMIN).json()["invite"]
    h = {**H, **(forwarded or {})}
    return c.post("/api/auth/signup", json={"email": email, "password": PW, "invite": inv, "accept_notice": True, "name": "Test User"}, headers=h)


def _preflight(tmp_path, domain, public_url):
    for f in ("deploy/Dockerfile", "deploy/docker-compose.yml", "frontend/package-lock.json"):
        (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / f).write_text("x", encoding="utf-8")
    v = json.loads((ROOT / "vercel.json").read_text(encoding="utf-8"))   # the repo copy points at the live backend; test the placeholder state
    v["rewrites"][0]["destination"] = "https://YOUR-BACKEND-HOST/api/:path*"
    (tmp_path / "vercel.json").write_text(json.dumps(v), encoding="utf-8")
    (tmp_path / "deploy" / ".env").write_text(f"DOMAIN={domain}\nTELEMETRY_PUBLIC_URL={public_url}\n", encoding="utf-8")
    return subprocess.run([sys.executable, str(ROOT / "deploy" / "preflight.py")], cwd=tmp_path, capture_output=True, text=True)


def test_preflight_does_not_demand_vercel_when_the_dashboard_and_backend_share_one_host(tmp_path):
    """DEPLOY.md path A serves the dashboard from the backend itself; vercel.json (still holding its placeholder) is then unused."""
    r = _preflight(tmp_path, "habitus.invalid", "https://habitus.invalid")
    assert (r.returncode, r.stdout.strip()) == (0, "preflight ok")


def test_preflight_still_demands_a_real_backend_in_vercel_json_when_the_hosts_differ(tmp_path):
    r = _preflight(tmp_path, "api.habitus.invalid", "https://habitus.vercel.invalid")
    assert r.returncode == 1 and "YOUR-BACKEND-HOST" in r.stdout


def behind_proxy(tmp_path, trusted):
    app = create_gateway(tmp_path / "sd", admin_key="admin-key-for-tests-123")
    # the real peer is a proxy container, not loopback; uvicorn applies the same middleware for --behind-proxy
    return TestClient(ProxyHeadersMiddleware(app, trusted_hosts=trusted), base_url="http://localhost", client=("172.18.0.5", 40000))


def test_without_proxy_trust_the_session_cookie_loses_its_secure_flag(tmp_path):
    """The failure the compose setting prevents: Caddy's address is not 127.0.0.1, so the default ignores X-Forwarded-Proto."""
    r = _signup(behind_proxy(tmp_path, "127.0.0.1"), "a@x.io", {"X-Forwarded-Proto": "https"})
    assert r.status_code == 200 and "secure" not in r.headers["set-cookie"].lower()


def test_with_proxy_trust_the_cookie_is_secure_and_host_bound(tmp_path):
    r = _signup(behind_proxy(tmp_path, COMPOSE_TRUST), "a@x.io", {"X-Forwarded-Proto": "https"})
    sc = r.headers["set-cookie"]
    assert sc.startswith("__Host-chronos_sid=") and "secure" in sc.lower() and "httponly" in sc.lower()


def fail_logins(c, n, ip=None):
    h = {**H, **({"X-Forwarded-For": ip} if ip else {})}
    return [c.post("/api/auth/login", json={"email": f"nobody{i}@x.io", "password": "wrong password 1"}, headers=h).status_code for i in range(n)]


def test_with_proxy_trust_one_visitors_failures_do_not_lock_out_another(tmp_path):
    c = behind_proxy(tmp_path, COMPOSE_TRUST)
    _signup(c, "owner@x.io", {"X-Forwarded-For": "198.51.100.7"})
    assert fail_logins(c, 31, "203.0.113.9")[-1] == 429                       # the attacker's address is throttled ...
    ok = c.post("/api/auth/login", json={"email": "owner@x.io", "password": PW}, headers={**H, "X-Forwarded-For": "198.51.100.7"})
    assert ok.status_code == 200                                              # ... the owner's is not


def test_a_client_cannot_pick_its_own_address_through_a_forged_forwarded_for(tmp_path):
    """With the compose setting, Caddy appends the real address after whatever the client wrote; the right-most untrusted one is believed."""
    c = behind_proxy(tmp_path, COMPOSE_TRUST)
    _signup(c, "owner@x.io", {"X-Forwarded-For": "198.51.100.7"})
    spoof = {**H, "X-Forwarded-For": "6.6.6.6, 203.0.113.9"}           # 203.0.113.9 is the attacker, 6.6.6.6 is a made-up identity
    codes = [c.post("/api/auth/login", json={"email": f"n{i}@x.io", "password": "wrong password 1"}, headers={**spoof, "X-Forwarded-For": f"{i}.1.1.1, 203.0.113.9"}).status_code for i in range(31)]
    assert codes[-1] == 429, "rotating the forged part must not reset the per-address lockout"
    assert c.post("/api/auth/login", json={"email": "owner@x.io", "password": PW}, headers={**H, "X-Forwarded-For": "198.51.100.7"}).status_code == 200


def test_the_export_includes_the_logged_addresses_and_the_notice_says_they_are_kept(tmp_path):
    """The notice promises a download of everything and a deletion; the address logs are kept after deletion, so the notice must say so and the export must show them."""
    c = TestClient(create_gateway(tmp_path / "sd", admin_key="admin-key-for-tests-123"), base_url="http://localhost", client=("203.0.113.5", 40000))
    assert _signup(c, "a@x.io").status_code == 200
    log = zipfile.ZipFile(io.BytesIO(c.get("/api/auth/export").content)).read("account_log.txt").decode()
    assert "signup  203.0.113.5" in log and "203.0.113.5  1" in log
    text = c.get("/api/auth/notice").json()["text"]
    assert "IP address" in text and "even after you delete your account" in text


def test_hsts_is_sent_once_by_the_app_and_not_added_again_by_caddy(tmp_path):
    """The compose run (C-4) showed two identical Strict-Transport-Security headers: the app sends one on https, and the Caddyfile added another."""
    assert "Strict-Transport-Security" not in (ROOT / "deploy" / "Caddyfile").read_text(encoding="utf-8")
    r = behind_proxy(tmp_path, COMPOSE_TRUST).get("/api/health", headers={"X-Forwarded-Proto": "https"})
    assert r.headers.get_list("strict-transport-security") == ["max-age=31536000"]


def test_the_monitor_runs_cleanly_before_any_agent_has_reported(tmp_path):
    """A fresh container starts the monitor before telemetry.db exists; it used to raise (and log a traceback every pass) until the first sample."""
    from telemetry import monitor
    assert monitor.tick(tmp_path / "telemetry.db", tmp_path / "telemetry_context.db", notify=lambda t, b: None) == []
    assert monitor.refresh_analytics(tmp_path / "telemetry.db", tmp_path / "processed", 60) is False      # and does not try to analyse nothing


def test_without_proxy_trust_every_visitor_shares_one_address_in_the_lockout(tmp_path):
    """Documents why FORWARDED_ALLOW_IPS matters: one stranger's failures block the owner too."""
    c = behind_proxy(tmp_path, "127.0.0.1")
    _signup(c, "owner@x.io", {"X-Forwarded-For": "198.51.100.7"})
    assert fail_logins(c, 31, "203.0.113.9")[-1] == 429
    assert c.post("/api/auth/login", json={"email": "owner@x.io", "password": PW}, headers={**H, "X-Forwarded-For": "198.51.100.7"}).status_code == 429


# ---- the response system cannot be pointed at a protected program by spelling ------------------------

DODGES = ["LSASS.EXE", "lsass", "Lsass.exe ", "lsass.exe.", " svchost", "SVCHOST.EXE", "System", "python", "PowerShell", "csrss", "WINLOGON", "MsMpEng"]


@pytest.mark.parametrize("name", DODGES)
def test_a_protected_program_is_refused_however_it_is_spelled(name):
    with pytest.raises(ValueError):
        response._clean_target("terminate_process", {"proc": name, "loc": "temp", "sig": "unsigned"})
    assert response_agent._terminate({"proc": name, "loc": "temp", "sig": "unsigned"}, ps=None, loc_of=None, sig_of=None, own_pid=1) == (False, "refused_protected", 0)


def test_an_ordinary_name_is_still_accepted_for_the_approval_flow():
    assert response._clean_target("terminate_process", {"proc": "miner.exe", "loc": "temp", "sig": "unsigned"})["proc"] == "miner.exe"
    assert not response.is_protected("miner.exe") and not response.is_protected("notepad")


# ---- errors, files and backups -----------------------------------------------------------------------

@pytest.fixture()
def gw(tmp_path):
    return create_gateway(tmp_path / "sd", admin_key="admin-key-for-tests-123")


def test_an_unexpected_failure_returns_a_plain_500_with_no_path_class_or_trace(gw, monkeypatch):
    def boom(_sid):
        raise RuntimeError(r"D:\data\secret\server_data\accounts.db is locked; token=abc123")
    monkeypatch.setattr(gw.accounts, "session_user", boom)
    c = TestClient(gw, base_url="http://localhost", raise_server_exceptions=False)
    c.cookies.set("chronos_sid", "A" * 43)
    r = c.get("/api/auth/me")
    assert r.status_code == 500
    for leak in ("Traceback", "RuntimeError", "accounts.db", "secret", "abc123", "File \""):
        assert leak not in r.text


def test_files_outside_the_web_root_and_backups_are_never_served(gw, tmp_path):
    c = TestClient(gw, base_url="http://localhost")
    c.post("/api/admin/invites", json={}, headers=ADMIN)
    gw.maintain()
    assert list((tmp_path / "sd" / "backups").glob("accounts-*.db"))
    key = (tmp_path / "sd" / "api_key.txt").read_text().strip() if (tmp_path / "sd" / "api_key.txt").exists() else "admin-key-for-tests-123"
    for p in ("/backups/accounts-20260101.db", "/assets/../api_key.txt", "/assets/%2e%2e/api_key.txt", "/%2e%2e/%2e%2e/etc/passwd",
              "/api_key.txt", "/data/accounts.db", "/users/x/telemetry.db", "/server_data/accounts.db"):
        r = c.get(p)
        assert r.status_code in (401, 403, 404, 405), (p, r.status_code)
        assert key not in r.text and "SQLite format" not in r.text


def test_a_daily_backup_is_consistent_and_restorable(gw, tmp_path):
    c = TestClient(gw, base_url="http://localhost")
    inv = c.post("/api/admin/invites", json={}, headers=ADMIN).json()["invite"]
    c.post("/api/auth/signup", json={"email": "a@x.io", "password": PW, "invite": inv, "accept_notice": True, "name": "Test User"}, headers=H)
    dk = c.post("/api/auth/device-keys", json={"label": "l"}, headers=H).json()["key"]
    body = {"device_id": "d1", "device": {"os": "T"}, "samples": [{"ts": f"2026-10-01T00:{m:02d}:00Z", "metrics": {"cpu.percent_total": float(m)}} for m in range(30)]}
    assert TestClient(gw, base_url="http://localhost").post("/api/telemetry", json=body, headers={"X-API-Key": dk}).status_code == 200
    gw.maintain()
    live = next((tmp_path / "sd" / "users").glob("*/telemetry.db"))
    copy = next((tmp_path / "sd" / "users").glob("*/backups/telemetry-*.db"))
    for path in (live, copy):
        with sqlite3.connect(path) as cx:
            assert cx.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    n = lambda p: sqlite3.connect(p).execute("SELECT COUNT(*) FROM samples").fetchone()[0]
    assert n(copy) == n(live) == 30
    acct = next((tmp_path / "sd" / "backups").glob("accounts-*.db"))
    assert sqlite3.connect(acct).execute("SELECT COUNT(*) FROM users").fetchone()[0] == 1       # the sign-up is in the copy


def test_list_limits_are_clamped_in_the_store_not_trusted_from_the_caller(tmp_path):
    db = tmp_path / "c.db"
    store.set_consent(db, "dev-a", True)
    for fn in (lambda n: store.findings(db, "dev-a", "all", n), lambda n: store.audit_rows(db, "dev-a", n)):
        assert len(fn(10 ** 9)) <= 500
        assert len(fn(-5)) <= 500 and len(fn(0)) <= 500          # must not become "no limit" or raise


def test_a_newline_in_the_request_path_cannot_forge_a_log_line(gw, monkeypatch, caplog):
    c = TestClient(gw, base_url="http://localhost", raise_server_exceptions=False)
    inv = c.post("/api/admin/invites", json={}, headers=ADMIN).json()["invite"]
    c.post("/api/auth/signup", json={"email": "a@x.io", "password": PW, "invite": inv, "accept_notice": True, "name": "Test User"}, headers=H)

    def boom(*_a, **_k):
        raise RuntimeError("db is down")
    monkeypatch.setattr(gw.accounts, "revoke_device_key", boom)
    with caplog.at_level("ERROR", logger="telemetry.gateway"):
        assert c.delete("/api/auth/device-keys/a%0aFORGED%20admin%20logged%20in", headers=H).status_code == 500
    lines = "\n".join(r.getMessage() for r in caplog.records).splitlines()
    assert any("unhandled error" in l for l in lines)
    assert not any(l.startswith("FORGED") for l in lines)


@pytest.mark.parametrize("path", ["process", "connections", "context"])
def test_history_endpoints_refuse_an_unbounded_limit(gw, path):
    """?limit=-1 means 'every row' to SQLite; the frozen server.py does not bound it, so the gateway does."""
    c = TestClient(gw, base_url="http://localhost")
    inv = c.post("/api/admin/invites", json={}, headers=ADMIN).json()["invite"]
    c.post("/api/auth/signup", json={"email": "a@x.io", "password": PW, "invite": inv, "accept_notice": True, "name": "Test User"}, headers=H)
    dk = c.post("/api/auth/device-keys", json={"label": "l"}, headers=H).json()["key"]
    body = {"device_id": "d1", "device": {"os": "T"}, "samples": [{"ts": "2026-10-01T00:00:00Z", "metrics": {"cpu.percent_total": 1.0}}]}
    assert TestClient(gw, base_url="http://localhost").post("/api/telemetry", json=body, headers={"X-API-Key": dk}).status_code == 200
    for bad in ("-1", "0", "5001", "99999999999", "abc", "1e9", "%C2%B2", ""):
        assert c.get(f"/api/{path}/d1?limit={bad}").status_code == 422, bad
    for good in ("1", "50", "5000"):
        assert c.get(f"/api/{path}/d1?limit={good}").status_code == 200, good
    assert c.get(f"/api/{path}/d1").status_code == 200                    # the default (50) still works


def test_a_signed_in_user_cannot_make_the_server_open_a_file_of_their_choosing(gw, tmp_path):
    """server.py (frozen) opens ?labels_file= as given; through the gateway that was a read of any server path by any user."""
    import json
    c = TestClient(gw, base_url="http://localhost")
    inv = c.post("/api/admin/invites", json={}, headers=ADMIN).json()["invite"]
    c.post("/api/auth/signup", json={"email": "a@x.io", "password": PW, "invite": inv, "accept_notice": True, "name": "Test User"}, headers=H)
    f = tmp_path / "elsewhere.jsonl"
    f.write_text("\n".join(json.dumps(r) for r in [{"event_id": "e1", "phase": "start", "ts_utc": "2026-01-01T00:00:00Z"},
                                                   {"event_id": "e1", "phase": "end", "ts_utc": "2026-01-01T00:05:00Z"}]))
    for name in ("labels_file", "labels%5Ffile"):
        for target in (str(f), "/nonexistent/secret_path"):
            r = c.post(f"/api/events/import-simulated?{name}={target}", headers=H)
            assert r.status_code == 403 and "secret_path" not in r.text and "imported" not in r.text, (name, target, r.text)
    assert c.post("/api/events/import-simulated", headers=H).status_code == 200          # the normal button still works
    assert c.post("/api/events/import-simulated", params={"labels_file": str(f)}, headers=ADMIN).status_code == 200   # the operator may


# ---- untrusted device text never becomes live markup -------------------------------------------------

def test_the_front_page_forbids_inline_script_so_a_hostile_device_name_cannot_run(gw):
    """server.py's fallback STATUS_PAGE (shown only when frontend/dist is missing) writes device.os into innerHTML (frozen file,
    see docs/PREDEPLOY_HARDENING.md R-07). Behind the gateway the page's CSP is what stops that, so it must not weaken."""
    c = TestClient(gw, base_url="http://localhost")
    csp = c.get("/").headers["content-security-policy"]
    script_src = next(d for d in csp.split(";") if d.strip().startswith("script-src"))
    assert "'unsafe-inline'" not in script_src and "'unsafe-eval'" not in script_src and "*" not in script_src
    assert "object-src 'none'" in csp and "frame-ancestors 'none'" in csp


def test_the_docker_image_ships_the_built_frontend_so_the_fallback_page_is_not_served():
    assert "COPY --from=web /app/frontend/dist ./frontend/dist" in (ROOT / "deploy" / "Dockerfile").read_text(encoding="utf-8")


def test_the_frontend_never_renders_device_text_as_html():
    bad = [str(f.relative_to(ROOT)) for f in (ROOT / "frontend" / "src").rglob("*.ts*")
           if re.search(r"dangerouslySetInnerHTML|insertAdjacentHTML|document\.write|\beval\(", f.read_text(encoding="utf-8", errors="ignore"))]
    assert not bad, bad


# ---- CI and the protection policy --------------------------------------------------------------------

def _workflows():
    """The shipped template, plus the installed copy once the owner has copied it (the tooling cannot write to .github)."""
    found = [p for p in (ROOT / "ci" / "github-ci.yml", ROOT / ".github" / "workflows" / "ci.yml") if p.exists()]
    assert found and found[0].name == "github-ci.yml", "ci/github-ci.yml is the source of the workflow"
    return found


def test_an_installed_workflow_is_identical_to_the_reviewed_template():
    a, *rest = _workflows()
    for b in rest:
        assert a.read_bytes().replace(b"\r\n", b"\n") == b.read_bytes().replace(b"\r\n", b"\n"), "installed workflow differs from ci/github-ci.yml"


def test_the_ci_workflow_is_least_privilege_pinned_and_secret_free():
    text = _workflows()[0].read_text(encoding="utf-8")
    wf = yaml.safe_load(text)
    on = wf.get("on") or wf.get(True)
    assert "pull_request_target" not in on and "workflow_run" not in on
    assert wf["permissions"] == {"contents": "read"}
    assert "secrets." not in text and "GITHUB_TOKEN" not in text
    for name, job in wf["jobs"].items():
        assert isinstance(job.get("timeout-minutes"), int), name
        for step in job["steps"]:
            if "uses" in step:
                assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", step["uses"]), f"{name}: {step['uses']} must be pinned to a commit"
                if step["uses"].startswith("actions/checkout"):
                    assert step["with"]["persist-credentials"] is False
    assert "habitus:ci" in text and "docker push" not in text and "deploy" not in " ".join(wf["jobs"]).lower()


def test_every_changed_protected_file_has_a_recorded_amendment():
    """A protected file may change only with an AMENDMENTS.md entry that records its new hash, in the same commit as the manifest."""
    if not in_git() or subprocess.run(["git", "rev-parse", "-q", "--verify", "triage-frozen-v1"], cwd=ROOT, capture_output=True).returncode != 0:
        pytest.skip("needs the triage-frozen-v1 tag (git fetch --tags)")
    def manifest(text):
        return {l.split("  ", 1)[1].strip().lstrip(".\\").replace("\\", "/"): l.split("  ", 1)[0].lower() for l in text.splitlines() if l.strip()}
    now = manifest((ROOT / "acceptance_v5" / "FROZEN_SHA256.txt").read_text(encoding="utf-8-sig"))
    then = manifest(subprocess.run(["git", "show", "triage-frozen-v1:acceptance_v5/FROZEN_SHA256.txt"], cwd=ROOT, capture_output=True, text=True, encoding="utf-8-sig").stdout)
    amendments = (ROOT / "AMENDMENTS.md").read_text(encoding="utf-8").lower()
    unrecorded = [p for p, h in now.items() if h != then.get(p) and h not in amendments]
    assert not unrecorded, f"protected files changed without a recorded amendment: {unrecorded}"


def test_vercel_never_caches_api_replies():
    """Vercel's CDN honours upstream cache headers on external rewrites by default; an API reply is per-user and must never be shared."""
    cfg = json.loads((ROOT / "vercel.json").read_text(encoding="utf-8"))
    api = [h for h in cfg["headers"] if h["source"].startswith("/api/")]
    assert api and {"key": "x-vercel-enable-rewrite-caching", "value": "0"} in api[0]["headers"]


def test_admin_key_can_come_from_the_environment(tmp_path, monkeypatch):
    """Render's free plan has no shell to read /data/api_key.txt, so the owner sets TELEMETRY_ADMIN_KEY instead."""
    from fastapi.testclient import TestClient
    from telemetry.gateway import create_gateway
    key = "k" * 32
    monkeypatch.setenv("TELEMETRY_ADMIN_KEY", key)
    c = TestClient(create_gateway(tmp_path))
    assert c.get("/api/admin/users", headers={"x-api-key": key}).status_code != 401
    assert c.get("/api/admin/users", headers={"x-api-key": "wrong" * 6}).status_code == 401
    assert not (tmp_path / "api_key.txt").exists()
    monkeypatch.setenv("TELEMETRY_ADMIN_KEY", "short")
    with pytest.raises(SystemExit):
        create_gateway(tmp_path / "b")


def test_habitus_connect_accepts_only_device_keys():
    """The download asks a user for a key; a pasted admin key, password or half a key must be refused."""
    sys.path.insert(0, str(ROOT / "tools"))
    from habitus_connect import valid_key
    assert valid_key("cop_dev_abee54b4_" + "A" * 43)
    assert valid_key("  cop_dev_abee54b4_x_y-z" + "A" * 30 + "\n")
    for bad in ("", "cop_dev_", "cop_dev_abee54b4", "cop_dev_short_" + "A" * 43, "peer_" + "A" * 50, "my password 123", "A" * 60):
        assert not valid_key(bad), bad



def test_habitus_connect_reads_the_key_from_its_download_name():
    """The website's button downloads HabitusConnect-<key>.exe so the user never copies a key; a browser's " (1)" is ignored."""
    sys.path.insert(0, str(ROOT / "tools"))
    from habitus_connect import key_from_name
    key = "cop_dev_abee54b4_" + "Jd-BKhu_ChG51xdRWKxKTzwB0tDr1seFVSAnp5CQ74l"
    assert key_from_name(rf"C:\Users\a b\Downloads\HabitusConnect-{key}.exe") == key
    assert key_from_name(rf"C:\Users\a\Downloads\HabitusConnect-{key} (1).exe") == key
    assert key_from_name(r"C:\Users\a\Downloads\HabitusConnect.exe") == ""
    assert key_from_name(r"C:\x\HabitusConnect-cop_dev_short.exe") == ""
