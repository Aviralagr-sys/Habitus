"""Multi-user gateway: invites, login, recovery codes, device keys, and that users cannot see each other."""
import pytest
from fastapi.testclient import TestClient

from telemetry.gateway import create_gateway

H = {"X-Requested-With": "chronos"}


def sample(dev, ts="2026-10-01T00:00:00Z", cpu=12.5):
    return {"device_id": dev, "device": {"os": "T"}, "samples": [{"ts": ts, "metrics": {"cpu.percent_total": cpu}}]}


@pytest.fixture()
def gw(tmp_path):
    app = create_gateway(tmp_path / "sd", admin_key="admin-key-for-tests-123")
    return app


def client(gw):
    return TestClient(gw, base_url="http://localhost")


ADMIN = {"X-API-Key": "admin-key-for-tests-123"}


def join(gw, email, adopt=False):
    c = client(gw)
    inv = c.post("/api/admin/invites", json={"note": "t", "adopt_legacy": adopt}, headers=ADMIN).json()["invite"]
    r = c.post("/api/auth/signup", json={"email": email, "password": "correct horse battery", "invite": inv, "accept_notice": True, "name": "Test User"}, headers=H)
    assert r.status_code == 200, r.text
    return c, r.json()["recovery_codes"], inv


def dkey(c, label="laptop"):
    return c.post("/api/auth/device-keys", json={"label": label}, headers=H).json()["key"]


def test_invite_only_and_single_use(gw):
    c = client(gw)
    body = {"email": "a@x.io", "password": "correct horse battery", "accept_notice": True, "name": "Test User"}
    assert c.post("/api/auth/signup", json={**body, "invite": "inv_nope"}, headers=H).status_code == 403
    _, _, inv = join(gw, "a@x.io")
    r = client(gw).post("/api/auth/signup", json={**body, "email": "b@x.io", "invite": inv}, headers=H)
    assert r.status_code == 403                       # already used
    assert c.post("/api/admin/invites", json={}).status_code == 401   # admin key required


def test_login_session_logout_and_csrf(gw):
    c, _, _ = join(gw, "a@x.io")
    assert c.get("/api/auth/me").json()["email"] == "a@x.io"
    cookie = c.headers.get("cookie") or c.cookies.get("chronos_sid")
    assert cookie
    assert c.post("/api/auth/logout").status_code == 403           # no CSRF header
    assert c.post("/api/auth/logout", headers=H).status_code == 200
    assert c.get("/api/auth/me").status_code == 401
    d = client(gw)
    assert d.post("/api/auth/login", json={"email": "a@x.io", "password": "wrong password!!"}, headers=H).status_code == 401
    assert d.post("/api/auth/login", json={"email": "a@x.io", "password": "correct horse battery"}, headers=H).status_code == 200
    assert d.post("/api/auth/login", json={"email": "a@x.io", "password": "correct horse battery"},
                  headers={**H, "Sec-Fetch-Site": "cross-site"}).status_code == 403


def test_login_lockout(gw):
    join(gw, "a@x.io")
    c = client(gw)
    codes = [c.post("/api/auth/login", json={"email": "a@x.io", "password": "bad password 123"}, headers=H).status_code for _ in range(7)]
    assert codes[:5] == [401] * 5 and codes[5] == 429
    assert c.post("/api/auth/login", json={"email": "a@x.io", "password": "correct horse battery"}, headers=H).status_code == 429


def test_recovery_code_is_single_use_and_kills_sessions(gw):
    c, codes, _ = join(gw, "a@x.io")
    other = client(gw)
    r = other.post("/api/auth/recover", json={"email": "a@x.io", "recovery_code": codes[0], "new_password": "brand new password"}, headers=H)
    assert r.status_code == 200 and r.json()["recovery_codes_left"] == 9
    assert other.post("/api/auth/recover", json={"email": "a@x.io", "recovery_code": codes[0], "new_password": "another password 1"}, headers=H).status_code == 403
    assert c.get("/api/auth/me").status_code == 401               # old session is gone
    assert other.post("/api/auth/login", json={"email": "a@x.io", "password": "brand new password"}, headers=H).status_code == 200


def test_users_see_only_their_own_data(gw):
    a, _, _ = join(gw, "a@x.io")
    b, _, _ = join(gw, "b@x.io")
    ka, kb = dkey(a), dkey(b)
    ing = client(gw)
    assert ing.post("/api/telemetry", json=sample("a-laptop", cpu=11.0), headers={"X-API-Key": ka}).status_code in (200, 201, 202)
    assert ing.post("/api/telemetry", json=sample("b-laptop", cpu=22.0), headers={"X-API-Key": kb}).status_code in (200, 201, 202)
    da = [d["device_id"] for d in a.get("/api/devices").json()]
    db = [d["device_id"] for d in b.get("/api/devices").json()]
    assert da == ["a-laptop"] and db == ["b-laptop"]
    assert b.get("/api/telemetry/latest", params={"device": "a-laptop"}).status_code in (200, 404)
    assert "a-laptop" not in b.get("/api/export.csv").text
    assert "b-laptop" not in a.get("/api/export.csv").text
    # the admin key sees the original data folder, which holds neither
    assert client(gw).get("/api/devices", headers=ADMIN).json() == []


def test_device_key_is_write_only_and_revocable(gw):
    a, _, _ = join(gw, "a@x.io")
    k = dkey(a)
    c = client(gw)
    assert c.get("/api/devices", headers={"X-API-Key": k}).status_code == 403
    assert c.get("/api/export.csv", headers={"X-API-Key": k}).status_code == 403
    assert c.post("/api/telemetry", json=sample("d1"), headers={"X-API-Key": k}).status_code in (200, 201, 202)
    assert c.post("/api/telemetry", json=sample("d1"), headers={"X-API-Key": k[:-3] + "AAA"}).status_code == 401
    key_id = a.get("/api/auth/device-keys").json()[0]["key_id"]
    assert a.delete(f"/api/auth/device-keys/{key_id}", headers=H).status_code == 200
    assert c.post("/api/telemetry", json=sample("d1"), headers={"X-API-Key": k}).status_code == 401


def test_cookie_cannot_post_without_csrf_header_and_client_key_is_not_trusted(gw):
    a, _, _ = join(gw, "a@x.io")
    assert a.post("/api/events", json={"device_id": "*", "name": "x", "label": "y", "start_ts": "2026-10-01T00:00:00Z"}).status_code == 403
    # a user cannot pose as the admin by sending a made-up key next to the cookie
    r = a.get("/api/devices", headers={"X-API-Key": "admin-key-for-tests-12"})
    assert r.status_code == 401
    assert a.get("/api/logs/service").status_code == 403


def test_adopt_legacy_shares_original_data(gw):
    client(gw).post("/api/telemetry", json=sample("old-laptop"), headers=ADMIN)
    a, _, _ = join(gw, "owner@x.io", adopt=True)
    assert [d["device_id"] for d in a.get("/api/devices").json()] == ["old-laptop"]
    b, _, _ = join(gw, "b@x.io")
    assert b.get("/api/devices").json() == []


def test_delete_account_removes_data_export_works(gw, tmp_path):
    a, _, _ = join(gw, "a@x.io")
    client(gw).post("/api/telemetry", json=sample("d1"), headers={"X-API-Key": dkey(a)})
    z = a.get("/api/auth/export")
    assert z.status_code == 200 and z.content[:2] == b"PK"
    assert a.request("DELETE", "/api/auth/account", json={"password": "nope nope nope"}, headers=H).status_code == 403
    assert a.request("DELETE", "/api/auth/account", json={"password": "correct horse battery"}, headers=H).json()["data_deleted"]
    assert not list((tmp_path / "sd" / "users").glob("*"))
    assert client(gw).post("/api/auth/login", json={"email": "a@x.io", "password": "correct horse battery"}, headers=H).status_code == 401


def test_disabled_user_is_locked_out(gw):
    a, _, _ = join(gw, "a@x.io")
    k = dkey(a)
    uid = a.get("/api/auth/me").json()["id"]
    assert client(gw).post(f"/api/admin/users/{uid}/disable", headers=ADMIN).status_code == 200
    assert a.get("/api/auth/me").status_code == 401
    assert client(gw).post("/api/telemetry", json=sample("d"), headers={"X-API-Key": k}).status_code == 401


def test_attack_inputs(gw):
    c = client(gw)
    inj = c.post("/api/auth/login", json={"email": "' OR 1=1 --", "password": "x"}, headers=H)
    assert inj.status_code == 401
    assert c.post("/api/auth/login", json={"email": "a" * 5000, "password": "x"}, headers=H).status_code == 422
    # session fixation / forged cookies are just unknown ids
    c.cookies.set("chronos_sid", "A" * 43)
    assert c.get("/api/auth/me").status_code == 401
    assert c.get("/api/devices").status_code == 401
    # path tricks never reach another user's folder: instances are chosen by account, not by request path
    a, _, _ = join(gw, "a@x.io")
    b, _, _ = join(gw, "b@x.io")
    client(gw).post("/api/telemetry", json=sample("secret-dev"), headers={"X-API-Key": dkey(b)})
    for p in ("/api/devices/../../users", "/api/export.csv?device=secret-dev", "/users/x/telemetry.db"):
        r = a.get(p)
        assert "secret-dev" not in r.text, p
    assert a.get("/api/context/secret-dev").status_code == 404          # the name is not echoed either
    # a device key cannot be used as a cookie or to manage keys
    assert client(gw).get("/api/auth/device-keys", headers={"X-API-Key": dkey(a)}).status_code == 401
    # recovery brute force is throttled
    codes = [c.post("/api/auth/recover", json={"email": "a@x.io", "recovery_code": f"{i:05d}-00000", "new_password": "whatever password"}, headers=H).status_code for i in range(7)]
    assert codes[-1] == 429


def test_secrets_not_stored_in_clear(gw, tmp_path):
    import sqlite3
    a, codes, inv = join(gw, "a@x.io")
    k = dkey(a)
    sid = a.cookies.get("chronos_sid")
    blob = b"".join(p.read_bytes() for p in (tmp_path / "sd").glob("accounts.db*"))
    for secret in ("correct horse battery", codes[0], inv, k.split("_")[-1], sid):
        assert secret.encode() not in blob


def test_change_password_ends_other_sessions(gw):
    a, _, _ = join(gw, "a@x.io")
    other = client(gw)
    other.post("/api/auth/login", json={"email": "a@x.io", "password": "correct horse battery"}, headers=H)
    assert a.post("/api/auth/password", json={"old_password": "nope nope nope", "new_password": "a brand new password"}, headers=H).status_code == 403
    assert a.post("/api/auth/password", json={"old_password": "correct horse battery", "new_password": "short"}, headers=H).status_code == 422
    assert a.post("/api/auth/password", json={"old_password": "correct horse battery", "new_password": "a brand new password"}, headers=H).status_code == 200
    assert a.get("/api/auth/me").status_code == 200 and other.get("/api/auth/me").status_code == 401
    assert client(gw).post("/api/auth/login", json={"email": "a@x.io", "password": "a brand new password"}, headers=H).status_code == 200


def test_body_cap_rate_limit_and_headers(gw):
    a, _, _ = join(gw, "a@x.io")
    big = a.post("/api/events", content=b"x" * (5 * 1024 * 1024 + 10), headers={**H, "Content-Type": "application/json"})
    assert big.status_code == 413
    r = a.get("/api/devices")
    assert r.headers["cache-control"] == "no-store" and r.headers["x-content-type-options"] == "nosniff"
    codes = {a.get("/api/devices").status_code for _ in range(1250)}
    assert 429 in codes


def test_maintenance_backs_up_accounts(gw, tmp_path):
    join(gw, "a@x.io")
    gw.maintain()
    assert list((tmp_path / "sd" / "backups").glob("accounts-*.db"))
    gw.maintain()                                  # idempotent within a day


def test_new_user_gets_own_processed_dir(gw, tmp_path):
    a, _, _ = join(gw, "a@x.io")
    a.get("/api/devices")
    assert not (tmp_path / "sd" / "data").exists()


def test_https_sets_secure_cookie_and_hsts(gw):
    c = TestClient(gw, base_url="https://localhost")
    inv = c.post("/api/admin/invites", json={}, headers=ADMIN).json()["invite"]
    r = c.post("/api/auth/signup", json={"email": "a@x.io", "password": "correct horse battery", "invite": inv, "accept_notice": True, "name": "Test User"}, headers=H)
    sc = r.headers["set-cookie"].lower()
    assert "secure" in sc and "httponly" in sc and "samesite=strict" in sc
    assert "max-age=31536000" in r.headers["strict-transport-security"]
    plain = client(gw).get("/api/auth/notice")
    assert "strict-transport-security" not in plain.headers


def test_parallel_users_and_ingest_do_not_break(gw):
    import concurrent.futures as cf
    users = [join(gw, f"u{i}@x.io")[0] for i in range(4)]
    keys = [dkey(u) for u in users]

    def work(i):
        d, bad = client(gw), 0
        for n in range(15):
            r = d.post("/api/telemetry", json=sample(f"dev{i}", ts=f"2026-10-01T00:{n:02d}:00Z", cpu=n), headers={"X-API-Key": keys[i]})
            bad += r.status_code >= 500 or r.status_code == 401
            bad += users[i].get("/api/devices").status_code != 200
        return bad

    with cf.ThreadPoolExecutor(8) as ex:
        assert sum(ex.map(work, range(4))) == 0
    for i, u in enumerate(users):
        assert [d["device_id"] for d in u.get("/api/devices").json()] == [f"dev{i}"]


def test_hardening_headers_and_hidden_api_docs(gw):
    c = client(gw)
    for p in ("/docs", "/openapi.json", "/redoc"):
        assert c.get(p).status_code == 404
    assert c.get("/openapi.json", headers=ADMIN).status_code == 200
    r = c.get("/api/auth/notice")                         # served by the accounts app, not the telemetry app
    assert r.headers["x-frame-options"] == "DENY" and r.headers["x-content-type-options"] == "nosniff"
    h = c.get("/")
    assert "frame-ancestors 'none'" in h.headers.get("content-security-policy", "") or h.status_code != 200
    a, _, _ = join(gw, "a@x.io")
    assert len(a.get("/api/devices").headers.get_list("x-frame-options")) == 1      # no duplicated headers


def test_lockout_cannot_be_forced_from_elsewhere(gw):
    join(gw, "a@x.io")
    attacker = client(gw)
    for _ in range(5):
        attacker.post("/api/auth/login", json={"email": "a@x.io", "password": "guess guess guess"}, headers={**H, "X-Forwarded-For": "6.6.6.6"})
    # the same address is locked, a different address (the owner) is not
    assert attacker.post("/api/auth/login", json={"email": "a@x.io", "password": "correct horse battery"}, headers=H).status_code == 429
    from telemetry.accounts import Accounts
    acc = gw.accounts
    sid, _ = acc.login("a@x.io", "correct horse battery", ip="203.0.113.9")
    assert sid
    for i in range(30):
        try:
            acc.login("a@x.io", "nope nope nope nope", ip=f"198.51.100.{i}")
        except Exception:
            pass
    import pytest as _p
    from telemetry.accounts import AuthError
    with _p.raises(AuthError) as e:
        acc.login("a@x.io", "correct horse battery", ip="203.0.113.77")      # distributed guessing finally locks the account
    assert e.value.status == 429


def test_email_reset_flow(gw, monkeypatch):
    sent = []
    monkeypatch.setenv("TELEMETRY_SMTP_HOST", "smtp.test")
    monkeypatch.setenv("TELEMETRY_PUBLIC_URL", "https://dash.example.com")
    monkeypatch.setattr("telemetry.gateway.send_mail", lambda to, subj, body: sent.append((to, body)))
    a, _, _ = join(gw, "a@x.io")
    c = client(gw)
    assert c.get("/api/auth/config").json()["email_reset"] is True
    assert c.post("/api/auth/forgot", json={"email": "nobody@x.io"}, headers=H).json()["ok"] is True       # same answer: no account probing
    assert c.post("/api/auth/forgot", json={"email": "a@x.io"}, headers=H).status_code == 200
    import time
    for _ in range(50):
        if sent:
            break
        time.sleep(0.05)
    assert len(sent) == 1 and sent[0][0] == "a@x.io" and "dash.example.com/#/reset?token=rst_" in sent[0][1]
    tok = sent[0][1].split("token=")[1].split()[0]
    assert c.post("/api/auth/reset", json={"token": "rst_wrong", "new_password": "a brand new password"}, headers=H).status_code == 403
    assert c.post("/api/auth/reset", json={"token": tok, "new_password": "a brand new password"}, headers=H).status_code == 200
    assert c.post("/api/auth/reset", json={"token": tok, "new_password": "yet another password"}, headers=H).status_code == 403   # single use
    assert a.get("/api/auth/me").status_code == 401
    assert c.post("/api/auth/login", json={"email": "a@x.io", "password": "a brand new password"}, headers=H).status_code == 200
    for _ in range(6):
        r = c.post("/api/auth/forgot", json={"email": "a@x.io"}, headers=H)
    assert r.status_code == 429                                                                            # reset requests are rate limited


def test_no_email_configured_says_so(gw, monkeypatch):
    monkeypatch.delenv("TELEMETRY_SMTP_HOST", raising=False)
    assert client(gw).get("/api/auth/config").json()["email_reset"] is False


def test_streamed_upload_and_quota(gw, tmp_path, monkeypatch):
    a, _, _ = join(gw, "a@x.io")

    def gen():
        for _ in range(7):
            yield b"x" * (1024 * 1024)

    r = a.post("/api/events", content=gen(), headers={**H, "Content-Type": "application/json"})      # no content-length
    assert r.status_code == 413
    udir = next((tmp_path / "sd" / "users").iterdir())
    (udir / "big.bin").write_bytes(b"0" * 10)
    import telemetry.gateway as g
    monkeypatch.setattr(g, "dir_bytes", lambda d: 10 ** 12)
    gw2 = g.create_gateway(tmp_path / "sd2", admin_key="admin-key-for-tests-123")
    b, _, _ = join(gw2, "b@x.io")
    b.get("/api/devices")
    assert b.post("/api/events", json={"device_id": "*", "name": "x", "label": "y", "start_ts": "2026-10-01T00:00:00Z"}, headers=H).status_code == 507
    assert b.get("/api/devices").status_code == 200                                                    # reading still works


def test_device_upload_burst_does_not_lock_out_dashboard(gw):
    a, _, _ = join(gw, "a@x.io")
    k = dkey(a)
    codes = {client(gw).post("/api/telemetry", json=sample("d1"), headers={"X-API-Key": k}).status_code for _ in range(1250)}
    assert codes == {200}
    assert a.get("/api/devices").status_code == 200       # a shared bucket used to answer 429 here


def test_maintenance_backs_up_each_user_database(gw, tmp_path):
    a, _, _ = join(gw, "a@x.io")
    a.get("/api/devices")                                  # creates the user's folder and database
    gw.maintain()
    assert len(list((tmp_path / "sd" / "users").glob("*/backups/telemetry-*.db"))) == 1
    gw.maintain()                                          # idempotent within a day
    assert len(list((tmp_path / "sd" / "users").glob("*/backups/telemetry-*.db"))) == 1


def test_export_is_capped_and_counts_stay_exact_for_small_tables(gw):
    a, _, _ = join(gw, "a@x.io")
    k = dkey(a)
    batch = {"device_id": "d1", "device": {"os": "T"},
             "samples": [{"ts": f"2026-10-01T00:{m:02d}:00Z", "metrics": {"cpu.percent_total": m}} for m in range(10)]}
    assert client(gw).post("/api/telemetry", json=batch, headers={"X-API-Key": k}).status_code == 200
    assert a.get("/api/devices").json()[0]["samples"] == 10
    r = a.get("/api/export.csv?limit=4")
    assert r.status_code == 200 and r.headers.get("x-row-limit-reached") == "1" and len(r.text.strip().splitlines()) == 5
    r = a.get("/api/export.csv")
    assert "x-row-limit-reached" not in r.headers and len(r.text.strip().splitlines()) == 11
    assert a.get("/api/export.csv?limit=0").status_code == 422


def test_other_users_device_names_are_not_echoed_and_backups_are_throttled(gw):
    a, _, _ = join(gw, "a@x.io")
    b, _, _ = join(gw, "b@x.io")
    assert client(gw).post("/api/telemetry", json=sample("secret-dev"), headers={"X-API-Key": dkey(a)}).status_code == 200
    for p in ("context", "process", "connections"):
        assert a.get(f"/api/{p}/secret-dev").status_code == 200
        r = b.get(f"/api/{p}/secret-dev")
        assert r.status_code == 404 and "secret-dev" not in r.text
    codes = [b.post("/api/backup", headers=H).status_code for _ in range(5)]
    assert codes[:3] == [200, 200, 200] and codes[3:] == [429, 429]


def test_admin_status_counts_requests_and_is_admin_only(gw):
    a, _, _ = join(gw, "a@x.io")
    a.get("/api/devices")
    assert a.get("/api/admin/status").status_code in (401, 403)
    st = client(gw).get("/api/admin/status", headers=ADMIN).json()
    assert st["users"] == 1 and st["requests"] >= 3 and st["status"].get("2xx", 0) >= 2
    assert st["errors_5xx"] == 0 and st["open_invites"] == 0 and "last_backup" in st


# ---- sign-up without an invite, with a name and an optional phone number ---------------------------------------------

def open_signup(c, i=0, **kw):
    body = {"email": f"o{i}@x.io", "password": "correct horse battery", "accept_notice": True, "name": "  Asha   Rao ", **kw}
    return c.post("/api/auth/signup", json=body, headers=H)


def test_signup_without_invite_keeps_name_and_phone(gw, monkeypatch):
    monkeypatch.delenv("TELEMETRY_REQUIRE_INVITE", raising=False)
    c = client(gw)
    r = open_signup(c, phone="+91 98765-43210")
    assert r.status_code == 200, r.text
    me = c.get("/api/auth/me").json()
    assert me["name"] == "Asha Rao" and me["phone"] == "+919876543210" and me["shares_original_data"] is False
    assert open_signup(client(gw), 1).json()["email"] == "o1@x.io"         # the phone number is optional
    assert client(gw).get("/api/auth/config").json()["invite_required"] is False


def test_a_wrong_invite_is_still_refused_in_open_mode(gw, monkeypatch):
    monkeypatch.delenv("TELEMETRY_REQUIRE_INVITE", raising=False)
    assert open_signup(client(gw), invite="inv_nope").status_code == 403


def test_require_invite_switch_turns_open_signup_off(gw, monkeypatch):
    monkeypatch.setenv("TELEMETRY_REQUIRE_INVITE", "1")
    assert open_signup(client(gw)).status_code == 403
    assert client(gw).get("/api/auth/config").json()["invite_required"] is True


def test_name_is_required_and_phone_is_checked(gw, monkeypatch):
    monkeypatch.delenv("TELEMETRY_REQUIRE_INVITE", raising=False)
    c = client(gw)
    assert open_signup(c, name="").status_code == 422
    assert open_signup(c, name="   ").status_code == 422
    for bad in ("12", "abcdefghij", "+1 234 567 890 123 456 789", "<script>1234567</script>"):
        assert open_signup(c, phone=bad).status_code == 422, bad


def test_open_signup_is_rate_limited_per_address(gw, monkeypatch):
    monkeypatch.delenv("TELEMETRY_REQUIRE_INVITE", raising=False)
    from telemetry.accounts import SIGNUPS_PER_IP_HOUR
    codes = [open_signup(client(gw), i).status_code for i in range(SIGNUPS_PER_IP_HOUR + 1)]
    assert codes == [200] * SIGNUPS_PER_IP_HOUR + [429]
    inv = client(gw).post("/api/admin/invites", json={}, headers=ADMIN).json()["invite"]
    assert open_signup(client(gw), 99, invite=inv).status_code == 200      # an invite still works


def test_account_database_from_before_name_and_phone_is_upgraded(tmp_path):
    import sqlite3
    from telemetry.accounts import Accounts
    p = tmp_path / "accounts.db"
    with sqlite3.connect(p) as c:
        c.execute("CREATE TABLE users(id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, pw_hash TEXT NOT NULL, created TEXT NOT NULL, "
                  "disabled INTEGER NOT NULL DEFAULT 0, adopt_legacy INTEGER NOT NULL DEFAULT 0, notice_version INTEGER NOT NULL, notice_at TEXT NOT NULL)")
        c.execute("INSERT INTO users VALUES('u1','old@x.io','x','2026-01-01T00:00:00Z',0,0,1,'2026-01-01T00:00:00Z')")
    acc = Accounts(p)
    assert acc.user("u1")["name"] == "" and acc.user("u1")["phone"] == ""
    Accounts(p)                                                              # opening it again changes nothing
