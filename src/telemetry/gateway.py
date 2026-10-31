"""Multi-user front door. Wraps the (unchanged, hash-frozen) telemetry server.

* Every user gets their own data folder and database (server_data/users/<id>/), served by their own server
  instance, so one user's requests can only ever reach their own files.
* Browser users sign in with a session cookie; devices send data with write-only `cop_dev_...` keys; the shared
  admin key keeps working for the original single-user data and for creating invites.
* TLS: loopback is plain HTTP for the local jobs; any non-loopback bind is HTTPS only (tools/make_cert.py)."""
from __future__ import annotations

import argparse
import asyncio
import gc
import io
import logging
import os
import re
import secrets
import shutil
import smtplib
import ssl
import threading
import sqlite3
import tempfile
import time
import zipfile
from contextlib import closing
from datetime import timedelta
from email.message import EmailMessage
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qs

from fastapi import Depends, FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, Field

from telemetry.accounts import NOTICE_VERSION, Accounts, AuthError, _now, invite_required
from telemetry.server import _load_or_create_key, create_app

logger = logging.getLogger("telemetry.gateway")
COOKIE = "chronos_sid"
HOST_COOKIE = "__Host-chronos_sid"      # over HTTPS: bound to this exact host, cannot be set by a sibling subdomain


def sid_from(cookies) -> str:
    return cookies.get(HOST_COOKIE) or cookies.get(COOKIE) or ""


def cookie_name(https: bool) -> str:
    return HOST_COOKIE if https else COOKIE
LEGACY_DAYS = 30
DEVICE_ALLOWED = {  # what a device key may do: send data, read its own consent flags. Never read dashboards.
    ("POST", "/api/telemetry"), ("POST", "/api/ingest"), ("POST", "/api/events"), ("POST", "/api/context/ingest"),
    ("POST", "/api/activity/ingest"), ("POST", "/api/security/ingest"), ("GET", "/api/activity/consent"),
    ("GET", "/api/security/consent"), ("GET", "/api/health"),
    ("GET", "/api/security/agent/tasks"),      # the laptop asks for actions the owner approved for it; it can never propose or approve one
}
DEVICE_RESULT = re.compile(r"/api/security/agent/tasks/\d{1,9}/result")


def device_may(method: str, path: str) -> bool:
    return (method, path) in DEVICE_ALLOWED or (method == "POST" and DEVICE_RESULT.fullmatch(path) is not None)

SECURITY_HEADERS = [(b"x-content-type-options", b"nosniff"), (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"strict-origin-when-cross-origin"), (b"permissions-policy", b"camera=(), microphone=(), geolocation=()")]
CSP = (b"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; "
       b"connect-src 'self'; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'")
API_DOCS = ("/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect")
# server.py (frozen) passes ?limit= straight to SQLite on these, where -1 means "no limit": bound it here instead.
BOUNDED_LIMIT_PATHS = ("/api/process/", "/api/connections/", "/api/context/")
MAX_LIMIT = 5000

NOTICE = {
    "version": NOTICE_VERSION,
    "title": "Privacy notice",
    "text": (
        "This service stores the computer telemetry your devices send it (CPU, memory, disk, network, temperature, "
        "process and connection names, and, only if you switch them on, activity and security checks). Your data is kept in "
        "a database folder of its own that other users' requests cannot reach. Samples are deleted after 90 days; "
        "sign-in attempts after 30 days; the account audit log after one year. Both record the internet address (IP address) you connected from, "
        "and they are kept for those periods even after you delete your account. Your email is used to sign you in. "
        "The name and the optional phone number you give when you sign up are kept with your account so the administrator knows who it belongs to; "
        "they are not shared with anyone else. "
        "You can download everything or delete your account and your data at any time from Settings. "
        "Whoever runs this server (the administrator) can reach the server's files. "
        "This notice is a plain-language summary, not legal advice: before inviting people other than yourself, have a "
        "qualified lawyer review it against the privacy law that applies to you and them."
    ),
}


class SignupIn(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=200)
    invite: str = Field("", max_length=100)
    name: str = Field("", max_length=100)
    phone: str = Field("", max_length=30)
    accept_notice: bool = False


class LoginIn(BaseModel):
    email: str = Field(max_length=254)
    password: str = Field(max_length=200)


class RecoverIn(BaseModel):
    email: str = Field(max_length=254)
    recovery_code: str = Field(max_length=40)
    new_password: str = Field(max_length=200)


class ForgotIn(BaseModel):
    email: str = Field(max_length=254)


class ResetIn(BaseModel):
    token: str = Field(max_length=100)
    new_password: str = Field(max_length=200)


class PasswordIn(BaseModel):
    password: str = Field(max_length=200)


class ChangePwIn(BaseModel):
    old_password: str = Field(max_length=200)
    new_password: str = Field(max_length=200)


class DeviceKeyIn(BaseModel):
    label: str = Field(default="device", max_length=60)


class InviteIn(BaseModel):
    note: str = Field(default="", max_length=100)
    adopt_legacy: bool = False


def _csrf(request: Request) -> None:
    """Cookie sessions are ambient, so state-changing calls must prove they come from our own page."""
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    if request.headers.get("x-requested-with") != "chronos" or request.headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
        raise HTTPException(403, "cross-site request refused")


def _ip(request: Request) -> str:
    return request.client.host if request.client else ""


class _TooBig(Exception):
    pass


def dir_bytes(d: Path) -> int:
    return sum(f.stat().st_size for f in Path(d).rglob("*") if f.is_file())


def mail_configured() -> bool:
    return bool(os.environ.get("TELEMETRY_SMTP_HOST") and os.environ.get("TELEMETRY_PUBLIC_URL"))


def send_mail(to: str, subject: str, body: str) -> None:
    """Plain SMTP with STARTTLS (or SSL on port 465). Configure with TELEMETRY_SMTP_HOST/PORT/USER/PASSWORD/FROM."""
    m = EmailMessage()
    m["To"], m["Subject"] = to, subject
    m["From"] = os.environ.get("TELEMETRY_SMTP_FROM") or os.environ.get("TELEMETRY_SMTP_USER", "noreply@localhost")
    m.set_content(body)
    host, port = os.environ["TELEMETRY_SMTP_HOST"], int(os.environ.get("TELEMETRY_SMTP_PORT", "587"))
    ctx = ssl.create_default_context()      # smtplib's own default does not check the server certificate, so the password could be read by anyone in between
    with (smtplib.SMTP_SSL(host, port, timeout=20, context=ctx) if port == 465 else smtplib.SMTP(host, port, timeout=20)) as s:
        if port != 465:
            s.starttls(context=ctx)
        if os.environ.get("TELEMETRY_SMTP_USER"):
            s.login(os.environ["TELEMETRY_SMTP_USER"], os.environ.get("TELEMETRY_SMTP_PASSWORD", ""))
        s.send_message(m)


def create_gateway(data_dir: Path, admin_key: str = ""):
    data_dir = Path(data_dir)
    env_key = os.environ.get("TELEMETRY_ADMIN_KEY", "").strip()   # hosts without a shell (Render free) cannot read /data/api_key.txt
    if env_key and len(env_key) < 24:
        raise SystemExit("TELEMETRY_ADMIN_KEY is set but shorter than 24 characters; use a long random value")
    admin_key = admin_key or _load_or_create_key(data_dir, env_key or None)
    acc = Accounts(data_dir / "accounts.db")
    acc.purge()
    legacy_until = acc.created() + timedelta(days=LEGACY_DAYS)
    instances: dict = {}

    def user_dir(u) -> Path:
        return data_dir if u["adopt_legacy"] else data_dir / "users" / u["id"]

    def instance(d: Path):
        d = Path(d)
        if d not in instances:
            key = admin_key if d == data_dir else _load_or_create_key(d, None)
            instances[d] = (create_app(d, key) if d == data_dir else create_app(d, key, processed_dir=d / "processed"), key)
        return instances[d]

    def wipe(d: Path) -> None:
        """Windows keeps SQLite files locked until the connections are collected, so retry; leftovers go at next start."""
        for _ in range(5):
            instances.pop(d, None)
            gc.collect()
            shutil.rmtree(d, ignore_errors=True)
            if not d.exists():
                return
            time.sleep(0.5)

    known = {u["id"] for u in acc.users()}
    for d in (data_dir / "users").glob("*"):
        if d.is_dir() and d.name not in known:      # data of a deleted account that could not be removed earlier
            wipe(d)

    legacy_app, _ = instance(data_dir)
    front = FastAPI(title="Telemetry accounts")

    @front.exception_handler(AuthError)
    async def _auth_err(_r, e: AuthError):
        return JSONResponse({"detail": e.msg}, status_code=e.status)

    def me(request: Request):
        u = acc.session_user(sid_from(request.cookies))
        if not u:
            raise HTTPException(401, "not signed in")
        _csrf(request)
        return u

    def admin(x_api_key: str = Header(default="")):
        if not x_api_key or not secrets.compare_digest(x_api_key, admin_key):
            raise HTTPException(401, "admin key required")

    def set_cookie(request: Request, resp: Response, sid: str) -> None:
        resp.set_cookie(cookie_name(request.url.scheme == "https"), sid, max_age=14 * 86400, httponly=True, samesite="strict",
                        secure=request.url.scheme == "https", path="/")

    @front.get("/api/auth/notice")
    def notice():
        return NOTICE

    @front.post("/api/auth/signup")
    def signup(b: SignupIn, request: Request):
        _csrf(request)
        uid, codes = acc.signup(b.email, b.password, b.invite, b.accept_notice, _ip(request), b.name, b.phone)
        sid, _ = acc.login(b.email, b.password, _ip(request))
        resp = JSONResponse({"email": b.email.strip().lower(), "recovery_codes": codes})
        set_cookie(request, resp, sid)
        return resp

    @front.post("/api/auth/login")
    def login(b: LoginIn, request: Request):
        _csrf(request)
        sid, _ = acc.login(b.email, b.password, _ip(request))
        resp = JSONResponse({"ok": True})
        set_cookie(request, resp, sid)
        return resp

    @front.post("/api/auth/logout")
    def logout(request: Request):
        _csrf(request)
        acc.logout(sid_from(request.cookies))
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(cookie_name(request.url.scheme == "https"), path="/", secure=request.url.scheme == "https")
        return resp

    @front.get("/api/auth/me")
    def whoami(u=Depends(me)):
        return {"email": u["email"], "name": u["name"], "phone": u["phone"], "id": u["id"], "created": u["created"], "shares_original_data": bool(u["adopt_legacy"])}

    @front.get("/api/auth/config")
    def config():
        return {"email_reset": mail_configured(), "invite_required": invite_required()}

    @front.post("/api/auth/forgot")
    def forgot(b: ForgotIn, request: Request):
        _csrf(request)
        r = acc.start_reset(b.email, _ip(request))
        if r and mail_configured():
            link = os.environ["TELEMETRY_PUBLIC_URL"].rstrip("/") + "/#/reset?token=" + r[1]
            threading.Thread(target=lambda: _try_mail(r[0], link), daemon=True).start()
        return {"ok": True, "note": "if that email has an account and email is set up, a link was sent"}   # same answer either way

    def _try_mail(to: str, link: str) -> None:
        try:
            send_mail(to, "Reset your Habitus password",
                      f"Open this link within 30 minutes to choose a new password:\n\n{link}\n\nIf you did not ask for this, ignore this email.")
        except Exception:
            logger.exception("could not send reset email")

    @front.post("/api/auth/reset")
    def reset(b: ResetIn, request: Request):
        _csrf(request)
        acc.finish_reset(b.token, b.new_password, _ip(request))
        return {"ok": True}

    @front.post("/api/auth/recover")
    def recover(b: RecoverIn, request: Request):
        _csrf(request)
        left = acc.recover(b.email, b.recovery_code, b.new_password, _ip(request))
        return {"ok": True, "recovery_codes_left": left}

    @front.post("/api/auth/password")
    def change_pw(b: ChangePwIn, request: Request, u=Depends(me)):
        acc.change_password(u["id"], b.old_password, b.new_password, sid_from(request.cookies))
        return {"ok": True}

    @front.post("/api/auth/recovery-codes")
    def new_codes(b: PasswordIn, u=Depends(me)):
        return {"recovery_codes": acc.regenerate_codes(u["id"], b.password)}

    @front.get("/api/auth/device-keys")
    def list_keys(u=Depends(me)):
        return acc.list_device_keys(u["id"])

    @front.post("/api/auth/device-keys")
    def make_key(b: DeviceKeyIn, u=Depends(me)):
        return {"key": acc.create_device_key(u["id"], b.label), "note": "shown once; it can only send data for this account"}

    @front.delete("/api/auth/device-keys/{key_id}")
    def drop_key(key_id: str, u=Depends(me)):
        if not acc.revoke_device_key(u["id"], key_id):
            raise HTTPException(404, "no such key")
        return {"ok": True}

    @front.get("/api/auth/export")
    def export(u=Depends(me)):
        d, buf = user_dir(u), io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z, tempfile.TemporaryDirectory() as tmp:
            z.writestr("account.txt", f"email: {u['email']}\nname: {u['name']}\nphone: {u['phone']}\ncreated: {u['created']}\n")
            rec = acc.my_records(u["id"], u["email"])
            z.writestr("account_log.txt", "audit log (time, event, address):\n" + "".join(f"{r['ts']}  {r['event']}  {r['ip']}\n" for r in rec["audit_log"])
                       + "\nsign-in attempts (time, address, 1 = succeeded):\n" + "".join(f"{r['ts']}  {r['ip']}  {r['ok']}\n" for r in rec["login_attempts"]))
            for name in ("telemetry.db", "telemetry_context.db"):
                if (d / name).exists():
                    snap = Path(tmp) / name
                    src, dst = sqlite3.connect(d / name), sqlite3.connect(snap)
                    src.backup(dst)
                    src.close(), dst.close()
                    z.write(snap, name)
        acc.audit("export", u["id"])
        return Response(buf.getvalue(), media_type="application/zip",
                        headers={"Content-Disposition": 'attachment; filename="my-telemetry-export.zip"'})

    @front.delete("/api/auth/account")
    def delete_account(b: PasswordIn, u=Depends(me)):
        d, shared = user_dir(u), bool(u["adopt_legacy"])
        acc.delete_user(u["id"], b.password)
        if not shared:
            wipe(d)
        return {"ok": True, "data_deleted": not shared,
                "note": "this account shared the original data folder, which was kept" if shared else ""}

    @front.post("/api/admin/invites", dependencies=[Depends(admin)])
    def make_invite(b: InviteIn):
        return {"invite": acc.create_invite(b.note, b.adopt_legacy), "expires_days": 7}

    @front.get("/api/admin/status", dependencies=[Depends(admin)])
    def status():
        us = acc.users()
        return {**stats, "users": len(us), "users_disabled": sum(1 for u in us if u.get("disabled")),
                "open_invites": sum(1 for i in acc.list_invites() if not i.get("used_at")),
                "disk_bytes": {"users": sum(dir_bytes(d) for d in (data_dir / "users").glob("*") if d.is_dir()),
                               "legacy_db": (data_dir / "telemetry.db").stat().st_size if (data_dir / "telemetry.db").exists() else 0},
                "last_backup": max((p.name for p in (data_dir / "backups").glob("accounts-*.db")), default=None)}

    @front.get("/api/admin/invites", dependencies=[Depends(admin)])
    def invites():
        return acc.list_invites()

    @front.get("/api/admin/users", dependencies=[Depends(admin)])
    def users():
        return acc.users()

    @front.post("/api/admin/users/{uid}/disable", dependencies=[Depends(admin)])
    def disable(uid: str):
        if not acc.set_disabled(uid, True):
            raise HTTPException(404, "no such user")
        return {"ok": True}

    @front.post("/api/admin/users/{uid}/enable", dependencies=[Depends(admin)])
    def enable(uid: str):
        if not acc.set_disabled(uid, False):
            raise HTTPException(404, "no such user")
        return {"ok": True}

    front_paths = re.compile(r"^/api/(auth/|admin/(invites|users|status))")

    def _deny(status: int, msg: str):
        return JSONResponse({"detail": msg}, status_code=status)

    quota = int(float(os.environ.get("TELEMETRY_USER_QUOTA_MB", "2048")) * 1024 * 1024)
    sizes: dict = {}   # folder -> (checked at, bytes)

    def over_quota(d: Path) -> bool:
        at, n = sizes.get(d, (0.0, 0))
        if time.monotonic() - at > 60:
            n = dir_bytes(d)
            sizes[d] = (time.monotonic(), n)
        return quota > 0 and n > quota

    per_device = re.compile(r"^/api/(context|process|connections)/([^/]+)$")
    BACKUPS_PER_MIN = 3

    def device_known(d: Path, device: str) -> bool:
        try:
            with closing(sqlite3.connect(str(d / "telemetry.db"))) as c:
                return c.execute("SELECT 1 FROM devices WHERE device_id=?", (device,)).fetchone() is not None
        except sqlite3.Error:
            return False

    hits: dict = {}   # principal -> recent request times (sliding minute)
    RATE_PER_MIN, DEVICE_RATE_PER_MIN, MAX_BODY = 1200, 6000, 5 * 1024 * 1024

    def too_fast(who: str, limit: int = RATE_PER_MIN) -> bool:
        now, q = time.monotonic(), hits.setdefault(who, [])
        while q and now - q[0] > 60:
            q.pop(0)
        q.append(now)
        if len(hits) > 5000:
            hits.clear()
        return len(q) > limit

    async def _guarded(scope, receive, send):
        if scope["type"] == "http":
            inner_send = send

            async def send(msg):
                if msg["type"] == "http.response.start":
                    have = {k.lower() for k, _ in msg.get("headers", [])}
                    extra = [(b"cache-control", b"no-store")] if scope["path"].startswith("/api/") else []
                    for k, v in SECURITY_HEADERS:
                        if k not in have:
                            extra.append((k, v))
                    if scope["path"] == "/":
                        extra.append((b"content-security-policy", CSP))
                    if scope.get("scheme") == "https":
                        extra.append((b"strict-transport-security", b"max-age=31536000"))
                    msg = dict(msg, headers=list(msg.get("headers", [])) + extra)
                await inner_send(msg)

            if int(dict(scope["headers"]).get(b"content-length", b"0") or 0) > MAX_BODY:
                await _deny(413, "request too large")(scope, receive, send)
                return
            if scope["path"].startswith(BOUNDED_LIMIT_PATHS):
                for v in parse_qs(scope.get("query_string", b"").decode("latin-1"), keep_blank_values=True).get("limit", []):
                    if not re.fullmatch(r"[0-9]{1,4}", v) or not 1 <= int(v) <= MAX_LIMIT:
                        await _deny(422, f"limit must be 1 to {MAX_LIMIT}")(scope, receive, send)
                        return
        total, started, big = [0], [False], [False]

        async def capped():
            msg = await receive()
            if msg["type"] == "http.request":
                total[0] += len(msg.get("body", b""))
                if total[0] > MAX_BODY:        # streamed uploads have no content-length to check up front
                    big[0] = True
                    raise _TooBig()
            return msg

        async def mark(msg):
            if big[0]:
                return                       # the app's own "bad body" reply is replaced by our 413
            started[0] = started[0] or msg["type"] == "http.response.start"
            await send(msg)

        try:
            await _app(scope, capped, mark)
        except _TooBig:
            pass
        if big[0] and not started[0]:
            await _deny(413, "request too large")(scope, receive, send)

    async def _app(scope, receive, send):
        if scope["type"] == "lifespan":
            await legacy_app(scope, receive, send)
            return
        if scope["type"] != "http":
            await send({"type": "websocket.close", "code": 1008})
            return
        path, method = scope["path"], scope["method"]
        if path in API_DOCS and not secrets.compare_digest(dict(scope["headers"]).get(b"x-api-key", b"").decode("latin-1"), admin_key):
            await _deny(404, "Not Found")(scope, receive, send)      # the API map is for the administrator only
            return
        if front_paths.match(path):
            if path.startswith("/api/admin/") and method != "GET":
                acc.audit("admin_" + method.lower(), None, (scope.get("client") or ("",))[0], path)
            await front(scope, receive, send)
            return
        headers = [(k, v) for k, v in scope["headers"]]
        hd = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in headers}
        key = hd.get("x-api-key", "")
        target = legacy_app
        udir: Optional[Path] = None
        swap: Optional[str] = None            # the user's own internal key, substituted for whatever the client sent
        if key and secrets.compare_digest(key, admin_key):
            pass
        elif key.startswith("cop_dev_"):
            uid = acc.device_key_user(key)
            u = acc.user(uid) if uid else None
            if not u:
                await _deny(401, "bad api key")(scope, receive, send)
                return
            if not device_may(method, path):
                await _deny(403, "device keys can only send data")(scope, receive, send)
                return
            target, swap, udir = instance(user_dir(u))[0], instance(user_dir(u))[1], user_dir(u)
        elif key:
            if key.startswith("peer_"):
                if _now() > legacy_until:
                    logger.warning("legacy peer key used after its %d-day window (until %s); replace it with a device key",
                                   LEGACY_DAYS, legacy_until.date())
                    if os.environ.get("TELEMETRY_REJECT_LEGACY_KEYS") == "1":
                        await _deny(401, "legacy key expired; create a device key")(scope, receive, send)
                        return
        else:
            ck = SimpleCookie(hd.get("cookie", ""))
            sid = sid_from({k: m.value for k, m in ck.items()})
            u = acc.session_user(sid) if sid else None
            if u:
                if method not in ("GET", "HEAD", "OPTIONS") and (
                        hd.get("x-requested-with") != "chronos" or hd.get("sec-fetch-site", "same-origin") not in ("same-origin", "none")):
                    await _deny(403, "cross-site request refused")(scope, receive, send)
                    return
                target, swap, udir = instance(user_dir(u))[0], instance(user_dir(u))[1], user_dir(u)
        if udir is not None and udir != data_dir and method != "GET" and over_quota(udir):
            await _deny(507, "storage quota reached; delete old data or ask the administrator")(scope, receive, send)
            return
        # device uploads get their own bucket so a burst of agents can never lock the owner out of the dashboard
        dev = key.startswith("cop_dev_")
        if swap is not None and too_fast(swap + (":dev" if dev else ""), DEVICE_RATE_PER_MIN if dev else RATE_PER_MIN):
            await _deny(429, "too many requests")(scope, receive, send)
            return
        if udir is not None and udir != data_dir:
            m = per_device.match(path)
            if m and not device_known(udir, m.group(2)):
                await _deny(404, "unknown device")(scope, receive, send)      # never echo a name this user did not send
                return
            if method == "POST" and path == "/api/backup" and too_fast((swap or "") + ":backup", BACKUPS_PER_MIN):
                await _deny(429, "too many backups; try again in a minute")(scope, receive, send)
                return
        if target is not legacy_app and path == "/api/logs/service":   # reads the host's service logs: operator only
            await _deny(403, "service logs are for the administrator")(scope, receive, send)
            return
        if target is not legacy_app and path == "/api/events/import-simulated" and parse_qs(
                scope.get("query_string", b"").decode("latin-1"), keep_blank_values=True).get("labels_file"):
            await _deny(403, "choosing a file on the server is for the administrator")(scope, receive, send)    # server.py opens whatever path it is given
            return
        if swap is not None:
            headers = [(k, v) for k, v in headers if k.lower() != b"x-api-key"] + [(b"x-api-key", swap.encode())]
            scope = dict(scope, headers=headers)
        await target(scope, receive, send)


    stats = {"since": _now().isoformat(timespec="seconds"), "requests": 0, "status": {}, "errors_5xx": 0, "rejected_429": 0,
             "last_5xx": None}

    async def app(scope, receive, send):
        """Counts every request by status class so the administrator can see errors and throttling without log digging."""
        if scope["type"] != "http":
            await _guarded(scope, receive, send)
            return
        seen = [0]

        async def counting(msg):
            if msg["type"] == "http.response.start":
                seen[0] = msg["status"]
            await send(msg)

        try:
            await _guarded(scope, receive, counting)
        except Exception:
            seen[0] = seen[0] or 500
            logger.exception("unhandled error on %s %r", scope["method"], scope["path"])   # %r: a decoded %0a in the path must not forge a log line
            raise
        finally:
            code = seen[0] or 500
            stats["requests"] += 1
            k = f"{code // 100}xx"
            stats["status"][k] = stats["status"].get(k, 0) + 1
            if code == 429:
                stats["rejected_429"] += 1
            if code >= 500:
                stats["errors_5xx"] += 1
                stats["last_5xx"] = {"at": _now().isoformat(timespec="seconds"), "path": scope["path"], "status": code}

    def maintain() -> None:
        """Hourly: expired sessions/invites, old context rows per user, a daily copy of accounts.db (7 kept) and of each user's telemetry.db (3 kept)."""
        from telemetry.server import purge_expired_context
        acc.purge()
        for d in (data_dir / "users").glob("*/telemetry_context.db"):
            purge_expired_context(d)
        for d in (data_dir / "users").glob("*/telemetry.db"):      # one copy a day per user, 3 kept
            ub = d.parent / "backups"
            ub.mkdir(exist_ok=True)
            ud = ub / f"telemetry-{_now():%Y%m%d}.db"
            if not ud.exists():
                src, dst = sqlite3.connect(d), sqlite3.connect(ud)
                try:
                    src.backup(dst)
                finally:
                    src.close(), dst.close()
                for old in sorted(ub.glob("telemetry-*.db"))[:-3]:
                    old.unlink(missing_ok=True)
        for ub in (data_dir / "users").glob("*/backups"):       # manual backups pile up: keep the newest 10 of each kind
            for kind in ("telemetry_backup_*.db", "context_backup_*.db"):
                for old in sorted(ub.glob(kind))[:-10]:
                    old.unlink(missing_ok=True)
        bdir = data_dir / "backups"
        bdir.mkdir(exist_ok=True)
        dest = bdir / f"accounts-{_now():%Y%m%d}.db"
        if not dest.exists():
            src, dst = sqlite3.connect(acc.path), sqlite3.connect(dest)
            src.backup(dst)
            src.close(), dst.close()
            for old in sorted(bdir.glob("accounts-*.db"))[:-7]:
                old.unlink(missing_ok=True)

    app.accounts, app.legacy_until, app.maintain = acc, legacy_until, maintain
    return app


def _loopback(h: str) -> bool:
    return h in ("127.0.0.1", "localhost", "::1")


def main(argv=None) -> None:
    import uvicorn
    ap = argparse.ArgumentParser(description="Multi-user telemetry server")
    ap.add_argument("--host", default=os.environ.get("TELEMETRY_BIND", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--tls-port", type=int, default=0, help="HTTPS port for non-loopback binds (default: port+1)")
    ap.add_argument("--data-dir", type=Path, default=Path("server_data"))
    ap.add_argument("--behind-proxy", action="store_true",
                    default=os.environ.get("TELEMETRY_BEHIND_PROXY") == "1",
                    help="a reverse proxy (Caddy/nginx) terminates HTTPS in front: serve plain HTTP on --host, trust X-Forwarded-*")
    ap.add_argument("--cert", type=Path, default=None)
    ap.add_argument("--cert-key", type=Path, default=None)
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    cert = a.cert or a.data_dir / "tls" / "cert.pem"
    ckey = a.cert_key or a.data_dir / "tls" / "key.pem"
    app = create_gateway(a.data_dir)

    def _maint():
        while True:
            try:
                app.maintain()
            except Exception:
                logger.exception("maintenance failed; will retry in an hour")
            time.sleep(3600)

    import threading
    threading.Thread(target=_maint, daemon=True).start()

    async def run():
        if a.behind_proxy:       # the proxy is the only thing that can reach this port (no published port, firewall)
            if not _loopback(a.host) and not os.environ.get("FORWARDED_ALLOW_IPS"):
                logger.warning("--behind-proxy on %s but FORWARDED_ALLOW_IPS is not set: X-Forwarded-* is trusted only from 127.0.0.1, so a proxy on another "
                               "address gets plain-HTTP session cookies and all visitors share one address in the sign-in lockout. If only the proxy can reach "
                               "this port, set FORWARDED_ALLOW_IPS to the proxy's address or network (not *: that trusts a client-written X-Forwarded-For). See docs/PREDEPLOY_HARDENING.md.", a.host)
            servers = [uvicorn.Server(uvicorn.Config(app, host=a.host, port=a.port, log_level="warning", server_header=False,
                                                     proxy_headers=True, forwarded_allow_ips=os.environ.get("FORWARDED_ALLOW_IPS", "127.0.0.1")))]
            await asyncio.gather(*(s.serve() for s in servers))
            return
        servers = [uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=a.port, log_level="warning", server_header=False))]
        if not _loopback(a.host):
            if cert.exists() and ckey.exists():
                servers.append(uvicorn.Server(uvicorn.Config(
                    app, host=a.host, port=a.tls_port or a.port + 1, log_level="warning", server_header=False,
                    ssl_certfile=str(cert), ssl_keyfile=str(ckey))))
            else:
                logger.error("bind host %s needs a TLS certificate (python tools/make_cert.py); serving this computer only", a.host)
        await asyncio.gather(*(s.serve() for s in servers))

    asyncio.run(run())


if __name__ == "__main__":
    main()
