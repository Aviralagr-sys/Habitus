"""User accounts for the multi-user dashboard: invites, email + password login, one-time recovery codes,
server-side sessions and per-device ingest keys. Everything lives in server_data/accounts.db.

Secrets are never stored: passwords are scrypt hashes, session ids / recovery codes / device-key secrets are
stored as SHA-256 of a high-entropy random value (so a leaked database cannot be replayed)."""
from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

SESSION_DAYS = 14          # absolute lifetime
SESSION_IDLE_HOURS = 12    # sliding idle timeout
INVITE_DAYS = 7
RECOVERY_CODES = 10
MAX_FAILS_EMAIL = 5        # per email+address pair, per 15 minutes
MAX_FAILS_EMAIL_ANY = 30   # per email from anywhere: stops a distributed guess without letting one stranger lock you out
MAX_FAILS_IP = 30
FAIL_WINDOW_MIN = 15
AUDIT_KEEP_DAYS = 365      # retention: audit log 1y, login attempts 30d, expired sessions/invites on purge
ATTEMPT_KEEP_DAYS = 30
NOTICE_VERSION = 3          # 2: says the name and phone number given at sign-up are kept; 3: says internet addresses are logged and outlive the account
SIGNUPS_PER_IP_HOUR = 5    # signing up without an invite is open to anyone who can reach the server, so it is rate limited
DEVICE_PREFIX = "cop_dev_"
_EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")
_SCRYPT = dict(n=2 ** 14, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32)

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id TEXT PRIMARY KEY, email TEXT NOT NULL UNIQUE, pw_hash TEXT NOT NULL, created TEXT NOT NULL,
  disabled INTEGER NOT NULL DEFAULT 0, adopt_legacy INTEGER NOT NULL DEFAULT 0,
  notice_version INTEGER NOT NULL, notice_at TEXT NOT NULL,
  name TEXT NOT NULL DEFAULT '', phone TEXT NOT NULL DEFAULT '');
CREATE TABLE IF NOT EXISTS invites(
  code_hash TEXT PRIMARY KEY, created TEXT NOT NULL, expires TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
  adopt_legacy INTEGER NOT NULL DEFAULT 0, used_by TEXT, used_at TEXT);
CREATE TABLE IF NOT EXISTS recovery_codes(
  user_id TEXT NOT NULL, code_hash TEXT NOT NULL, used_at TEXT, PRIMARY KEY(user_id, code_hash));
CREATE TABLE IF NOT EXISTS sessions(
  sid_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, created TEXT NOT NULL, last_seen TEXT NOT NULL, expires TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS device_keys(
  key_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, secret_hash TEXT NOT NULL, label TEXT NOT NULL,
  created TEXT NOT NULL, last_used TEXT, revoked INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS login_attempts(ts TEXT NOT NULL, email TEXT NOT NULL, ip TEXT NOT NULL, ok INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit_log(ts TEXT NOT NULL, user_id TEXT, event TEXT NOT NULL, ip TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS reset_tokens(token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires TEXT NOT NULL, used_at TEXT);
CREATE TABLE IF NOT EXISTS meta(k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""


class AuthError(Exception):
    def __init__(self, status: int, msg: str):
        super().__init__(msg)
        self.status, self.msg = status, msg


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(d: datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def _sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def hash_password(pw: str) -> str:
    salt = secrets.token_bytes(16)
    return f"scrypt${salt.hex()}${hashlib.scrypt(pw.encode(), salt=salt, **_SCRYPT).hex()}"


def verify_password(pw: str, stored: str) -> bool:
    try:
        _, salt, h = stored.split("$")
        return hmac.compare_digest(hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), **_SCRYPT), bytes.fromhex(h))
    except Exception:
        return False


_DUMMY = hash_password("not-a-real-account")   # unknown emails cost the same time as wrong passwords


def norm_email(e: str) -> str:
    e = (e or "").strip().lower()
    if len(e) > 254 or not _EMAIL.match(e):
        raise AuthError(422, "enter a valid email address")
    return e


def clean_name(n: str) -> str:
    n = " ".join((n or "").split())
    if not 1 <= len(n) <= 100 or any(ord(ch) < 32 for ch in n):
        raise AuthError(422, "enter your name (up to 100 characters)")
    return n


def clean_phone(p: str) -> str:
    """Optional. Digits with an optional leading +, spaces, dashes and brackets; 7 to 15 digits."""
    p = (p or "").strip()
    if not p:
        return ""
    digits = re.sub(r"\D", "", p)
    if not re.fullmatch(r"\+?[0-9 ()\-]{7,30}", p) or not 7 <= len(digits) <= 15:
        raise AuthError(422, "enter a valid phone number, or leave it empty")
    return ("+" if p.startswith("+") else "") + digits


def check_password(pw: str) -> None:
    if not isinstance(pw, str) or not 10 <= len(pw) <= 200:
        raise AuthError(422, "password must be 10 to 200 characters")


def invite_required() -> bool:
    return os.environ.get("TELEMETRY_REQUIRE_INVITE", "").strip().lower() in ("1", "true", "yes", "on")


class Accounts:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._c() as c:
            c.executescript(SCHEMA)
            have = {r[1] for r in c.execute("PRAGMA table_info(users)")}
            for col in ("name", "phone"):       # accounts made before sign-up asked for them
                if col not in have:
                    c.execute(f"ALTER TABLE users ADD COLUMN {col} TEXT NOT NULL DEFAULT ''")
            c.execute("INSERT OR IGNORE INTO meta VALUES('created', ?)", (_iso(_now()),))

    def _c(self) -> sqlite3.Connection:
        c = sqlite3.connect(self.path, timeout=30)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        return c

    # ---- audit / rate limit -------------------------------------------------------------------------------
    def audit(self, event: str, user_id: Optional[str] = None, ip: str = "", detail: str = "") -> None:
        with self._c() as c:
            c.execute("INSERT INTO audit_log VALUES(?,?,?,?,?)", (_iso(_now()), user_id, event, ip, detail[:200]))

    def _throttle(self, c, email: str, ip: str) -> None:
        since = _iso(_now() - timedelta(minutes=FAIL_WINDOW_MIN))
        pair = c.execute("SELECT COUNT(*) FROM login_attempts WHERE ok=0 AND ts>? AND email=? AND ip=?", (since, email, ip)).fetchone()[0]
        by_mail = c.execute("SELECT COUNT(*) FROM login_attempts WHERE ok=0 AND ts>? AND email=?", (since, email)).fetchone()[0]
        by_ip = c.execute("SELECT COUNT(*) FROM login_attempts WHERE ok=0 AND ts>? AND ip=?", (since, ip)).fetchone()[0]
        if pair >= MAX_FAILS_EMAIL or by_mail >= MAX_FAILS_EMAIL_ANY or by_ip >= MAX_FAILS_IP:
            raise AuthError(429, "too many attempts; wait 15 minutes and try again")

    def _attempt(self, c, email: str, ip: str, ok: bool) -> None:
        c.execute("INSERT INTO login_attempts VALUES(?,?,?,?)", (_iso(_now()), email, ip, int(ok)))

    # ---- invites ------------------------------------------------------------------------------------------
    def create_invite(self, note: str = "", adopt_legacy: bool = False, days: int = INVITE_DAYS) -> str:
        code = "inv_" + secrets.token_urlsafe(18)
        with self._c() as c:
            c.execute("INSERT INTO invites(code_hash,created,expires,note,adopt_legacy) VALUES(?,?,?,?,?)",
                      (_sha(code), _iso(_now()), _iso(_now() + timedelta(days=days)), note[:100], int(adopt_legacy)))
        self.audit("invite_created", detail=note[:100])
        return code

    def list_invites(self) -> list:
        with self._c() as c:
            return [dict(r) for r in c.execute(
                "SELECT created,expires,note,adopt_legacy,used_at FROM invites ORDER BY created DESC LIMIT 200")]

    # ---- signup / recovery codes --------------------------------------------------------------------------
    def _new_codes(self, c, user_id: str) -> list:
        c.execute("DELETE FROM recovery_codes WHERE user_id=?", (user_id,))
        codes = []
        for _ in range(RECOVERY_CODES):
            raw = secrets.token_hex(5)                       # 40 bits each; hashed, single use, rate limited
            codes.append(f"{raw[:5]}-{raw[5:]}")
            c.execute("INSERT INTO recovery_codes(user_id,code_hash) VALUES(?,?)", (user_id, _sha(codes[-1])))
        return codes

    def signup(self, email: str, password: str, invite: str, accept_notice: bool, ip: str = "", name: str = "", phone: str = "") -> tuple:
        """An invite code is optional unless TELEMETRY_REQUIRE_INVITE=1; a code that is given must be valid."""
        email = norm_email(email)
        name, phone = clean_name(name), clean_phone(phone)
        check_password(password)
        if not accept_notice:
            raise AuthError(422, "you must accept the privacy notice")
        invite = (invite or "").strip()
        uid, pw = secrets.token_hex(8), hash_password(password)
        with self._c() as c:
            self._throttle(c, f"signup:{ip}", ip)
            row = None
            if invite or invite_required():
                row = c.execute("SELECT * FROM invites WHERE code_hash=?", (_sha(invite),)).fetchone()
                if not row or row["used_at"] or row["expires"] < _iso(_now()):
                    self._attempt(c, f"signup:{ip}", ip, False)
                    c.commit()
                    raise AuthError(403, "invalid or expired invite")
            else:
                since = _iso(_now() - timedelta(hours=1))
                if c.execute("SELECT COUNT(*) FROM audit_log WHERE event='signup' AND ip=? AND ts>?", (ip, since)).fetchone()[0] >= SIGNUPS_PER_IP_HOUR:
                    raise AuthError(429, "too many accounts created from this address; try again in an hour or use an invite code")
            try:
                c.execute("INSERT INTO users(id,email,pw_hash,created,disabled,adopt_legacy,notice_version,notice_at,name,phone) VALUES(?,?,?,?,0,?,?,?,?,?)",
                          (uid, email, pw, _iso(_now()), row["adopt_legacy"] if row else 0, NOTICE_VERSION, _iso(_now()), name, phone))
            except sqlite3.IntegrityError:
                raise AuthError(409, "that email is already registered")
            if row:
                c.execute("UPDATE invites SET used_by=?, used_at=? WHERE code_hash=?", (uid, _iso(_now()), row["code_hash"]))
            codes = self._new_codes(c, uid)
        self.audit("signup", uid, ip)
        return uid, codes

    def regenerate_codes(self, user_id: str, password: str) -> list:
        u = self.user(user_id)
        if not u or not verify_password(password, u["pw_hash"]):
            raise AuthError(403, "wrong password")
        with self._c() as c:
            codes = self._new_codes(c, user_id)
        self.audit("recovery_codes_regenerated", user_id)
        return codes

    def change_password(self, user_id: str, old: str, new: str, keep_sid: str = "") -> None:
        check_password(new)
        u = self.user(user_id)
        if not u or not verify_password(old or "", u["pw_hash"]):
            raise AuthError(403, "wrong password")
        with self._c() as c:
            c.execute("UPDATE users SET pw_hash=? WHERE id=?", (hash_password(new), user_id))
            c.execute("DELETE FROM sessions WHERE user_id=? AND sid_hash<>?", (user_id, _sha(keep_sid)))   # other sessions end
        self.audit("password_changed", user_id)

    def start_reset(self, email: str, ip: str = "") -> Optional[tuple]:
        """Emailed reset link. Returns (email, token) for a real account, None otherwise (callers answer the same either way)."""
        email = norm_email(email)
        with self._c() as c:
            self._throttle(c, f"reset:{email}", ip)
            self._attempt(c, f"reset:{email}", ip, False)        # every request counts: 5 per 15 min per address
            u = c.execute("SELECT id FROM users WHERE email=? AND disabled=0", (email,)).fetchone()
            if not u:
                return None
            tok = "rst_" + secrets.token_urlsafe(32)
            c.execute("INSERT INTO reset_tokens VALUES(?,?,?,NULL)", (_sha(tok), u["id"], _iso(_now() + timedelta(minutes=30))))
        self.audit("reset_requested", u["id"], ip)
        return email, tok

    def finish_reset(self, token: str, new_password: str, ip: str = "") -> None:
        check_password(new_password)
        with self._c() as c:
            self._throttle(c, f"resettoken:{ip}", ip)
            r = c.execute("SELECT * FROM reset_tokens WHERE token_hash=?", (_sha(token or ""),)).fetchone()
            if not r or r["used_at"] or r["expires"] < _iso(_now()):
                self._attempt(c, f"resettoken:{ip}", ip, False)
                c.commit()
                raise AuthError(403, "this reset link is invalid or has expired")
            c.execute("UPDATE reset_tokens SET used_at=? WHERE token_hash=?", (_iso(_now()), r["token_hash"]))
            c.execute("UPDATE users SET pw_hash=? WHERE id=?", (hash_password(new_password), r["user_id"]))
            c.execute("DELETE FROM sessions WHERE user_id=?", (r["user_id"],))
        self.audit("reset_done", r["user_id"], ip)

    def recover(self, email: str, code: str, new_password: str, ip: str = "") -> int:
        email = norm_email(email)
        check_password(new_password)
        with self._c() as c:
            self._throttle(c, email, ip)
            u = c.execute("SELECT id FROM users WHERE email=? AND disabled=0", (email,)).fetchone()
            ok = False
            if u:
                cur = c.execute("UPDATE recovery_codes SET used_at=? WHERE user_id=? AND code_hash=? AND used_at IS NULL",
                                (_iso(_now()), u["id"], _sha((code or "").strip().lower())))
                ok = cur.rowcount == 1
            self._attempt(c, email, ip, ok)
            if not ok:
                c.commit()
                raise AuthError(403, "invalid recovery code")
            c.execute("UPDATE users SET pw_hash=? WHERE id=?", (hash_password(new_password), u["id"]))
            c.execute("DELETE FROM sessions WHERE user_id=?", (u["id"],))          # a recovered account drops every session
            left = c.execute("SELECT COUNT(*) FROM recovery_codes WHERE user_id=? AND used_at IS NULL", (u["id"],)).fetchone()[0]
        self.audit("recovered", u["id"], ip)
        return left

    # ---- login / sessions ---------------------------------------------------------------------------------
    def login(self, email: str, password: str, ip: str = "") -> tuple:
        email = (email or "").strip().lower()[:254]
        with self._c() as c:
            self._throttle(c, email, ip)
            u = c.execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
            ok = verify_password(password or "", u["pw_hash"] if u else _DUMMY) and u is not None and not u["disabled"]
            self._attempt(c, email, ip, ok)
            if not ok:
                c.commit()
                raise AuthError(401, "wrong email or password")
            sid = secrets.token_urlsafe(32)
            now = _now()
            c.execute("INSERT INTO sessions VALUES(?,?,?,?,?)",
                      (_sha(sid), u["id"], _iso(now), _iso(now), _iso(now + timedelta(days=SESSION_DAYS))))
        self.audit("login", u["id"], ip)
        return sid, u["id"]

    def session_user(self, sid: str) -> Optional[sqlite3.Row]:
        if not sid:
            return None
        h, now = _sha(sid), _now()
        with self._c() as c:
            s = c.execute("SELECT * FROM sessions WHERE sid_hash=?", (h,)).fetchone()
            if not s or s["expires"] < _iso(now) or s["last_seen"] < _iso(now - timedelta(hours=SESSION_IDLE_HOURS)):
                if s:
                    c.execute("DELETE FROM sessions WHERE sid_hash=?", (h,))
                return None
            c.execute("UPDATE sessions SET last_seen=? WHERE sid_hash=?", (_iso(now), h))
            return c.execute("SELECT * FROM users WHERE id=? AND disabled=0", (s["user_id"],)).fetchone()

    def logout(self, sid: str) -> None:
        with self._c() as c:
            c.execute("DELETE FROM sessions WHERE sid_hash=?", (_sha(sid or ""),))

    def user(self, user_id: str) -> Optional[sqlite3.Row]:
        with self._c() as c:
            return c.execute("SELECT * FROM users WHERE id=?", (user_id,)).fetchone()

    def users(self) -> list:
        with self._c() as c:
            return [dict(r) for r in c.execute(
                "SELECT id,email,name,phone,created,disabled,adopt_legacy FROM users ORDER BY created")]

    def set_disabled(self, user_id: str, disabled: bool) -> bool:
        with self._c() as c:
            n = c.execute("UPDATE users SET disabled=? WHERE id=?", (int(disabled), user_id)).rowcount
            if disabled:
                c.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
        self.audit("user_disabled" if disabled else "user_enabled", user_id)
        return n == 1

    def delete_user(self, user_id: str, password: str) -> None:
        u = self.user(user_id)
        if not u or not verify_password(password or "", u["pw_hash"]):
            raise AuthError(403, "wrong password")
        with self._c() as c:
            for t in ("sessions", "device_keys", "recovery_codes"):
                c.execute(f"DELETE FROM {t} WHERE user_id=?", (user_id,))
            c.execute("DELETE FROM users WHERE id=?", (user_id,))
        self.audit("account_deleted", user_id)

    def my_records(self, user_id: str, email: str) -> dict:
        """What the account database keeps about this person besides the account row, so the data export is complete."""
        with self._c() as c:
            return {"audit_log": c.execute("SELECT ts, event, ip FROM audit_log WHERE user_id=? ORDER BY ts", (user_id,)).fetchall(),
                    "login_attempts": c.execute("SELECT ts, ip, ok FROM login_attempts WHERE email=? ORDER BY ts", (email,)).fetchall()}

    # ---- device keys (write-only ingest credentials) ------------------------------------------------------
    def create_device_key(self, user_id: str, label: str) -> str:
        key_id, secret = secrets.token_hex(4), secrets.token_urlsafe(32)
        with self._c() as c:
            n = c.execute("SELECT COUNT(*) FROM device_keys WHERE user_id=? AND revoked=0", (user_id,)).fetchone()[0]
            if n >= 25:
                raise AuthError(409, "too many active device keys; revoke one first")
            c.execute("INSERT INTO device_keys VALUES(?,?,?,?,?,NULL,0)",
                      (key_id, user_id, _sha(secret), (label or "device")[:60], _iso(_now())))
        self.audit("device_key_created", user_id, detail=label or "")
        return f"{DEVICE_PREFIX}{key_id}_{secret}"

    def device_key_user(self, key: str) -> Optional[str]:
        m = re.fullmatch(DEVICE_PREFIX + r"([0-9a-f]{8})_([A-Za-z0-9_-]{20,64})", key or "")
        if not m:
            return None
        with self._c() as c:
            r = c.execute("SELECT k.user_id,k.secret_hash FROM device_keys k JOIN users u ON u.id=k.user_id "
                          "WHERE k.key_id=? AND k.revoked=0 AND u.disabled=0", (m.group(1),)).fetchone()
            if not r or not hmac.compare_digest(r["secret_hash"], _sha(m.group(2))):
                return None
            c.execute("UPDATE device_keys SET last_used=? WHERE key_id=?", (_iso(_now()), m.group(1)))
            return r["user_id"]

    def list_device_keys(self, user_id: str) -> list:
        with self._c() as c:
            return [dict(r) for r in c.execute(
                "SELECT key_id,label,created,last_used,revoked FROM device_keys WHERE user_id=? ORDER BY created", (user_id,))]

    def revoke_device_key(self, user_id: str, key_id: str) -> bool:
        with self._c() as c:
            n = c.execute("UPDATE device_keys SET revoked=1 WHERE user_id=? AND key_id=?", (user_id, key_id)).rowcount
        self.audit("device_key_revoked", user_id, detail=key_id)
        return n == 1

    # ---- retention ----------------------------------------------------------------------------------------
    def purge(self) -> None:
        now = _now()
        with self._c() as c:
            c.execute("DELETE FROM sessions WHERE expires<?", (_iso(now),))
            c.execute("DELETE FROM invites WHERE expires<? AND used_at IS NULL", (_iso(now - timedelta(days=30)),))
            c.execute("DELETE FROM login_attempts WHERE ts<?", (_iso(now - timedelta(days=ATTEMPT_KEEP_DAYS)),))
            c.execute("DELETE FROM reset_tokens WHERE expires<?", (_iso(now - timedelta(days=1)),))
            c.execute("DELETE FROM audit_log WHERE ts<?", (_iso(now - timedelta(days=AUDIT_KEEP_DAYS)),))

    def created(self) -> datetime:
        with self._c() as c:
            return datetime.strptime(c.execute("SELECT v FROM meta WHERE k='created'").fetchone()[0], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
