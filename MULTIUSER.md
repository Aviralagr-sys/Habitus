# Multi-user login (invite optional)

`telemetry.gateway` is the front door (the watchdog's `server` job now runs it). The hash-frozen `server.py` is unchanged.

## How it works
* **Separate data per user.** Each account gets its own folder `server_data/users/<id>/` with its own `telemetry.db` and
  `telemetry_context.db`, served by its own server instance. A request signed in as user A can only ever open A's files.
  (The requirements asked for both "shared database, different entries" and "different database for each user"; separate databases
  were built because they isolate by construction. One shared file with an `owner_id` column is possible but needs a change
  to every query in the frozen server.)
* **Sign-up asks for an email, a name (required), a phone number (optional) and a password; an invite code is optional.** Without one,
  an account is created if the address has made fewer than 5 sign-ups this hour. Set `TELEMETRY_REQUIRE_INVITE=1` to make invites
  mandatory again. A code that is typed in must be valid. The name and phone number are kept with the account (shown to the
  administrator and in the account's own export) and are covered by the sign-up privacy notice (version 3).
* **Invites.** `POST /api/admin/invites` with the admin key (header `X-API-Key`) returns a one-time code
  valid 7 days. Body `{"note":"for Sam","adopt_legacy":false}`. `adopt_legacy:true` makes that account share the
  original `server_data` folder (use it once, for yourself, so your existing laptop data appears under your login).
* **Login = email + password** (scrypt hash). 5 wrong tries per email or 30 per address in 15 minutes locks sign-in for 15 minutes.
  Sessions: HttpOnly, SameSite=Strict cookie; 12 h idle / 14 days absolute; stored only as a hash.
* **Recovery:** 10 one-time codes shown at sign-up (and regenerable with the password). One code resets the password and signs out all sessions.
  There is no email service, so lose both password and codes = ask the administrator (disable + new invite).
* **Device keys** `cop_dev_<id>_<secret>`: created in the dashboard (Account), shown once, can only send data
  (telemetry, events, context/activity/security ingest). They cannot read anything. Revocable.
* **Admin key** (`server_data/api_key.txt`) still works exactly as before for the original data and for invites/users.
  Old `peer_...` keys keep working; a warning is logged after 30 days from first multi-user start. Set
  `TELEMETRY_REJECT_LEGACY_KEYS=1` to refuse them after the window.
* **CSRF:** cookie requests that change data must carry `X-Requested-With: chronos` and not be cross-site.
* **TLS:** the local jobs use plain HTTP on 127.0.0.1:8765 (never leaves the computer). Any other bind address
  (`bind_host` in `server_data/services.json`, e.g. `0.0.0.0`) is served **only over HTTPS on port 8766** and refuses to
  start without a certificate: `python tools/make_cert.py <your LAN IP or name>` writes `server_data/tls/cert.pem` and `key.pem`.
  It is self-signed: browsers warn once; install `cert.pem` as trusted on each computer to remove the warning.
* **Retention:** samples 90 days (monitor); sign-in attempts 30 days; audit log 1 year; expired sessions and old unused invites purged at start.
  Users can export (zip of their databases) or delete their account and data any time.
* **Legal:** the privacy notice is a plain summary and says so; have a qualified lawyer review it before inviting anyone else.

## Added in the hardening pass
* Admin panel (sign in with the admin key, open the key page): create invites, list people, disable/enable accounts.
* Change password (other sessions end). Per-user rate limit (1200 requests/min), 5 MB request cap, `Cache-Control: no-store` on
  API replies, HSTS and Secure cookies over HTTPS.
* Hourly maintenance: expired sessions/invites, old context rows per user, a daily copy of `accounts.db` in `server_data/backups/` (7 kept).
* The monitor now deletes samples older than `--keep-days` (default 90) for the original data and for every user folder
  (this was missing before: the purge function existed but nothing called it), and builds each user's analytics models.
* Agents on other computers over self-signed HTTPS: set `REQUESTS_CA_BUNDLE` to the server's `cert.pem`.

## Production pass
* **Email reset** (optional): set `TELEMETRY_SMTP_*` and `TELEMETRY_PUBLIC_URL`; the sign-in box then offers "Email me a link"
  (30-minute single-use link, 5 requests per 15 minutes per address, same answer whether or not the email exists). Recovery codes keep working.
* **Lockout:** 5 wrong tries lock only that email *from that address*; 30 from anywhere lock the account for 15 minutes (distributed guessing).
* **Real certificate:** see `DEPLOY.md` (Docker + Caddy, automatic HTTPS, `--behind-proxy`). Cookies become `__Host-` prefixed over HTTPS.
* **Limits:** streamed uploads are capped at 5 MB, each user at `TELEMETRY_USER_QUOTA_MB` (default 2048; writes get 507 over quota, reads still work).
* **Admin actions** (create invite, disable/enable user) are written to the audit log.

## Known limits
* Per-user analytics models are built by the monitor every ~20 minutes once a user has live devices; until then that page is empty.
* No email: no verification, no emailed resets. No admin web page: invites/users are API calls (see above).
* Service logs (`/api/logs/service`) are administrator-only.
