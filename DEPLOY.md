# Deploying Habitus for real users

Two supported ways. Pick one.

## A. Public server (recommended): Docker + automatic HTTPS
1. A small Linux server (2 GB RAM, 20 GB disk), a domain name, ports 80 and 443 open.
2. `cp deploy/.env.example deploy/.env`, set `DOMAIN` and `TELEMETRY_PUBLIC_URL` (and SMTP if you want emailed resets).
3. `docker compose -f deploy/docker-compose.yml --env-file deploy/.env up -d --build`
4. Caddy fetches and renews a real certificate by itself: no browser warning, no `REQUESTS_CA_BUNDLE` needed for agents.
5. First run only: `docker compose -f deploy/docker-compose.yml exec app python -c "from pathlib import Path; from telemetry.accounts import Accounts; print(Accounts(Path('/data/accounts.db')).create_invite('owner'))"` prints your first invite.
   The admin key is in the volume: `docker compose ... exec app cat /data/api_key.txt` (keep it private; it is the master key).
6. Open `https://<your domain>`, choose **Create account**, give your name (and optionally phone), paste the invite if you have one (it is optional unless `TELEMETRY_REQUIRE_INVITE=1`), save the recovery codes. Only an account made with the owner invite from step 5 shares the original data.
7. The `monitor` service in the same compose file runs alerts, per-user analytics and the 90-day cleanup. Check it: `docker compose ... logs monitor`.

## B. A private network
`python tools/make_cert.py <LAN IP or name>`, set `bind_host` to `0.0.0.0` in `server_data/services.json`; HTTPS is served on port 8766
(plain HTTP stays on 127.0.0.1 for the local jobs). Self-signed: install `cert.pem` on each computer, and set `REQUESTS_CA_BUNDLE`
to it for agents.

## Behind a proxy: trust only the proxy
`deploy/docker-compose.yml` sets `FORWARDED_ALLOW_IPS` to the private Docker ranges so the app believes the address and `https` that Caddy reports. Without it the session cookie loses `Secure`/`__Host-` and every visitor shares one address in the sign-in lockout. Do not change it to `*`: uvicorn would then believe the leftmost `X-Forwarded-For` entry, which a client can write. If you run the app behind another proxy, set it to that proxy's address or network, and never publish the app's own port. After the first start, check once: `curl -H "X-Forwarded-For: 6.6.6.6" https://<domain>/api/health`, then confirm the recorded address is yours (details: `docs/PREDEPLOY_HARDENING.md`, section 4.3).

## Operating it
* **Backups:** the `chronos-data` volume holds everything. Nightly: `docker run --rm -v chronos-data:/d -v $PWD:/b alpine tar czf /b/chronos-$(date +%F).tgz /d`; copy it off the server.
  `/data/backups/accounts-*.db` are the 7 latest copies of the account database.
* **Restore:** stop the app, untar into the volume, start it.
* **Update:** `git pull && docker compose ... up -d --build` (data is untouched).
* **Admin:** sign in with the admin key on the key page to invite people and disable accounts. Everything the admin does is in the audit log.
* **Disk:** each user is capped at `TELEMETRY_USER_QUOTA_MB`; samples older than 90 days are deleted daily.
* **Privacy notices:** the sign-up notice (v3: also says IP addresses are logged and kept after deletion) and the security notice (v3: the optional response actions, sealed evidence and every retention period). People who accepted an earlier version are asked again at their next sign-in. `docs/LEGAL_REVIEW_BRIEF.md` is the hand-over for the lawyer.
* **Before real users:** have a lawyer review the privacy notice (Settings text in `gateway.py`, `NOTICE`), publish contact details for data requests, and decide who may hold the admin key. Whoever controls the server can read every user's data files; say so to your users (the notice does) or encrypt the disk.
