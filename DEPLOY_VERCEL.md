# Deploying: Vercel (frontend) + Docker (backend)

Vercel Hobby cannot run the backend: no persistent disk, containers scale to zero,
Blob storage is 1 GB (the "10 GB" is download transfer), and Hobby is non-commercial.

1. Backend: run `deploy/docker-compose.yml` on any host with a persistent volume
   (VPS, Fly.io + volume, Railway, Oracle free). Set DOMAIN etc. in `deploy/.env`.
   `docker compose -f deploy/docker-compose.yml up -d --build`
2. Edit `vercel.json`: replace YOUR-BACKEND-HOST with the backend's HTTPS host.
   Vercel then proxies `/api/*`, so browser cookies stay same-origin.
3. Import the repo in Vercel (root directory = repo root). Deploy.
   Vercel's rewrite means Caddy sees Vercel's address, not the visitor's, so the per-address sign-in lockout counts visitors together; the per-account lockouts still protect each user. To get real addresses, add Vercel's published ranges to Caddy's `trusted_proxies` (see `docs/PREDEPLOY_HARDENING.md`, section 4.3).
4. Agents post straight to `https://YOUR-BACKEND-HOST/api/telemetry` (not via Vercel,
   which would add proxy limits).
5. Back up the `/data` volume (the app also writes daily DB backups inside it).

## Deploy checklist (everything below is scripted)
Backend host (Docker + persistent volume):
1. `cp deploy/.env.example deploy/.env` and fill DOMAIN, TELEMETRY_PUBLIC_URL (+ SMTP optional).
2. `./deploy/deploy.sh https://api.yourdomain.com`  (sets vercel.json, runs preflight, builds, starts, health-checks)
   - Fly.io alternative: `deploy/fly.toml` (UNTESTED: Fly volumes are root-owned, the image runs as uid 10001; if writes fail, run the Fly machine as root).
Frontend:
3. `npm i -g vercel && vercel login && vercel --prod` (login is interactive, done by the account owner).
4. `python deploy/preflight.py` must print `preflight ok` before either step.
