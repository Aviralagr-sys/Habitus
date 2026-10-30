# Deploying: Vercel (frontend) + Docker (backend)

Vercel Hobby cannot run the backend: no persistent disk, containers scale to zero,
Blob storage is 1 GB (the "10 GB" is download transfer), and Hobby is non-commercial.

1. Backend: run `deploy/docker-compose.yml` on any host with a persistent volume
   (VPS, Fly.io + volume, Railway, Oracle free). Set DOMAIN etc. in `deploy/.env`.
   `docker compose -f deploy/docker-compose.yml up -d --build`
2. Edit `vercel.json`: replace YOUR-BACKEND-HOST with the backend's HTTPS host.
   Vercel then proxies `/api/*`, so browser cookies stay same-origin.
3. Import the repo in Vercel (root directory = repo root). Deploy.
   **Known limit of this path:** Vercel sends the visitor's address in `X-Forwarded-For` and `X-Real-IP`, but Caddy ignores both from a peer it does not trust, and Vercel publishes no address ranges to trust. So the backend sees Vercel's address for every browser visitor: the per-address sign-in lockout (30 failures in 15 minutes) and the sign-up cap (5 per hour) are shared by all visitors, one person can lock everyone out of signing in for 15 minutes, and the logged addresses are Vercel's, not the visitor's. The per-account lockouts still protect each password. Agents are not affected (they connect straight to the backend). Fixing it needs Vercel to attach a secret header that the gateway checks before it believes `X-Real-IP` (see `docs/PREDEPLOY_HARDENING.md`, section 4.3); that is not built or tested yet.
 The dashboard polls about 9 API requests every 15 seconds per open tab. Each goes through Vercel and, on the Hobby plan, counts toward 1,000,000 CDN requests a month (one tab left open all month is about 780,000); when a Hobby limit is exceeded the project is paused for up to 30 days. Hobby is also restricted to non-commercial, personal use. Check the usage page after the first week, or use the Pro plan for anything shared with other people.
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

## Free of charge: Vercel Hobby + Oracle Always Free + DuckDNS
Everything here is free, with limits (checked October 2026; plans change):
* **Backend VM:** Oracle Cloud Always Free, Ampere A1 (Arm), up to 2 OCPUs and 12 GB of memory, 200 GB of disk, created in your home region (choose Mumbai or Hyderabad when you sign up; it cannot be changed). Oracle may reclaim an instance that stays under 20% CPU, network and memory for 7 days, so back up the volume and check the instance weekly. The image has only been built on x86 so far; if the Arm build fails, send the error.
* **Name and certificate:** a free DuckDNS name (`yourname.duckdns.org`) pointed at the VM's public IP. Caddy then gets a Let's Encrypt certificate by itself (ports 80 and 443 must be open in Oracle's security list and in the VM's firewall).
* **Dashboard:** Vercel Hobby (1,000,000 CDN requests a month, personal and non-commercial use only). A visible dashboard tab polls every 15 s (about 9 requests), a background tab every 60 s.
* Then follow the checklist above with `https://yourname.duckdns.org` as the backend host.

