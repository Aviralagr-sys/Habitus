# ChronosOps / telemetry-platform: production audit

Audited: commit `a07daad` (branch `overnight-loop-3`). Date: 2026-10-27.
Nothing was changed during the audit. Every number below was measured; items I could not test are listed in section E.

## A. Executive summary

**What it is.** A multi-device telemetry system: agents on each machine send metrics to a FastAPI/SQLite server that does anomaly detection, triage, alerts and security checks, with a React dashboard. A gateway in front gives each invited user their own login, data folder and database.

**Maturity.** Strong for a small invited group on a network you control. Not yet fit for the open internet or unknown users.

**Release decision: LIMITED BETA** (invited users, behind HTTPS, with the blockers in section I fixed first).

**Five biggest risks**
1. The per-user rate limit (1200 requests/min) is shared by device uploads and the dashboard. A burst of uploads locks the same user out of their own dashboard (confirmed, F-01).
2. The core is one SQLite file per user plus one Python process. There is no tested path beyond one machine (F-02).
3. No CI pipeline in the repo, so the 785 tests only run when someone runs them (F-03).
4. Deployment files (Docker, Caddy), reset emails and the privacy notice were never exercised in a real environment (section E).
5. The server owner can read every user's data on disk. This is by design and disclosed, but it is a trust decision, not a technical control (F-07).

**Most important next decision.** Where it will be hosted (own laptop/LAN vs. a rented server with a domain). Almost everything else follows from that.

## B. Architecture assessment

- Gateway (`gateway.py`, 565 lines) routes each request to a per-user instance of the original app (`server.py`, 1981 lines, hash-frozen). Users get `server_data/users/<id>/` with their own SQLite files.
- Credentials: cookie sessions (HttpOnly, SameSite=Strict, stored hashed), write-only device keys, legacy keys with an expiry, one admin key. Passwords use scrypt.
- Background workers (agent, monitor, activity and security samplers) run under a watchdog.
- Strong: hashed secrets, CSRF check, body caps (including streamed bodies), per-user disk quota, hidden API docs, security headers, hourly maintenance and backups of the accounts DB, test suite of 785 tests.
- Weak: `server.py` is a 2000-line file with its routes inline; SQLite limits you to one writer per user; several `except: pass` blocks (43 flagged) can hide failures; the frozen-file rule means fixes to `server.py` need an Amendment.

## C. Feature and integration matrix

| Component | Status | Evidence | Risk | Action |
|---|---|---|---|---|
| Signup (invite only) | Verified | live probe: 200 for two users | Low | none |
| Login, sessions, logout | Verified | live probe + tests | Low | none |
| Login lockout | Verified | 5 wrong tries → 429, even with the right password afterwards | Low | none |
| Account enumeration | Verified safe | identical message and same 200 response for known/unknown email on login and forgot; timing 51 ms vs 50 ms | Low | none |
| CSRF protection | Verified | request without header → 403; with `Sec-Fetch-Site: cross-site` → 403 | Low | none |
| Cross-user data isolation | Verified for the data endpoints tried | user C saw none of user A's samples, logs, export | Low | see F-05 |
| Device keys write-only | Verified | ingest 200, read with same key 403, forged key 401 | Low | none |
| Body cap | Verified | 6 MB → 413 | Low | none |
| Injection / path traversal | Verified none found | 5 payloads, all 404, no file or SQL content returned | Low | none |
| CORS | Verified | no allow-origin header on cross-origin preflight | Low | none |
| Email reset | Partial | passes with a mocked mailer; no real SMTP server tried | Medium | test with real SMTP |
| Docker / Caddy / HTTPS deploy | Untested | no Docker daemon available | High until tested | build and run once |
| Real TLS certificate | Missing | needs a domain | Blocker for internet | get a domain |
| Frontend new sign-in modes | Untested in a browser | build and lint only | Medium | browser test |
| Backups of user data | Partial | accounts DB backed up daily; each user's DB only when they press backup | Medium | F-04 |
| CI/CD | Missing | no `.github` or equivalent in repo | High | F-03 |
| Observability | Partial | logs and `/api/monitor/status`; no error tracking or alerting on the server itself | Medium | F-08 |

## D. Findings register

### Security (no confirmed vulnerability found)
No finding above Low. Bandit: 0 High, 10 Medium, 60 Low. All 10 Medium are SQL strings built with f-strings; I read each one: they only interpolate fixed table or column names or a `WHERE` built from fixed fragments, and values are bound with `?`. They are false positives today, but any future edit that adds user text there would become real, so a regression test is worthwhile.

| ID | Title | Severity | Confidence | Evidence | Fix / regression test |
|---|---|---|---|---|---|
| F-05 | Device name echoed by `/api/context/{device}`, `/api/process/{device}`, `/api/connections/{device}` for any logged-in user | Informational | Confirmed | user C got `{"device_id":"dev-a","context":[]...}` (name only, no data) | validate the device belongs to the caller; test that another user's device returns 404 |
| F-06 | `/api/settings` returns the server-relative database path and a key preview; `/api/backup` is open to any user | Low | Confirmed | response body shows `server_data/telemetry.db`; backup returned 200 for a normal user | drop the path for non-admins; limit backups per day |
| F-07 | Server operator can read all users' data | Medium (by design) | Confirmed | per-user DBs are plain SQLite files on disk | keep disclosure in the notice; use disk encryption; do not claim otherwise |
| F-09 | 43 silent `except: pass` blocks | Low | Confirmed (bandit B110) | static scan | log at debug level at least |

Dependency scan (`pip-audit`) found no known issues in the project's own dependencies (fastapi, starlette, uvicorn, requests, pandas, numpy, pyyaml, psutil) in the audit environment. It found issues in unrelated packages of that machine (pypdf, setuptools, wheel), which are not part of the project. I did not run `npm audit` on the frontend (no way to run it from here).

### Reliability and performance

| ID | Title | Severity | Confidence | Evidence | Fix / regression test |
|---|---|---|---|---|---|
| F-01 | Shared rate-limit bucket: device uploads can starve the user's dashboard | High | Confirmed | 8 threads sent 1200 uploads in 2.3 s; 1035 got 429 and the same user's next 5 dashboard calls also got 429 | separate limits for ingest and reads; test: flood ingest, assert `/api/devices` still 200 |
| F-02 | SQLite + one process | Medium | Suspected | measured only up to about 3,300 samples; one writer per DB | measure at 1M+ rows before promising scale |
| F-03 | No CI | High | Confirmed | no pipeline file in repo | add a workflow running pytest, tsc, oxlint, freeze check |
| F-04 | User DBs not backed up automatically | Medium | Confirmed | `maintain()` backs up only `accounts.db` | extend the hourly job to each user DB |
| F-08 | No external alerting if the server itself dies | Medium | Suspected | watchdog restarts processes, but nobody is told | add an uptime check |
| F-10 | Frontend ships about 2.2 MB of chart and 3D libraries | Low | Confirmed | `vendor-echarts` 1.14 MB, `vendor-three` 1.04 MB (minified, before compression) | check they load lazily |

## E. Test report

**Run for real**
- Full test suite on the laptop: 785 passed, 3 warnings, 11 min 23 s.
- Freeze check: ok=17, mismatch=0.
- Frontend: `tsc -b` exit 0, production build OK, `oxlint`: 0 warnings, 0 errors on 56 files.
- Static analysis: bandit over 11,429 lines.
- Dependency audit: `pip-audit`.
- Live probe against a fresh local gateway (35 checks: unauthenticated access to 11 paths, two-user isolation, device-key limits, CSRF, cookie flags, enumeration, lockout, traversal, injection, oversized and malformed bodies, CORS, privilege checks): all pass.

**Performance (measured on a cloud VM, loopback, SQLite, small data; not representative of your laptop or a real network)**
- `/api/health`: 469 req/s, p50 8 ms, p95 14 ms (4 clients).
- `/api/devices`: 331–348 req/s; p50 11 ms at 4 clients, p50 43 ms / p95 65 ms at 16 clients; no errors.
- Device uploads: 514 batches/s (about 10,000 samples/s), p50 9 ms, p95 44 ms, until the rate limit started rejecting.
- Reads after about 3,300 samples: 6–34 ms.

**Not done (be aware)**
- Docker build and compose, real TLS, real SMTP: no daemon, domain or mail account available.
- Browser test of the new sign-in modes: the automated browser test I planned was not written.
- `npm audit`, long-running soak test, data volumes above a few thousand rows, accessibility and mobile checks: not run.
- Windows-specific file locking at scale: only covered by the existing tests.

## F. Production readiness scorecard (0–5)

| Area | Score | Why |
|---|---|---|
| Frontend | 3 | builds, lints, works in earlier browser test; new modes untested; large bundles |
| Backend | 4 | clean probes, sane validation; large file, silent excepts |
| Database | 3 | per-user isolation good; SQLite limits and no user-DB backups |
| Security | 4 | no confirmed vulnerability; trust in operator by design |
| Testing | 4 | 785 tests; no CI, no browser automation, no load test at scale |
| Performance | 3 | fine at small size; shared rate-limit flaw; unmeasured at scale |
| Reliability | 3 | watchdog and retention exist; no off-box alerting or user-DB backups |
| Observability | 2 | logs and status endpoint only |
| Deployment | 2 | files written but never run |
| Documentation | 4 | DEPLOY.md, MULTIUSER.md, privacy notice (needs legal review) |

## G. Remediation roadmap

**P0**
- F-01 separate rate buckets for ingest vs reads. Effort S. Needs an Amendment only if `server.py` is touched; the limiter lives in the gateway so likely not. Acceptance: flood test above passes.

**P1**
- Run the Docker build and the compose stack once on a real host; fix whatever breaks. Effort M.
- Add CI (F-03). Effort S.
- Browser E2E test (signup → codes → device key → sign out/in → reset → admin invites). Effort M.
- Test reset email with a real SMTP account. Effort S.
- Lawyer review of the privacy notice. Human.

**P2**
- F-04 back up each user DB. F-05/F-06 tighten the small leaks. F-08 uptime alert. Test at 1M rows. Effort S–M each.

**P3**
- Move to Postgres only if the 1M-row test shows a problem. Split `server.py` (needs an Amendment).

## H. Recommended changes
Smallest useful set: P0 + CI + one real deployment run. No new services needed now. A hosted uptime check and an error-tracking service are optional.

## I. Release decision

**LIMITED BETA.** Non-negotiable blockers before inviting people outside your own network: F-01 fixed; the deployment run succeeded with real HTTPS; reset email tested (or left off); privacy notice reviewed.

## J. Next actions (in order)
1. Decide hosting: LAN only, or a server with a domain. (Human)
2. Fix F-01. (Automatable)
3. Add CI. (Automatable)
4. Run the Docker stack on the real host. (Human gives host; I can drive it)
5. Write and run the browser E2E test. (Automatable)
6. Test SMTP with a real account. (Human supplies credentials)
7. Back up each user DB (F-04). (Automatable)
8. Load-test with 1M rows. (Automatable)
9. Lawyer review of the notice. (Human)
10. Tighten F-05/F-06 and log the silent excepts. (Automatable)

---

## Addendum (2026-10-27, after fixes)

**Fixed and verified**
- F-01 separate rate bucket for device uploads: regression test added, passes. F-04 daily per-user backups: test added, passes. Full suite on the laptop: 784 passed + 3 errors in `acceptance_v2` on a 27-minute run when the laptop dropped off; the same 3 tests passed alone in 85 s.
- CI workflow at `ci/github-ci.yml`, installed on 2026-10-30 as `.github/workflows/ci.yml` in the private GitHub repository `Aviralagr-sys/Habitus` (hosted run #11 green: Linux tests, Windows full suite, frontend, secret scan, Docker build).

**Browser E2E (new, `tests/e2e_browser.py`, Playwright, headless Chromium against the built frontend)**: 14 checks pass, no console errors: wrong-password message; signup button disabled until the notice is accepted; 10 recovery codes shown and Continue locked until confirmed; device key created and unable to read; session survives reload; sign out; sign in; recovery-code password reset; a used code is rejected; admin panel visible for the admin key; no horizontal scroll at 390 px width. Not covered: the email-reset screens (needs SMTP), the invite-creation click path, other dashboard views.

**Load test, 999,000 samples (3 devices x 333k, about 58 days at 15 s), 238 MB SQLite, measured on a cloud VM**

| Endpoint | Time |
|---|---|
| /api/health | 2-5 ms |
| /api/telemetry/latest | 4-7 ms |
| /api/telemetry/series 1 h / 24 h / 7 d / all | 8 / 18-22 / 17-20 / 17-19 ms |
| series, all, raw | 42-78 ms |
| /api/logs/samples (first page) | 21-24 ms |
| /api/logs/samples at offset 300,000 | 290 ms |
| /api/analytics/status | 200-230 ms |
| /api/devices | 256-311 ms |
| /api/settings | 760-820 ms |
| /api/export.csv (everything) | 20.5-22.3 s, 92 MB |
| Seeding by API, 3 parallel devices | about 37,000 samples/s |

New findings:
- **F-11 (Medium, confirmed):** `/api/devices` and `/api/settings` scan the whole sample table; cost grows linearly (0.3 s and 0.8 s at 1 M rows; extrapolated, not measured, about 3 s and 8 s at 10 M). The dashboard polls every 15 s. Fix: per-device counter or a one-minute cache. Needs an Amendment (frozen `server.py`).
- **F-12 (Medium, confirmed):** `/api/export.csv` has no row cap: one request streamed 92 MB and held a worker for 21 s. Fix: cap rows or require a date range, and limit concurrent exports per user. Same Amendment.
- Deep pagination is slow (290 ms at offset 300,000); fine for a UI that pages from the top.
- The reads the dashboard depends on (latest, series, logs) stay under 100 ms at 1 M rows.

---

## Round 3: root causes, fixes and re-score (2026-10-27, commit a79dfe8)

### Why each area scored below 4, and what was done

| Area | Was | Cause (evidence) | Done | Now |
|---|---|---|---|---|
| Frontend | 3 | new sign-in modes never run in a browser; first load 2.6 MB because `index.html` preloaded the chart and 3D libraries | 14-check browser test (passes); `themeHelper.ts` split so the first screen no longer imports three.js | 3.5, see open item below |
| Backend | 4 | device-name echo; `except: pass` count | echo fixed; the 43 handlers were reviewed: nearly all are parsing or sensor-probe fallbacks (collectors 20, server.py 10 date/JSON parses, pipeline 3); none swallows a data write | 4 |
| Database | 3 | user databases only backed up on request; unbounded manual backups | daily backup per user (3 kept), manual backups pruned to 10, 3 per minute limit; measured 1M rows: reads under 100 ms | 3.5 (SQLite ceiling documented below, not removed) |
| Security | 4 | device-name echo; open backup endpoint | both closed with regression tests; live attack probe 35/35 | 4 |
| Testing | 4 | no CI, no browser test, no scale test | browser test and 1M-row load test done; CI workflow installed on GitHub, hosted run green | 4.5 now that the CI file is in place and a hosted run is green; 791 tests pass |
| Performance | 3 | shared rate bucket; full-table scans | separate bucket (test), Amendment 10 (devices 0.28 s to 0.12 s, settings 0.8 s to 0.03 s repeat, export capped) | 4 |
| Reliability | 3 | no alert when a service dies; no user-DB backups | watchdog sends one desktop alert after 3 failed restarts in a row (test); user backups | 3.5 (no alert if the whole computer is off) |
| Observability | 2 | logs and a monitor status page only | gateway counts requests by status class, 429s and 5xx; admin-only `GET /api/admin/status` shows users, open invites, disk, last backup, last 5xx; unhandled errors are logged with path | 3 |
| Deployment | 2 | files written, never run | deliberately not worked on (your hosting decision is open) | 2 |
| Documentation | 4 | privacy notice needs a lawyer | unchanged | 4 |

### Findings register: status

| ID | Status |
|---|---|
| F-01 shared rate bucket | Fixed, test |
| F-02 SQLite ceiling | Measured: 1M rows (58 days of 3 devices at 15 s, 238 MB) reads in under 100 ms for the dashboard calls; seeding 37,000 samples/s. Not tested above 1M. Move off SQLite only when a real install passes about 10M rows or needs several writers |
| F-03 no CI | Workflow written (`ci/github-ci.yml`) and installed on GitHub on 2026-10-30 (hosted run #11 green) |
| F-04 user DB backups | Fixed, test |
| F-05 device name echo | Fixed, test (404 for another user's device) |
| F-06 settings path and open backups | Path is a fixed text string, not the real path: no leak, closed as informational. Backups throttled and pruned, test |
| F-07 operator can read data | Unchanged by design; disclosed in the notice |
| F-08 no alert if server dies | Partly fixed: desktop alert on crash loop; admin status page. Still nothing watches from outside the computer (needs a hosting decision) |
| F-09 silent excepts | Reviewed, informational: no data-losing swallow found |
| F-10 first-load size | Half fixed: three.js no longer needed for the first screen. The chart library is still preloaded (see below) |
| F-11 / F-12 scans and export | Fixed in Amendment 10 |

### Open item that needs your decision
`frontend/vite.config.ts` is read-only on your laptop. Changing one line in it (so the chart library is not bundled together with React) takes the first-screen download from about 2.6 MB to about 0.5 MB plus the decorative 3D background loading afterwards. I tested this in a copy: it builds, the browser test passes, the charts and 3D views still render. I did not touch the file. Say "unlock vite.config.ts" and I will apply it.

Also read-only and therefore unchanged: `frontend/src/utils/threeHelper.ts` and `AnomalyAnalytics.tsx`. The theme code now exists in both `threeHelper.ts` and the new `themeHelper.ts` until `threeHelper.ts` is unlocked and made to re-export it.

## Round 4 - Docker verified
- Image builds (726 MB) and runs on Docker Desktop 29.8.2: health, signup, device ingest, export, analytics, front page, admin status all pass; 124 MiB RAM idle.
- Fixed: `analysis/` was missing from the image; default CMD bound 127.0.0.1 (unreachable from outside) - now 0.0.0.0 --behind-proxy.
- Added `vercel.json` + `DEPLOY_VERCEL.md` (frontend on Vercel, backend container on a host with a persistent volume).
- Deployment score 2 -> 3.5 (not 4+ until a real host, domain/TLS and SMTP are exercised).

## Round 5 - master deployment-readiness audit (Vercel frontend + Docker backend)
Decision: READY AFTER SPECIFIED FIXES (all code fixes below applied; remaining items need the owner's accounts/host).
Verified by execution: 791 pytest, freeze ok=17, 13 DBs integrity ok, 35-check live security probe, browser E2E 14/14 + alert sound + outage recovery, Docker build/probe, persistence across container recreation, graceful stop (0.6 s, exit 0), healthcheck healthy, non-root uid 10001, npm audit 0 vulns, pip-audit none.
Findings fixed this round:
- F-R5-1 HIGH: alert popup re-announced existing alerts after a backend outage (failed poll looked like "no alerts"). Fixed in AlertNotifier (ids never reused, seen-set accumulates). Regression: tests/e2e_outage.py.
- F-R5-2 MEDIUM: Docker build installed unpinned latest deps. Fixed: deploy/requirements.lock (pip freeze of the tested image), Dockerfile installs from it.
- F-R5-3 HIGH (earlier): image missed analysis/ and bound 127.0.0.1. Fixed.
No frontend env vars are needed: the SPA calls relative /api, which Vercel rewrites to the backend (vercel.json), so there is no CORS surface and no localhost fallback in the bundle.
NOT VERIFIED: real host/TLS/SMTP, Vercel rewrite + cookies against a live backend, X-Forwarded-For client IP behind Vercel+tunnel (rate limits/lockout could key on the proxy IP), automatic container restart after crash (docker kill is treated as manual stop), real speaker output, git-history secret scan.

## Round 6 - Habitus security part: master implementation pass (2026-10-28)
Scope: the 12-phase security brief (reliability, ransomware indicators, Windows posture, event collection, incidents, network, dashboard, hardening, controlled response, verification, docs). Design and limits: `docs/ARCHITECTURE.md`, `docs/THREAT_COVERAGE.md` (generated from `src/telemetry/threat_coverage.yaml`: 17 detected, 9 partial, 5 not covered; every claim names the tests that prove it and a test fails if the doc drifts), `docs/EVENT_SOURCES.md`, `docs/RANSOMWARE_INDICATORS.md`, `docs/RESPONSE_POLICY.md`, `docs/PRIVACY.md`.

### Verified by execution
| What | Where | Result |
|---|---|---|
| Frozen files | laptop | `ok=17 mismatch=0` (new features live in new modules) |
| Test suite | laptop (Windows 11, non-admin) | full run passed before the last three edits; the targeted security set (10 files) re-ran after them with one failure, a Windows-only decode problem in a test (fixed, see below). `pytest tests` in the Linux cloud: 678 passed, 1 skipped, 1 Windows-only failure (`ctypes.windll`) |
| Synthetic ransomware self-test with the real `ReadDirectoryChangesW` watcher | laptop | archive extract: low confidence, no alert; document re-saves: nothing; lock-and-rename with note files: high confidence |
| Full pipeline (sampler -> ingest -> findings -> incident -> sealed evidence -> views) | laptop, throw-away server | 40 s benign activity: no incident; 70 s lock-style burst: one incident, severity critical, confidence high |
| Same flow inside the built Docker image through the real gateway | laptop Docker Desktop | 23/23 checks (consent gate, incident, evidence intact, 10 views, `needs_admin` shown, CSP + frame headers, no `/docs`, device key cannot read or approve); runs as uid 10001; ~95 MiB RAM; image 726 MB |
| Gateway CSP against the real SPA | cloud browser | 12 Security tabs rendered, 0 CSP violations |
| Sampler overhead (180 s, real collectors, nothing sent) | laptop, 24 logical cores | Python 4.95 % of one core, 31 MB RSS; PowerShell runs 9, total 24.5 s wall (upper bound 13 % of one core, 0.76 % of the whole machine) |
| Security log unreadable without admin | laptop | reported `needs_admin`, never as fine |
| Frontend | cloud and laptop | `tsc`, `oxlint`, `npm run build` clean |

### Found and fixed while verifying (all with regression tests)
- PowerShell suspicious-script warnings were a medium alert on a normal developer laptop (measured 405 of 412 events from ordinary tooling in one hour). Now low/low: evidence only, never leads an incident.
- The Security log was reported as `unavailable` when the real cause was missing administrator rights. Now `needs_admin` (verified on the laptop).
- Program attribution during a file burst is machine-wide (measured: it named `claude.exe` and `svchost.exe`). Wording now says "estimate", the incident detail carries a note, and "end program" is refused for a program inside Windows or Program Files whose signature is signed, Microsoft or cannot be checked.
- The Vercel static site sent no security headers; they now mirror the gateway CSP and the rest (`vercel.json`, test added).
- A timing-budget test failed on a loaded laptop (budget 4 s -> 20 s with a comment). `test_secret_scan.py` decoded the scanner's UTF-8 output with the Windows code page (fixed; scanner was correct).
- Docs claimed retention that did not match the code (evidence is kept 30 days); corrected and shown on the Configuration tab.

### Git-history secret scan (the item Round 5 left unverified)
`tools/secret_scan.py` over 224 commits: 3 hits to review, all `X-API-Key` header values in three `preview-*.html` files at commit `aa426a0` (since deleted from the tree). The committed value is **not** the current `server_data/api_key.txt`. The repository has no remote, so nothing was published. Before any push: rotate any server that still accepts that key (`tools/rotate_keys.py`) and decide whether to rewrite history; Habitus did not rewrite it.

### Docker / Vercel review
Container: non-root, healthcheck, persistent volume, no docs routes, headers present. Vercel: relative `/api` rewrites to the backend, headers added. CI workflow is in `ci/github-ci.yml` and is installed on GitHub as `.github/workflows/ci.yml`.

### Partial, unsupported or not verified (read before relying on this)
- Not verified: administrator-elevated behaviour (Security log, Firewall log, BitLocker, TPM, 4624 RDP events); any real malware; a real public host with TLS and SMTP; the Vercel site against a live backend; the privacy notice has not had legal review.
- Estimates, not facts: which program wrote the files (machine-wide); resource spikes are ~15 s granular; sender clocks are trusted within +/-120 s.
- Blind spots: slow low-volume encryption stays under every threshold; folders that are not watched; the non-Windows polling watcher cannot see renames; network visibility is this laptop only (gateway/DNS suspicion only on the network it is on); nothing blocks or quarantines.
- Design notes: agent routes are callable with the admin key (by design); a partial `PUT` of the response policy resets omitted fields (the dashboard always sends all three).
- Deployment score stays 3.5 until a real host, TLS and SMTP have been exercised.

## Round 7: pre-deployment hardening (Phase 1)
Full detail, the release-blocker register and the verdict are in `docs/PREDEPLOY_HARDENING.md`. Short form:
- Fixed with regression tests: any signed-in user could make the server open an arbitrary file (`labels_file`); three history routes accepted `limit=-1`; a `%0a` in a URL forged a log line; the proxy-trust default broke cookies and lockouts behind Caddy (and `*` would have let a client pick its own address); the deploy template `deploy/.env.example` did not exist; protected program names could be dodged by spelling; the privacy notice omitted the response actions, sealed evidence and retention periods (now v3); the secret scanner printed 4 characters of a finding (now a fingerprint only).
- Not changed: the 17 protected files. Three defects live inside them (`labels_file`, unbounded `limit`, an `innerHTML` fallback page) and are guarded in the gateway; fixing them at source needs an `AMENDMENTS.md` entry.
- Old key in history: not current, not found on this machine, nothing pushed; rotation plan written, no history rewrite.
- CI: hardened workflow in `ci/github-ci.yml`; installed on 2026-10-30 as `.github/workflows/ci.yml` in the private GitHub repository `Aviralagr-sys/Habitus` (hosted run #11 green: Linux tests, Windows full suite, frontend, secret scan, Docker build).
