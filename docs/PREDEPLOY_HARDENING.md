# Habitus: pre-deployment hardening (Phase 1)

Branch `overnight-loop-3`, base commit `6468ebd`. Nothing was pushed, published, deployed, exposed or rotated. No history was rewritten.
No protected (frozen) file was modified in this phase: `git diff 6468ebd HEAD` touches none of the 17, `tools/verify_triage_freeze.py` reports `ok=17 mismatch=0` at the tag and at HEAD, and the working tree matches HEAD. (`server.py` and `pyproject.toml` differ from the tag because of earlier, recorded amendments, 4, 5, 8 and 10; `test_every_changed_protected_file_has_a_recorded_amendment` fails if any such change is not in `AMENDMENTS.md`.)
No secret value appears in this file, in the output of any tool run in this phase, or in any commit made in it (the tests use clearly synthetic keys). Keys are identified by a fingerprint (first 10 hex of the SHA-256) and a length.

**Verdict: CONDITIONALLY READY** (the register and the five conditions are in section 5, the verdict in section 8). This is not an authorization to deploy.

## 1. What changed

| Area | Change | Why |
|---|---|---|
| `src/telemetry/gateway.py` | `?labels_file=` on `/api/events/import-simulated` is refused unless the caller holds the admin key | Any signed-in user could make the server open and parse any file path (R-01) |
| | `?limit=` on `/api/process/`, `/api/connections/`, `/api/context/` must be 1 to 5000 | The frozen `server.py` hands it to SQLite, where `-1` means "every row" (R-08) |
| | the unhandled-error log line writes the path with `%r` | a `%0a` in a URL forged a log line (R-09) |
| | `--behind-proxy` warns when the proxy address is not trusted | the default silently breaks cookies and lockouts (R-03) |
| `deploy/docker-compose.yml` | `FORWARDED_ALLOW_IPS` = the private Docker ranges | Caddy is not 127.0.0.1, so uvicorn ignored `X-Forwarded-*` (R-03). `*` is deliberately not used, see 4.3 |
| `deploy/.env.example`, `.gitignore` | the template that `DEPLOY.md`, `DEPLOY_VERCEL.md` and `preflight.py` tell the owner to copy now exists and is no longer ignored | the documented deploy flow could not be followed (R-02) |
| `src/telemetry/security.py`, `docs/PRIVACY.md` | privacy notice v3 | the notice did not mention optional response actions, sealed evidence or retention periods (R-05) |
| `src/telemetry/response.py`, `response_agent.py` | `is_protected()` ignores case, a trailing space or dot, and a missing `.exe` | `LSASS.EXE`, `lsass` or `lsass.exe.` slipped past an exact-match check (R-10) |
| `tools/secret_scan.py` | output is a fingerprint and a length, never a prefix; `--local` mode covers untracked and ignored files | it printed the first 4 characters of a finding (R-12) |
| `tools/key_exposure_check.py` (new) | where a committed key lives and whether it is still current; read-only; never tries a key against anything | work package A |
| `ci/github-ci.yml` | now the hardened workflow (copy it to `.github/workflows/ci.yml`, section 3) | the old template could not pass on a fresh clone (R-06) |
| `tests/test_ransomware.py` | one path literal | `test_f1_no_absolute_user_paths` failed once the file was tracked (R-11) |
| tests | `tests/test_predeploy_hardening.py` (35 tests), `tests/test_key_exposure_check.py`, additions to `test_secret_scan.py` and `test_security.py` | regression tests for everything above |

The gateway fixes (R-01, R-08, R-09), the protected-name fix (R-10) and the proxy setting (R-03) were each checked by reverting them and confirming that their test fails.

## 2. Secret exposure and rotation plan (redacted)

### 2.1 What was scanned
`python tools/secret_scan.py --local` (tracked files, all 230 commits on every ref, and untracked plus git-ignored files) and `python tools/key_exposure_check.py`. The second compares every secret-looking value in history with what the key files on this machine contain right now, in memory, without printing either. Nothing was sent anywhere and no key was tried against any server.

| Finding | Detail |
|---|---|
| Key in history | fingerprint `2d289a299c`, 32 characters |
| Where | three `X-API-Key` header values in `preview-devices-improved.html`, `preview-main-mirror.html`, `preview-metrics-settings.html`; added at commit `aa426a0`, removed at `7953407`; not in the working tree |
| Is it a current key? | **No.** It is not the content of `server_data/api_key.txt`, `server_data/device_key.txt`, any per-user key under `server_data`, or the agent directory |
| Current keys in history or tracked files | none |
| Other places searched on this laptop (fingerprints only) | registry Run keys, scheduled tasks, environment variables, the agent directory, the startup folder, `server_data`, the command line of every running process, Docker containers: the old key was not found in any of them |
| Not covered | 50 unreachable git objects (counted, not read), other machines and clones, backups outside the folder, a key pasted into a chat, ticket or hosting dashboard, the Cloudflare tunnel configuration and Vercel project settings (not readable from here) |

The repository has no remote, so the history has not left this machine.

### 2.2 Scanner output cannot leak a value
`redact()` returns `fp=<10 hex> (<n> chars)`. `tests/test_secret_scan.py` asserts that neither the value nor any leading part of it appears in stdout, for tracked, historical and `--local` findings. The JSON reports carry the same redacted text. `tools/key_exposure_check.py` prints fingerprints, lengths and file or commit names only (`tests/test_key_exposure_check.py`).

### 2.3 Rotation mechanisms that exist
| Credential | Where it lives | How to rotate | Overlap? |
|---|---|---|---|
| Admin key | `server_data/api_key.txt` (read at start-up) | stop the server, `python tools/rotate_keys.py --data-dir server_data --device-id <id>`, start it, paste the new key into the website's key page and any admin tooling | **No**: one value at a time, so plan a short window |
| Device keys `cop_dev_...` | hashed in `accounts.db`, per account | create a new one (Settings, or `POST /api/auth/device-keys`), put it on the agent, then revoke the old one (`DELETE /api/auth/device-keys/{key_id}`) | **Yes** |
| Legacy shared keys `peer_...` | `peers.db` | replace with device keys. They work for 30 days after the account database was created; after that the gateway logs a warning on every use and, with `TELEMETRY_REJECT_LEGACY_KEYS=1` (already in `deploy/.env.example`), refuses them | Yes, for the 30-day window |
| Sessions | cookie `chronos_sid` / `__Host-chronos_sid`, stored hashed | expire on their own; a password change ends the other sessions and an account recovery ends all of them | n/a |

### 2.4 Plan, in order (owner actions; none performed)
1. Decide whether the old key (`2d289a299c`) was ever configured on a host that was reachable from outside: the Cloudflare tunnel (`~/.cloudflared`), the Vercel project environment, a VPS or container. If yes, rotate the admin key there (row 1 of 2.3, short window). If no host ever used it, it is already dead and nothing is owed.
2. Before any `git push` or repository upload, rotate the admin key of every server that will be reachable, so that nothing in the repository's past opens anything in its future.
3. Re-run `python tools/key_exposure_check.py` on the machine that holds the real key files. Expected: `RESULT: an OLD key is in history ...` (exit 1) and no line saying `CURRENT KEY IS EXPOSED` (exit 2).
4. Decide on history (2.5) before the push, not after.

### 2.5 Is rewriting history warranted? Assessment only, nothing rewritten
Not now. The key is not current, there is no remote, and a rewrite has real costs:
- it changes the id of every commit after `aa426a0` (230 commits are reachable in all), so any note, backup tarball or reference that names a commit stops matching;
- it moves the `triage-frozen-v1` tag, which is the anchor of the freeze policy (`AMENDMENTS.md` plus `FROZEN_SHA256.txt`); that would itself need an amendment;
- anyone who already cloned or copied the folder keeps the old history, so a rewrite does not un-leak anything that left the machine.

If the repository will be published, the cheaper and safer route is to publish a fresh repository from `git archive HEAD` (one commit, no old key), and keep this repository as the private record. If the full history must be public, run `git filter-repo` on a mirror clone, re-tag, record the amendment, and tell every collaborator to re-clone.

## 3. CI

`ci/github-ci.yml` is the reviewed workflow. It is installed on 2026-10-30 as `.github/workflows/ci.yml` in the private GitHub repository `Aviralagr-sys/Habitus` (hosted run #11 green: Linux tests, Windows full suite, frontend, secret scan, Docker build). The assistant's tools refuse to write into `.github`, so the copy was made in GitHub's web editor; this checkout has no `.github` folder. The first hosted runs found four gaps that a laptop never shows: `nbformat` and `scikit-learn` are imported by tests but not listed in `pyproject.toml` (a protected file, so the workflow installs them), one Windows-only profiling test is skipped on Linux (it still runs on Windows), a fresh Windows runner has no `\tmp` folder (the workflow creates it), and two acceptance tests still checked the pre-rewrite wording (`IST`, `low_confidence`) instead of the state codes and the time-zone note the page now uses. `tests/test_predeploy_hardening.py` fails if the installed copy ever differs from the template.

| Property | Value |
|---|---|
| Triggers | `push`, `pull_request` (not `pull_request_target`, not `workflow_run`) |
| Token | `permissions: contents: read`; no `secrets.*`, no `GITHUB_TOKEN` use in a step |
| Checkout | `persist-credentials: false`; every action pinned to a 40-character commit |
| Time | a `timeout-minutes` on every job; `concurrency` cancels superseded runs |
| Jobs | `backend-linux` (`tests acceptance_v5 acceptance_v6`, freeze check at HEAD), `backend-windows` (full suite, because several tests call npm, oxlint, `ctypes.windll` or Windows paths), `frontend` (`npm ci`, `oxlint`, `tsc -b && vite build`), `secret-scan` (working tree only: the history scan is a manual step because it reports the known old key, R-04), `docker` (build only, never pushed) |
| Deliberate skips | 4 acceptance tests that need gitignored local artifacts (named in the file), and the `keep_awake` test off Windows |
| Deploy, push, publish | none |

**Local validation, not a hosted run.** The workflow was parsed, its commands were run on this laptop (Windows, Python 3.13.5, Node 20.20.2) and in a clean Linux copy built the way the Linux job builds it (`git init`, `pip install -e ".[all,dev]"`, `npm ci`). That Linux run gave 952 passed, 4 skipped, 1 deselected and 1 failure, `test_j1_real_psutil_collection_and_profile`, which passes when run alone and fails only when the machine is loaded (R-13). **It has never run on GitHub-hosted runners**, so a hosted pass is not claimed.

## 4. Security review

### 4.1 Verified, with the test that proves it
| Requirement | Result | Evidence |
|---|---|---|
| Separate ingest and interactive rate policies | yes: a device key has its own bucket (6000/min), a browser session its own (1200/min), backups 3/min; a burst of agents cannot lock the owner out | `tests/test_multiuser.py` |
| User and device boundaries enforced on the server | yes: the gateway swaps in the caller's own internal key, rejects a device the user never sent (`unknown device`, the name is not echoed), and a device key can only send data | `tests/test_multiuser.py`, `tests/test_multiuser_response.py` |
| Gateway user data, databases, backups and sessions isolated | yes: one folder and one database per account; backups under the owning folder; sessions hashed in `accounts.db` | same files, plus `test_a_daily_backup_is_consistent_and_restorable` |
| Untrusted device names and telemetry cannot inject HTML, a path, SQL or a log line | device ids must match `[A-Za-z0-9_.-]{1,128}`; every SQL statement uses bound parameters; the SPA never renders device text as HTML (`test_the_frontend_never_renders_device_text_as_html`); a hostile newline in a URL no longer forges a log line (fixed, R-09). One exception, R-07 | `tests/test_predeploy_hardening.py` |
| Admin-only operations protected | `/api/admin/*`, API docs, service logs and `labels_file` need the admin key | `tests/test_multiuser.py`, R-01 |
| API errors leak no secret, trace, path or configuration | an unexpected failure returns a plain 500 with no class, path or message | `test_an_unexpected_failure_returns_a_plain_500_with_no_path_class_or_trace` |
| Exports, queries and history bounded | export capped (default 200 000 rows, hard 1 000 000), event logs 5000, service logs 1000, security lists clamped in the store, three history routes now 1 to 5000 (fixed, R-08) | `tests/test_predeploy_hardening.py`, existing export tests |
| Backups consistent, restorable, not served | taken with SQLite's online backup, `PRAGMA integrity_check` is `ok`, row counts match, only `/` and `/assets` are served, every probe of `/backups/...`, `/assets/../`, encoded dots and key files returns 401/403/404/405 | `test_a_daily_backup_is_consistent_and_restorable`, `test_files_outside_the_web_root_and_backups_are_never_served` |
| Response actions cannot hit an ambiguous or sensitive process | a protected name is refused however it is spelled; a program inside Windows or Program Files that is signed is refused; the live process must match name, location **and** signature; one that cannot be inspected is not touched; at most `MAX_KILL` per approval; default policy OFF; typed approval each time | `test_a_protected_program_is_refused_however_it_is_spelled` (12 spellings, both layers), `tests/test_response.py` |
| Privacy notice matches what is collected | notice v3 lists the optional actions (off for every device, typed approval), sealed evidence, and every retention period; accepting a new version is required again | `tests/test_security.py` |
| CSRF, headers, cookies | `X-Requested-With: chronos` plus `Sec-Fetch-Site` on every state change; CSP with `script-src 'self'`, `frame-ancestors 'none'`, nosniff, HSTS over HTTPS; `__Host-` Secure HttpOnly cookie over HTTPS | `tests/test_multiuser.py`, `test_with_proxy_trust_the_cookie_is_secure_and_host_bound` |
| Lockouts | per 15 minutes: 5 failures for one account from one address, 30 for one account from anywhere, 30 from one address | `tests/test_hardening_security.py`, `tests/test_multiuser.py`, `test_with_proxy_trust_one_visitors_failures_do_not_lock_out_another` |

### 4.2 Not covered (stated, not assumed)
Browser-level CORS is not configured at all, which is the safe default (the SPA is same-origin through Vercel's `/api` rewrite). Dependency scans: `pip-audit -r deploy/requirements.lock` and `npm audit --omit=dev` both reported no known vulnerabilities on 2026-10-28; they only know what their databases know. The privacy notice has not had legal review. The Docker image was rebuilt from the committed tree and probed locally (section 6); the full compose stack ran on the laptop on 2026-10-30 (C-4, section 4.3); a real certificate from a public CA and the live host are still untested.

### 4.3 Proxy trust: what the compose file does and why
Behind Caddy the app sees the proxy's private address as its peer. uvicorn trusts `X-Forwarded-*` only from `127.0.0.1` unless told otherwise, so (measured) the session cookie lost `Secure` and `__Host-`, and all visitors shared one address, which means 31 failed sign-ins from one stranger locked out everyone.

`FORWARDED_ALLOW_IPS=*` fixes both symptoms but is the wrong fix: with `*` uvicorn believes the **leftmost** `X-Forwarded-For` entry, and a client can write that. With the private ranges it believes the right-most entry that is not one of ours, which only Caddy can write. The compose file therefore lists `172.16.0.0/12,192.168.0.0/16,10.0.0.0/8`, publishes no port for `app`, and `test_a_client_cannot_pick_its_own_address_through_a_forged_forwarded_for` fails if anyone changes it to `*`.

Measured here: the official Caddy 2.8.4 binary, run locally with the same `reverse_proxy` block as `deploy/Caddyfile` in front of a small uvicorn app, **replaced** a client-supplied `X-Forwarded-For` and `X-Forwarded-Proto` (the app saw the real peer and `http` even when it trusted every proxy header). So a client cannot forge its address or the scheme through Caddy.

**Measured on the full compose stack, 2026-10-30** (Docker 29.8, Caddy v2.11.7 as resolved by `caddy:2`, project `habitus_c4` on ports 18080 and 18443, `DOMAIN=localhost` so Caddy used its own local CA; the stack and its volumes were removed afterwards):
- a failed sign-in sent with `X-Forwarded-For: 6.6.6.6` and `X-Forwarded-Proto: http` was recorded with the Docker gateway address (`172.18.0.1`), never `6.6.6.6`, and a sign-up through the same path set `__Host-chronos_sid` with `Secure`, `HttpOnly`, `SameSite=Strict`;
- TLS 1.3; HTTP on the plain port answers 308 to HTTPS; a 7 MB body is refused with 413 by Caddy; gzip is applied; the CSP, `X-Frame-Options`, `Referrer-Policy` and `nosniff` headers reach the browser;
- only Caddy publishes ports (`app` and `monitor` show only `8765/tcp` inside the network); the app runs as uid 10001; the account database survives `docker compose restart app`;
- two defects found and fixed: `Strict-Transport-Security` was sent twice (the app sends it on HTTPS and the Caddyfile added it again; the Caddyfile line is removed), and the monitor raised `unable to open database file` on every pass until the first agent reported (it now idles, and skips the analytics rebuild, until `telemetry.db` exists). `compose up --build` also prints a harmless `pull access denied for habitus` for the locally built image (the image is built here, not pulled).

Two things this still cannot check from here, so they are conditions in section 5:
- The same check on the live host and Docker network (the version there is whatever `caddy:2` resolves to). Once: `curl -H "X-Forwarded-For: 6.6.6.6" https://<domain>/api/health`, then confirm in the audit log that the recorded address is yours, not `6.6.6.6`.
- The Vercel path. If the browser reaches the backend through Vercel's `/api` rewrite, Caddy sees Vercel's egress address, so the per-address lockout counts all visitors together again. Vercel forwards the visitor's address (`X-Forwarded-For`, `X-Real-IP`) but publishes no address ranges, so Caddy cannot be told which peers to trust (the earlier suggestion to add "Vercel's published ranges" to `trusted_proxies` was wrong and is withdrawn). Consequences while this path is used: one person can lock everyone out of signing in (30 failures per address in 15 minutes), the sign-up cap of 5 per hour is shared, and logged addresses are Vercel's. The per-account lockouts (5 from one address, 30 from anywhere, per 15 minutes) still protect each password. The sound fix, not built or tested yet: Vercel attaches a secret request header (`routes` transform, see Vercel's "Restricting your origin to Vercel traffic"), and the gateway believes `X-Real-IP` only when that header matches; it needs a test on a real Vercel deployment. Also: the backend already sends `Cache-Control: no-store` on every API reply, and `vercel.json` now also sets `x-vercel-enable-rewrite-caching: 0` for `/api`, because Vercel's CDN honours upstream cache headers on external rewrites by default for projects created after 2026-04-06.

## 5. Release-blocker register

Severity: P0 critical, P1 high, P2 meaningful but not blocking, P3 improvement. "Verified" means reproduced here and covered by a test. "Hypothesis" means reasoned but not demonstrated.

| ID | Sev | Component | Evidence and scenario | Remediation | Regression test | Status |
|---|---|---|---|---|---|---|
| R-01 | P1 | gateway + frozen `server.py` | **Verified.** `POST /api/events/import-simulated?labels_file=<path>` opens whatever path it is given. A signed-in user supplied a file outside their data and the server parsed it (`imported:1`); a missing path was echoed back, so a user can map the server's file system | gateway refuses `labels_file` unless the admin key is used | `test_a_signed_in_user_cannot_make_the_server_open_a_file_of_their_choosing` | **Fixed** (the route itself stays in the frozen file; see R-14) |
| R-02 | P1 | deploy | **Verified.** `deploy/.env.example` did not exist and `.gitignore` (`.env.*`) would have hidden it; step 2 of `DEPLOY.md` could not be followed | file added, ignore rule exception added, contains no value | `test_the_documented_env_template_exists_is_not_git_ignored_and_holds_no_secret` | **Fixed** |
| R-03 | P1 | deploy + gateway | **Verified (simulated proxy).** Behind Caddy: cookie without `Secure`/`__Host-`; one address for all visitors, so 31 failed sign-ins lock everyone out | compose trusts the private Docker ranges; warning at start-up; `*` rejected by a test | 5 tests in `test_predeploy_hardening.py` | **Fixed for the compose topology.** Open for Vercel-in-front and for real Caddy behaviour: see C-3 |
| R-04 | P1 | repository history | **Verified.** Old key `2d289a299c` in three deleted files at `aa426a0`. Not current, not found anywhere on this machine, no remote | rotation plan in 2.3 and 2.4; no rewrite (2.5) | `tools/key_exposure_check.py`, `tests/test_key_exposure_check.py` | **Open, owner decision before any push** (C-1) |
| R-05 | P2 | privacy notice | **Verified.** v2 did not tell users about the optional response actions, sealed evidence or retention periods | notice v3, re-consent required | extended notice test | **Fixed** |
| R-06 | P2 | CI | **Verified.** The old template ran the whole suite on Linux without `npm ci`, with Windows-only tests and 4 tests that need local artifacts, checked the freeze against a tag that a shallow checkout does not have, and used mutable action tags, default token permissions and no timeouts | hardened workflow in `ci/github-ci.yml` | `test_the_ci_workflow_is_least_privilege_pinned_and_secret_free`, `test_an_installed_workflow_is_identical_to_the_reviewed_template` | **Closed 2026-10-30** (C-2): installed on GitHub, hosted run #11 green |
| R-07 | P2 | frozen `server.py` | **Verified by reading the code and by confirming the payload is stored and returned verbatim (not executed in a browser).** The fallback `STATUS_PAGE` writes `device.os` (free text from a device) into `innerHTML`. Scenario: a hostile enrolled device, an operator who opens `/` on a checkout with no built frontend and pastes the admin key into that page (it is kept in `localStorage`) | not edited (protected). Mitigated where it matters: the Docker image always ships the built SPA, and the gateway sends `script-src 'self'`, which blocks the inline script and handlers. Proposed amendment: escape `x.info.os`, `x.info.os_release` and `x.device_id` in that template | `test_the_front_page_forbids_inline_script_...`, `test_the_docker_image_ships_the_built_frontend_...` | **Accepted risk with mitigation**; fix needs an `AMENDMENTS.md` entry plus the manifest hash |
| R-08 | P2 | gateway + frozen `server.py` | **Verified.** `limit=-1` on `/api/process`, `/api/connections`, `/api/context` returns every row; one user can make the server build a very large response | gateway clamps to 1 to 5000 | `test_history_endpoints_refuse_an_unbounded_limit` (3 routes, 8 bad values) | **Fixed** |
| R-09 | P2 | gateway | **Verified.** A decoded `%0a` in a URL that reached an unhandled error wrote a forged line into the log | path logged with `%r` | `test_a_newline_in_the_request_path_cannot_forge_a_log_line` | **Fixed** |
| R-10 | P2 | response | **Verified.** The protected-name check was an exact match, so `LSASS.EXE`, `lsass`, `lsass.exe.` were not refused at proposal time (the agent's own signature and location checks would still have applied) | normalised check in both layers | 12 spellings x 2 layers | **Fixed** |
| R-11 | P2 | tests | **Verified.** `test_f1_no_absolute_user_paths` failed once `tests/test_ransomware.py` became tracked | literal changed; test not touched | the F1 test itself | **Fixed** |
| R-12 | P2 | tools | **Verified.** `secret_scan.py` printed the first 4 characters of a finding | fingerprint and length only | `test_secret_scan.py` | **Fixed** |
| R-13 | P3 | tests | **Verified.** `test_j1_real_psutil_collection_and_profile` fails on a heavily loaded machine and passes on a rerun | none; flagged so a CI failure is not misread | n/a | Open (accepted) |
| R-14 | P3 | frozen `server.py` | **Verified, no exploit.** The `labels_file` route and the three unbounded `limit` parameters are defects in the file itself; the gateway is the only protection | amendment to fix at source, if the owner wants it (Amendments 4, 5, 8 and 10 already changed `server.py` that way) | R-01, R-08 tests | Open (accepted; needs an amendment) |
| R-15 | P3 | frozen `server.py` | **Verified, harmless.** An invalid `device_id` is echoed in a 422 body (JSON, `nosniff`, sent only to the sender) | none | n/a | Accepted |
| R-16 | P3 | gateway | **Hypothesis.** Requests with no credentials are not rate-limited (limits key on the caller's key); sign-in and sign-up are limited by the lockouts. A flood of anonymous requests is a job for Caddy or the host firewall | add a request-rate limit in Caddy or the host | n/a | Open (recommendation) |
| R-17 | P3 | tools | **Verified.** `verify_triage_freeze.py` defaults to the tag, not HEAD, so a bare run does not see a later change | CI and this document use `HEAD` explicitly | CI step, `test_every_changed_protected_file_has_a_recorded_amendment` | Accepted |

### Conditions before the next stage (these are what "conditionally" means)
- **C-1** Settle the old key (2.4 step 1 and 2) and the history question (2.5) before any push or upload.
- **C-2** Done 2026-10-30: the workflow is installed in the private GitHub repository and hosted run #11 is green. The GitHub copy and `ci/github-ci.yml` must stay identical.
- **C-3** Partly done 2026-10-30. The `X-Forwarded-For` and `X-Forwarded-Proto` check passed on the real compose stack (4.3). Vercel: the owner chose Vercel for the dashboard and Docker for the backend (`DEPLOY_VERCEL.md`). That path works but has the shared-address limit described in 4.3, and the Hobby plan's request quota and non-commercial restriction. `DEPLOY.md` path A (one host, no Vercel) avoids both; `deploy/preflight.py` does not demand `vercel.json` in that case. Still to do on the real host, once: `curl -H "X-Forwarded-For: 6.6.6.6" https://<domain>/api/health` and confirm in `audit_log` that the recorded address is yours; run `python deploy/preflight.py` with the real `deploy/.env`.
- **C-4** Mostly done 2026-10-30: the full stack (app, monitor, Caddy, private network, volumes) was run and probed on the laptop (4.3) and two defects were fixed. Still to do on the real host: Caddy obtaining and renewing a real certificate (needs public DNS and ports 80 and 443).
- **C-5** Prepared 2026-10-30, not done. `docs/LEGAL_REVIEW_BRIEF.md` is the hand-over for the lawyer. Checking the notice against the code found and fixed: IP addresses were logged and outlived account deletion without being disclosed (sign-up notice is now version 3), the export left those logs out, and e-mailed resets did not verify the mail server's certificate (`tests/test_smtp_tls.py`). Still to do: the lawyer's review, and one real reset e-mail through the chosen provider with TLS.

## 6. Verification results

Filled in from the final run on the laptop (Windows 11, non-admin, Python 3.13.5, Node 20.20.2):

| Check | Result |
|---|---|
| Repository | branch `overnight-loop-3`; 11 local commits on top of `6468ebd`; no remote configured (`git remote -v` is empty); nothing pushed, published, deployed or exposed; no live credential changed; no history rewritten |
| Change set | 21 files, roughly 970 insertions and 26 deletions since `6468ebd`; none of the 17 protected files |
| Protected files | `verify_triage_freeze.py` at the tag and at HEAD: `ok=17 mismatch=0` |
| Full suite on the laptop | **1080 passed, 0 failed, 3 warnings** in 22 min 7 s, on the committed tree. Baseline before this phase: 1038 passed and 1 failed (the F1 path test, fixed) of 1039; the 41 additional tests are this phase's (35 hardening, 5 key exposure, 1 scanner `--local`) |
| The run before it | 1079 passed, 1 failed: `test_security_v2.py` still expected notice version 2 after the bump to 3. The pin was changed to 3 (the test still requires the version to be exactly the current one) and the suite was re-run in full |
| Frontend | `oxlint` 0 warnings and 0 errors; `tsc -b && vite build` clean; `npm audit --omit=dev`: 0 vulnerabilities |
| Python dependencies | `pip-audit -r deploy/requirements.lock`: no known vulnerabilities |
| Threat coverage document | `gen_threat_coverage_doc.py --check`: exit 0 |
| Secret scan (tracked files, 240 commits) | exit 1 with exactly the 3 known findings, all fingerprint `2d289a299c`, plus 1 fixture; no new finding; no value or prefix in the output |
| Key exposure | exit 1: one old key in history, not current; **no line says a current key is exposed** |
| Docker image | rebuilt from the committed tree; run bound to `127.0.0.1` only; the Round 6 container checks pass; the 22 checks added in this phase pass (file choice refused, history limits, nothing served from `/backups` or outside `/assets`, CSP, notice v3); runs as uid 10001, about 92 MiB; container and volume removed afterwards |
| CI | workflow parsed and its commands run locally; **no hosted run** |
| Caddy header handling | official Caddy 2.8.4, local binary, same `reverse_proxy` block as `deploy/Caddyfile`: replaced a client-supplied `X-Forwarded-For` and `X-Forwarded-Proto` |

## 7. Reproduce the checks

From the repository root (PowerShell shown; the same commands work in any shell).

```
git status --short                                    # what changed
python tools/verify_triage_freeze.py                  # frozen files at the tag: expect ok=17 mismatch=0
python tools/verify_triage_freeze.py HEAD             # and at HEAD
python -m pytest -q -p no:cacheprovider tests/test_predeploy_hardening.py      # this phase's regression tests
python -m pytest -q -p no:cacheprovider               # the full suite (about an hour on a busy laptop)
python tools/gen_threat_coverage_doc.py --check
python tools/secret_scan.py --local                   # tracked + history + untracked/ignored; prints fingerprints only
python tools/key_exposure_check.py                    # exit 1 now (old key in history, not current); exit 2 would mean rotate now
pip-audit -r deploy/requirements.lock --no-deps --disable-pip
cd frontend; npm ci; npm run lint; npm run build; npm audit --omit=dev
docker build -f deploy/Dockerfile -t habitus:probe .   # build only, nothing is pushed
python tools/container_security_probe.py --base http://127.0.0.1:8899 --container habitus-probe   # after: docker run -d --name habitus-probe -p 127.0.0.1:8899:8765 -v habitus-probe-data:/data habitus:probe
```

## 8. Verdict

**CONDITIONALLY READY**

Why not `BLOCKED`: there is no open P0, and every defect that could be demonstrated locally (R-01, R-02, R-03, R-05, R-08 to R-12) is fixed and has a regression test that was seen to fail without the fix. The old key (R-04) is not current and nothing has left this machine.

Why not `READY FOR NEXT VALIDATION STAGE`: four things are not done and cannot be done from here (C-2 is now done).
1. **C-1** the old key and the history question are the owner's to settle, and must be settled before any push;
2. ~~**C-2** the CI workflow is not installed and has never run on GitHub;~~ done 2026-10-30;
3. **C-3** the proxy check has not been repeated on the real host (the Vercel path has the shared-address limit in 4.3 until the secret-header fix is built and tested on a real Vercel deployment);
4. **C-4** Caddy has not obtained a real certificate on the real host (the rest of the compose stack was run);
5. **C-5** the privacy notice has not had legal review, and a real mail provider has not been tried.

Owner answers, 2026-10-29: the old admin key was never put on Vercel (nothing else was asked about; no Cloudflare tunnel or server was named), and the publishing route is a fresh repository from `git archive HEAD`, not a history rewrite. C-1 is therefore settled apart from the real-host check in C-3. Sign-up was also opened (invite optional, name and phone asked, 5 accounts per address per hour, `TELEMETRY_REQUIRE_INVITE=1` to close it); the sign-up notice is now version 3 (it also says that IP addresses are logged) and a lawyer should review it before strangers sign up (C-5).

Open items that are accepted, not fixed: R-07 and R-14 (defects inside protected files, guarded in the gateway, fixable only through an amendment), R-13, R-15, R-16, R-17.

Passing tests show that these specific behaviours hold in the places they were exercised. They are not evidence of production readiness, and this document is not an authorization to deploy.
