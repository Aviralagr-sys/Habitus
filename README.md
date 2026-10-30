# Habitus

Habitus is a self-hosted health and security monitor for laptops. A small agent on each computer reports system metrics every 15 seconds to a server you run. A web dashboard shows what is happening, raises alerts with the likely cause and the steps to fix it and, only after the person presses *Allow*, watches for signs of ransomware, weak Windows protection and suspicious start-up or network behaviour.

Habitus is an early-warning aid, not antivirus. It explains and warns; it blocks nothing by itself. [docs/LIMITATIONS_AND_HARDENING.md](docs/LIMITATIONS_AND_HARDENING.md) lists what it cannot do.

## Features

| Area | What it provides |
|---|---|
| Resource monitoring | About 75 metrics (CPU, memory, disk, network, connection counts, process counts, battery and temperature where the OS exposes them), kept for 90 days. Missing data is shown as a gap, never as zero. |
| Alerts | Threshold alerts and a spike detector that compares each reading with the device's own recent history. Each alert states a likely cause and the steps to fix it. |
| Activity (opt-in) | Which kind of program is using the machine (game, browser, call, build), so a spike can be explained. |
| Security (opt-in) | Indicators of ransomware-like file activity, Windows protection settings, start-up, USB and network changes, grouped into incidents with severity and confidence shown separately. Response actions are off by default and need typed approval. |
| Accounts | Sign-up with e-mail and password, separate data for every user, device keys that can only upload, and export or deletion of a person's own data. |
| Dashboard | A React web app: Command centre, Overview, Alerts, Activity, Security, Devices, Metrics, Timeline, Logs, Events and labels, Settings, Account. |

## How it fits together

```
 monitored computers                        Habitus server                         browser
┌────────────────────┐   HTTPS + device   ┌─────────────────────────────┐
│ telemetry-agent    │ ─────────────────► │ gateway: accounts, keys,    │ ◄──── dashboard
│ security sampler   │   key (spooled     │   rate limits, one private  │       (React app)
│ activity sampler   │   locally when     │   SQLite database per user  │
└────────────────────┘   offline)         │ monitor: alerts, spikes,    │
                                          │   analytics, retention      │
                                          └─────────────────────────────┘
```

[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) has the full data flow and says what is trusted with what.

| Command | Runs on | Purpose |
|---|---|---|
| `python -m telemetry.gateway` | the server | The multi-user front door; serves the dashboard and the API. `telemetry-server` starts the underlying single-user server. |
| `telemetry-agent` | every monitored computer | Samples metrics every 15 seconds and ships them to the server. |
| `python -m telemetry.monitor` | the server | Alerts, spike detection, per-user analytics and the 90-day cleanup. |
| `python -m telemetry.security_sampler`, `python -m telemetry.activity_sampler` | monitored computers, opt-in | Consent-gated security and activity checks. |
| `telemetry-export` | the server | Writes the stored samples as CSV or Parquet. |

## Quick start (one computer)

Requirements: Python 3.9 or newer and Node.js 20 or newer (to build the dashboard).

```bash
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install ".[all]"
cd frontend && npm ci && npm run build && cd ..
```

Start the server:

```bash
python -m telemetry.gateway --port 8765 --data-dir server_data
```

Open `http://localhost:8765/`, choose **Create account**, and save the recovery codes. The administrator key is saved in `server_data/api_key.txt`; keep it private.

Add a device: in the dashboard open **Account**, create a device key (shown once), and run the command it displays on the computer to monitor:

```bash
telemetry-agent --server http://localhost:8765 --key <DEVICE_KEY> --device-id my-laptop
```

Give every computer its own `--device-id`. If the server cannot be reached (laptop asleep, different network), samples wait in `~/.telemetry-agent/` and are delivered when it returns.

- `--keep-awake` (Windows, opt-in) stops Modern Standby and sleep while sampling on AC power, without changing the power plan.
- When the computer resumes from sleep the agent writes a `gap_marker`, so a sleep is never mistaken for a crash.
- To run in the background, use Windows Task Scheduler ("At log on") with the agent command, or the windowless supervisor: `python -m telemetry.watchdog` keeps the server, agent, monitor and samplers running (`python -m telemetry.watchdog run agent` runs a single job).

Export the stored samples (by default from `server_data/telemetry.db`; pass `--db server_data/users/<id>/telemetry.db` for one account's data, or use the export in **Settings**):

```bash
telemetry-export --out samples.csv                         # raw 15 s rows, all devices
telemetry-export --out samples_5min.parquet --resample 5min  # needs pyarrow
telemetry-export --out one.csv --device my-laptop --since 2026-10-10
```

The output has one row per `(device_id, ts)` and one column per metric. With `--resample`, `*_delta` columns are summed and other columns averaged; `n_samples == 0` marks a gap (empty, never a fake zero).

## Second device setup

By default the server listens on `127.0.0.1` only. To collect from another computer on the same network:

1. Create a certificate once: `python tools/make_cert.py <server IP or name>` (it writes `server_data/tls/cert.pem` and `key.pem`).
2. Start the server on all interfaces:
   ```bash
   python -m telemetry.gateway --host 0.0.0.0 --port 8765 --data-dir server_data
   ```
   A non-loopback bind is served over HTTPS on port 8766 (plain HTTP stays on `127.0.0.1`), and the server refuses to bind without a certificate.
3. Allow inbound TCP 8766 in the server's firewall (PowerShell as Administrator):
   ```powershell
   New-NetFirewallRule -DisplayName "Habitus HTTPS 8766" -Direction Inbound -LocalPort 8766 -Protocol TCP -Action Allow
   ```
4. On the other computer, trust the certificate (`REQUESTS_CA_BUNDLE=<path to cert.pem>`) and start the agent:
   ```bash
   telemetry-agent --server https://<server IP>:8766 --key <DEVICE_KEY> --device-id laptop-2
   ```

Do not expose the server to the internet without a reverse proxy that provides a real certificate; [DEPLOY.md](DEPLOY.md) describes the supported public setup (Docker, Caddy and automatic HTTPS).

## Security and privacy

The security part is opt-in per device. Nothing is collected before the person presses *Allow*; the server judges everything; no free text is stored; there is no remote shell. The agent never collects window titles, web addresses, file names or contents, keystrokes, screenshots or command lines. [docs/PRIVACY.md](docs/PRIVACY.md) states exactly what leaves the laptop and how long it is kept.

```bash
python -m telemetry.security_sampler --device-id my-laptop --dry-run   # shows what would be sent; sends nothing
python tools/ransomware_synthetic_test.py                              # safe synthetic file-activity self-test (temp folder only)
python tools/measure_security_overhead.py --seconds 180                # sampler CPU and memory on this machine
python tools/secret_scan.py                                            # committed secrets, including history (never prints a whole secret)
```

Run the sampler as administrator to read the Security log, Firewall log, BitLocker and TPM; without it those items show as *needs administrator*, never as healthy. After updating the code on a machine that already runs Habitus, restart its background services, because a process started before the update keeps the old code. A changed privacy notice pauses collection until the person presses *Allow* again.

## Deployment

[DEPLOY.md](DEPLOY.md) covers a public server (Docker Compose with Caddy and automatic HTTPS) and a private network. [docs/PREDEPLOY_HARDENING.md](docs/PREDEPLOY_HARDENING.md) records the pre-deployment review, the open items and the current verdict. [docs/LEGAL_REVIEW_BRIEF.md](docs/LEGAL_REVIEW_BRIEF.md) is the hand-over for a lawyer reviewing the privacy notices.

## API

Requests use a session cookie from the dashboard, or an `X-API-Key` header.

| Endpoint | Returns |
|---|---|
| `GET /api/devices` | Device metadata, sample counts, first and last seen |
| `GET /api/telemetry/latest?device=<id>` | Latest readings for one device |
| `GET /api/telemetry/series?device=<id>&metrics=...&range=...` | Down-sampled series for charts |
| `GET /api/export.csv` | Filtered CSV export (capped at 200,000 rows unless `limit` is given) |
| `POST /api/events` | Labels a time range, for example a staged download |

```bash
curl -X POST http://localhost:8765/api/events -H "X-API-Key: <KEY>" -H "Content-Type: application/json" \
  -d '{"device_id":"my-laptop","name":"big-download","label":"legit","start_ts":"2026-10-10T09:00:00+00:00","end_ts":"2026-10-10T09:20:00+00:00"}'
```

Timestamps are UTC.

## Development and tests

```bash
pip install -e ".[all,dev]" nbformat scikit-learn
python -m pytest -q tests acceptance_v5 acceptance_v6      # what the Linux CI job runs
python -m pytest -q                                        # the whole suite (Windows is the supported platform)
cd frontend && npm run lint && npm run build               # dashboard checks
```

| Folder | Contents |
|---|---|
| `tests/` | Unit and integration tests for the gateway, accounts, monitor, agent, security and deployment files |
| `acceptance/`, `acceptance_v2/` to `acceptance_v4/` | Acceptance suites from successive review rounds: data pipeline, API contracts, documentation honesty, dashboard source rules |
| `acceptance_v5/` | Acceptance tests for the triage engine. **Hash-frozen**: see below |
| `acceptance_v6/` | Live collectors, self-test tooling, run-book accuracy and the dashboard server |

These are test suites, not sample data, and the continuous-integration workflow runs them. Seventeen files (the triage engine, its design note, its configuration and the `acceptance_v5` tests) are pinned by hash in `acceptance_v5/FROZEN_SHA256.txt`. Changing one needs an entry in [AMENDMENTS.md](AMENDMENTS.md) and an updated hash; `python tools/verify_triage_freeze.py HEAD` must report `ok=17`. [CONTRIBUTING.md](CONTRIBUTING.md) has the rules for changes.

## Documentation

| Read this | For |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | components and data flow |
| [docs/THREAT_COVERAGE.md](docs/THREAT_COVERAGE.md) | what is covered, partly covered, or not covered (generated from `src/telemetry/threat_coverage.yaml`; a test fails if they drift) |
| [docs/EVENT_SOURCES.md](docs/EVENT_SOURCES.md) | which Windows logs are read, what needs administrator rights |
| [docs/RANSOMWARE_INDICATORS.md](docs/RANSOMWARE_INDICATORS.md) | what is measured, thresholds, measured results, limits |
| [docs/RESPONSE_POLICY.md](docs/RESPONSE_POLICY.md) | the few controlled actions, who approves, what is refused |
| [docs/PRIVACY.md](docs/PRIVACY.md) | what leaves the laptop and for how long it is kept |
| [docs/LIMITATIONS_AND_HARDENING.md](docs/LIMITATIONS_AND_HARDENING.md) | known limits and blind spots |
| [MULTIUSER.md](MULTIUSER.md) | accounts, sessions, device keys and per-user data |
| [LIVE_RUNBOOK.md](LIVE_RUNBOOK.md) | running and checking the live process and connection collectors |
| [AUDIT_REPORT.md](AUDIT_REPORT.md), [docs/PREDEPLOY_HARDENING.md](docs/PREDEPLOY_HARDENING.md) | audit rounds, scorecard, release-blocker register |

## Known limits

- Windows is the supported platform for the security features. On macOS, `conn.*` metrics are empty unless the agent runs with `sudo`; on Windows, run once as administrator if they are empty.
- Cross-device comparison has not been tested across several physical laptops.
- Agents must reach the server over the network. Across different networks, use a VPN such as Tailscale and point `--server` at its address.
- Only people who have agreed to it should run the agent on their computer.
