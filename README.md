# telemetry-platform

Your own Telegraf + InfluxDB, in Python. Three commands:

| Command | Runs on | Does |
|---|---|---|
| `telemetry-server` | **your PC (admin)** | Central database + API + Observability Monitoring Dashboard |
| `telemetry-agent`  | **every PC** (yours too) | Samples ~75 metrics every 15 s, ships them to your PC |
| `telemetry-export` | your PC | Turns the database into a CSV/Parquet dataset |

```
 laptop-B ─┐
 laptop-C ─┼── HTTP POST (API key) ──►  YOUR PC: telemetry-server ──► server_data/telemetry.db
 laptop-D ─┘   (spooled locally if offline)                       ├──► Observability Dashboard (Web UI)
                                                                  └─► telemetry-export ──► dataset.parquet
```

## 1. Install (every PC)
```bash
python -m venv venv && source venv/bin/activate        # Windows: venv\Scripts\activate
pip install .            # agent only
pip install ".[all]"     # on YOUR PC: adds server + parquet
```

## 2. Start the server & dashboard (your PC only)
```bash
telemetry-server --port 8765 --data-dir server_data
```
It prints an **API key** (saved in `server_data/api_key.txt`) and your agent command. Find your PC's IP
(`ipconfig` / `ip addr`), e.g. `192.168.1.10`. Allow inbound TCP 8765 in your firewall.
- **Monitoring Dashboard**: `http://localhost:8765/` (interactive live charts, device metrics, fleet overview, dark/light mode).
- **Protected API access**: Enter the API key in the UI header to authorize telemetry streams.

## 3. Start an agent (every PC, including yours)
```bash
telemetry-agent --server http://192.168.1.10:8765 --key <API_KEY> --device-id aviral-pc
```
Use a **unique `--device-id`** per machine. Let it run 24/7 for the whole collection period.
If the server is unreachable (laptop asleep, other network) samples are spooled in
`~/.telemetry-agent/` and delivered automatically when it comes back.

- **Opt-in Keep Awake (`--keep-awake`)**: On Windows, pass `--keep-awake` to prevent Modern Standby/sleep while sampling on AC power using Windows `SetThreadExecutionState(ES_CONTINUOUS | ES_SYSTEM_REQUIRED)` without modifying global system power plans.
- **Sleep Marker Logging**: If the system suspends, upon resume the agent automatically detects monotonic drift (>60s) and writes a structured `gap_marker` into the spool so the downstream pipeline distinguishes machine sleep from process crashes.
- **Background Supervision**: Run detached using PowerShell scripts in `server_data/` (`run_agent.ps1`, `watchdog.ps1`) or Windows Task Scheduler "At log on".


## 4. Get the dataset
```bash
telemetry-export --out dataset_raw.csv                       # raw 15 s rows, all devices
telemetry-export --out dataset_5min.parquet --resample 5min  # resampled for TSA (needs pyarrow)
telemetry-export --out one.csv --device aviral-pc --since 2026-10-10
```
Wide format: one row per `(device_id, ts)`, one column per metric. With `--resample`, `*_delta`
columns are summed, others averaged; `n_samples == 0` marks a gap (NaN, never a fake zero).

## Metrics collected (Telegraf equivalents)
`cpu.*` (total/per-core min-max, user/system/idle/iowait, freq, ctx switches, interrupts, load avg) ·
`mem.*`, `swap.*` · `disk.*` (usage) · `diskio.*` (bytes/ops/time deltas) · `net.*` (bytes/packets/errors/drops deltas) ·
`conn.*` (TCP-state counts, UDP count, unique remote hosts — **count only**) · `proc.*` (counts by status, threads) ·
`sys.*` (uptime, users, battery, temperature, fans — NaN where the OS doesn't expose them).

**Never collected:** process names, command lines, IP addresses/ports, URLs, file names, window titles, keystrokes.

This list is the **telemetry agent only**. The separate, opt-in security sampler (below) collects more, but only after the person presses *Allow* for that device.

## Security part (opt-in, Habitus)
Detects *indicators* (never verdicts) of ransomware-like file activity, weak Windows protection, suspicious start-up and network behaviour, and groups them into incidents with **severity and confidence shown separately**. Nothing is collected before consent; the server judges everything; no free text is stored; there is no remote shell.

| Read this | For |
|---|---|
| [docs/THREAT_COVERAGE.md](docs/THREAT_COVERAGE.md) | what is covered, partly covered, or not covered (generated from `src/telemetry/threat_coverage.yaml`; a test fails if they drift) |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | components and data flow |
| [docs/EVENT_SOURCES.md](docs/EVENT_SOURCES.md) | which Windows logs are read, what needs administrator rights, how "could not look" is shown |
| [docs/RANSOMWARE_INDICATORS.md](docs/RANSOMWARE_INDICATORS.md) | what is measured, thresholds, measured results, limits |
| [docs/RESPONSE_POLICY.md](docs/RESPONSE_POLICY.md) | the few controlled actions, who approves, what is refused |
| [docs/PRIVACY.md](docs/PRIVACY.md) | exactly what leaves the laptop and for how long it is kept |

```bash
python -m telemetry.security_sampler --device-id my-laptop --dry-run   # show what would be sent; sends nothing
python tools/ransomware_synthetic_test.py          # safe synthetic file-activity self-test (temp folder only)
python tools/measure_security_overhead.py --seconds 180   # sampler CPU and memory on this machine
python tools/secret_scan.py                        # committed secrets, including git history (never prints a whole secret)
python tools/container_security_probe.py --base http://127.0.0.1:8899 --container habitus-probe   # security flow inside the Docker image
```

After updating the code on a machine that already runs Habitus, restart its background services (stop the `telemetry.watchdog` processes and run `server_data\start_background_services.ps1`): a server or sampler started before the update keeps the old code, so new Security tabs answer "Not found" until it restarts. A changed privacy notice pauses collection until you press *Allow* again. To build the Resource anomalies history from samples saved before the monitor ran spike detection, run `python -m telemetry.backfill --data-dir server_data` once (it replays the detector over the saved samples, raises no alerts, and does nothing if it already ran).
Run the sampler as administrator to unlock the Security log, Firewall log, BitLocker and TPM; without it those show as *needs administrator*, never as healthy.

## Observability Dashboard (Built-in)
The central server serves a rich, responsive observability dashboard at `http://localhost:8765/`:
- **Fleet Overview**: Online/offline device statuses, coverage durations, and fleet-wide metric summaries.
- **Interactive Metric Charts**: Time-series graphs for CPU (total/per-core/load), Memory, Disk I/O, Network Throughput, and Socket Connection States.
- **Time Controls**: Filter by range (`15m`, `1h`, `6h`, `24h`, `7d`) with real-time 15-second polling.
- **Data Integrity**: Missing data rendered as visible gaps (never fake zeroes); deltas converted accurately to rates.
- **Themes**: Native light and dark themes with accessible contrast and responsive layouts.

### Dashboard & Telemetry API Endpoints
- `GET /`: Observability dashboard UI (HTML/CSS/JS).
- `GET /api/devices`: Fleet device metadata, sample counts, first/last seen (requires `X-API-Key`).
- `GET /api/telemetry/latest?device=<id>`: Latest instantaneous gauges for a machine (requires `X-API-Key`).
- `GET /api/telemetry/series?device=<id>&metrics=...&range=...`: Downsampled time-series for charting (requires `X-API-Key`).
- `GET /api/export.csv`: Filtered wide CSV dataset dump (requires `X-API-Key`).
- `POST /api/events`: Ground-truth staged event labeling (requires `X-API-Key`).

## Labelling staged events (needed for evaluation)
```bash
curl -X POST http://localhost:8765/api/events -H "X-API-Key: <KEY>" -H "Content-Type: application/json" \
  -d '{"device_id":"aviral-pc","name":"big-download","label":"legit","start_ts":"2026-10-10T09:00:00+00:00","end_ts":"2026-10-10T09:20:00+00:00"}'
```
(Timestamps are UTC.) Stored in the `events` table of the same database.

## Second device setup (Connecting an additional machine)

By default, the telemetry server binds to `127.0.0.1` for local-only safety. To collect telemetry from a second physical laptop on the local network:

1. **Start the server bound to `0.0.0.0`**:
   ```bash
   python -m telemetry.server --host 0.0.0.0 --port 8765 --data-dir server_data
   ```
   Or using the PowerShell runner:
   ```powershell
   .\server_data\run_server.ps1 -BindHost "0.0.0.0"
   ```

2. **Open the firewall port on the host PC (PowerShell as Administrator)**:
   ```powershell
   New-NetFirewallRule -DisplayName "Habitus Server Port 8765" -Direction Inbound -LocalPort 8765 -Protocol TCP -Action Allow
   ```

3. **Start the agent on the second laptop**:
   ```bash
   python -m telemetry.agent --server http://<HOST-PC-IP>:8765 --key <API_KEY> --device-id laptop-secondary --interval 15
   ```

**Security Warning**: Transport communications are unencrypted plain HTTP. Protect your API key, ensure inbound traffic is strictly restricted to your private local network or VPN, and never expose port 8765 to the public internet.

## Known limits
- Single device operation is currently active; cross-device peer-corroboration remains untested across multiple physical laptops.
- Agents must reach your PC over the network (same Wi-Fi/LAN). Different networks -> use a VPN overlay such as Tailscale and point `--server` at its IP.
- macOS: `conn.*` is NaN unless the agent runs with sudo. Windows: run once as admin if `conn.*` is NaN.
- Transport is plain HTTP + API key: fine on a trusted LAN/VPN, not for the open internet.
- Only people who have agreed to it should run the agent on their laptop.

