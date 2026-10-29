# Live Telemetry Collection Runbook

This runbook documents the operational lifecycle, privacy guarantees, verification procedures, and diagnostic tools for the V5 live context telemetry collectors.

---

## 1. Prerequisites and Python Environment

Before running any telemetry commands, ensure dependencies are installed (`psutil`, `requests`, `pandas`, `fastapi`, `uvicorn`).

Unless the package is installed into your environment, set `PYTHONPATH=src`:

In Windows PowerShell:
```powershell
$env:PYTHONPATH = "src"
```

In Linux / macOS / Bash:
```bash
export PYTHONPATH=src
```

Supported Operating Systems:
- **Windows**: Full context collection (Win32 input idle tracking and Authenticode signature verification).
- **Non-Windows**: Collectors execute in fail-safe mode with platform-unavailable metrics gracefully handled.

---

## 2. Privacy & The Consent Decision

Collection is **strictly opt-in** and fail-closed. By default, without explicit user consent recorded in `consent.json`, live collection tools refuse to execute (exit code 2).

### Human-Only Consent Procedure:
> **IMPORTANT**: Only the human user may grant consent. The automated AI assistant/agent must NEVER grant consent, must never create `consent.json`, and must never pass consent-granting flags.

The human user grants consent by running:
```bash
python -c "from telemetry.collectors import ConsentGate; ConsentGate(agent_dir='<agent_dir>', accept_flag=True).check_consent()"
```
This writes `<agent_dir>/consent.json` with the following structure:
```json
{
  "accepted": true,
  "date": "2026-10-20T12:00:00+00:00",
  "version": "0.5.0"
}
```

**Default Directory Note**: In `context_runner`, `--agent-dir` defaults to empty string `""` (`agent_dir=None`). There is no default directory on disk; if `--agent-dir` is omitted or empty, `ConsentGate` checks no file and refuses live collection.

### What IS Collected:
- **Process Metrics**: Basename, directory class (`system`, `program_files`, `user_profile`, `temp`, `downloads`), signature status (`signed`, `microsoft`, `unsigned`, `invalid`, `unknown`), category, resource rates (`cpu_pct`, `memory_mb`, `read_bytes_rate`, `write_bytes_rate`), interactive parentage (`ancestor_interactive`), and user active attribution (`spawn_user_active`).
- **Connection Events**: Active TCP socket counts and remote endpoints (remote IP, remote port, protocol, local port).
- **User Context**: Foreground process name, user idle duration (`user_idle_s`), and active indicator (`is_user_active`).

### What IS NEVER Collected:
- **NO command line arguments or parameters** (`cmdline`, `arguments`, `args` are strictly stripped).
- **NO full file system paths** (only coarse directory classifications).
- **NO file contents, document names, or data payloads**.
- **NO window titles, browser URLs, or browsing history**.
- **NO keystrokes, text inputs, or screen captures**.
- **NO network packet payloads**.

### Retention:
All ingested process samples, connection events, and triage evaluation records are subject to a **14-day retention** policy.

---

## 3. Starting the Server

The server application is provided by `telemetry.server:app` (a lazy ASGI application instance of `_LazyApp` wrapping `create_app` and reading `TELEMETRY_API_KEY` and `TELEMETRY_DATA_DIR` from the environment).

Set the API key in the environment:
In Windows PowerShell:
```powershell
$env:TELEMETRY_API_KEY = "your-secret-ingest-key"
```
In Linux / macOS / Bash:
```bash
export TELEMETRY_API_KEY="your-secret-ingest-key"
```

Start uvicorn:
```bash
python -m uvicorn telemetry.server:app --host 127.0.0.1 --port 8000
```

Verify that the server is operational:

In Windows PowerShell:
```powershell
curl.exe -H "x-api-key: $env:TELEMETRY_API_KEY" http://127.0.0.1:8000/api/triage/health
```

In Linux / macOS / Bash:
```bash
curl -H "x-api-key: $TELEMETRY_API_KEY" http://127.0.0.1:8000/api/triage/health
```

---

## 4. API Authentication

All triage endpoints require the `x-api-key` HTTP header. Set `TELEMETRY_API_KEY` in your shell environment rather than command-line arguments to avoid leaking secrets in process tables.

---

## 5. Starting the Context Runner

The context runner executes periodic collection ticks:

### Dry-Run Test (No Network / Consent Not Required)
```bash
python -m telemetry.context_runner --dry-run
```

### Starting Normal Collection
Once consent has been granted by the human user in `<agent_dir>`:
```bash
python -m telemetry.context_runner --agent-dir <agent_dir> --server-url http://127.0.0.1:8000 --device-id device-01 --interval 15.0
```

Supported flags (from `context_runner --help`):
- `--agent-dir AGENT_DIR`: Agent state directory for `consent.json` (defaults to empty string `""`).
- `--server-url SERVER_URL`: Telemetry server URL (default `http://127.0.0.1:8000`).
- `--device-id DEVICE_ID`: Device identifier (default `device-01`).
- `--interval INTERVAL`: Tick interval in seconds (default `15.0`).
- `--dry-run`: Print one fake batch and exit.
- `--api-key API_KEY`: Ingest API key (advisory warning: prefer `TELEMETRY_API_KEY` env var).

---

## 6. Verification with Health and Dashboard

Verify that telemetry is actively streaming and being triaged:

1. **Health Endpoint**:

   In Windows PowerShell:
   ```powershell
   curl.exe -H "x-api-key: $env:TELEMETRY_API_KEY" http://127.0.0.1:8000/api/triage/health
   ```

   In Linux / macOS / Bash:
   ```bash
   curl -H "x-api-key: $TELEMETRY_API_KEY" http://127.0.0.1:8000/api/triage/health
   ```

   Inspect the exact keys returned by the endpoint:
   - `alert_counts_by_severity`: Counts of stored alerts grouped by severity level.
   - `alert_outbox_pending`: alert rows whose write failed and are waiting for retry
   - `alert_outbox_dead`: rows that could not be parsed or failed 10 retries
   - `blind_spot_windows`: Number of windows evaluated as "insufficient_context".
   - `last_alert_per_device`: Latest alert timestamp per device ID.
   - `last_triaged_window_per_device`: Latest triaged window end timestamp per device ID.

2. **Alerts API**:

   In Windows PowerShell:
   ```powershell
   curl.exe -H "x-api-key: $env:TELEMETRY_API_KEY" http://127.0.0.1:8000/api/alerts
   ```

   In Linux / macOS / Bash:
   ```bash
   curl -H "x-api-key: $TELEMETRY_API_KEY" http://127.0.0.1:8000/api/alerts
   ```

   Verify active alerts and plain-language explanations.

3. **Triage Dashboard**:
   Open a browser to `http://127.0.0.1:8000/triage` for the interactive UI.

---

## 7. How to Stop

Stop the context runner cleanly using Ctrl+C or by targeting its specific PID. Never kill by process name alone.

In Windows PowerShell:
```powershell
Get-CimInstance Win32_Process | Where-Object { $_.CommandLine -like "*context_runner*" -and $_.ProcessId -ne $PID } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }
```

In Linux / Bash:
```bash
pkill -f "telemetry.context_runner"
```

---

## 8. How to Revoke Consent

To immediately revoke consent:
1. Delete `consent.json` from `<agent_dir>`:
   ```bash
   rm <agent_dir>/consent.json
   ```
2. Confirm the runner refuses to execute:
   ```bash
   python -m telemetry.context_runner --agent-dir <agent_dir>
   ```
   The runner will print the privacy notice and exit immediately with code `2`.

---

## 9. Diagnostic Utility: live_selftest.py

A non-intrusive diagnostic tool for local sanity checks.

```bash
python tools/live_selftest.py --local-selftest
```

The `--local-selftest` flag is required. The tool runs purely local read checks, waits for background signature resolutions, and prints aggregate summary counts without network or database activity.

Supported flags:
- `--local-selftest`: Required flag to run local selftest.
- `--no-hash`: Optional flag that disables executable hashing during process collection (`hash_enabled: no`).

Diagnostic outputs:
- Aggregate summary metrics for processes, connections, and context, including `hash_enabled` (`yes` or `no`).
- Per-phase timing (`phases:`): CPU and wall seconds measured for `process_pass_1`, `process_pass_2`, `connections`, `context`, `signature_wait`, and `total`.
- Process drop reasons breakdown (`drop_reasons:`): cumulative counts of dropped samples sorted by diagnostic label (e.g. `rejected:<field>`, `info_empty`, `exception:<Class>`).

---

## 10. Overhead Measurement: measure_collector_overhead.py

To measure local CPU and memory overhead across consecutive iterations:

```bash
python tools/measure_collector_overhead.py --agent-dir <agent_dir> --iterations 10 --interval 1.0
```

Supported flags:
- `--agent-dir AGENT_DIR`: Directory containing `consent.json` (required).
- `--iterations ITERATIONS`: Number of collection iterations to measure (default `10`).
- `--interval INTERVAL`: Interval between iterations in seconds (default `1.0`).

---

## 11. Collecting for 48h

When running continuous telemetry collection over an extended 48-hour window, use the read-only reporting utility to verify collection continuity, check rate stability, and identify gaps.

### How to Run the Report

Execute the read-only report over the server SQLite database:

```bash
python tools/telemetry_report.py --db <path-to-db>
```

To export aggregate metrics formatted as GitHub-compatible Markdown tables:

```bash
python tools/telemetry_report.py --db <path-to-db> --md <path-to-report.md>
```

The report strictly queries the SQLite database using read-only mode (`mode=ro`), never writes to the database file, and outputs aggregate numbers with no process names or filesystem paths.

### What Healthy Numbers Look Like

- **Samples per hour**: Expect values **near 240** samples/hour for active devices at a standard 15 s tick interval (3,600 s / 15 s = 240 samples/hour). Over a full 48-hour continuous collection, this corresponds to approximately 11,520 samples per device.
- **Collection gaps**: The count of gaps longer than 3 tick intervals (> 45 s) should remain **near 0 while the laptop is awake**. Occasional gaps are expected only when the machine enters sleep, suspend, or during system reboots.
- **Outbox health**: `alert_outbox_pending` and `alert_outbox_dead` should remain near **0**.
- **Triage blind spots**: `blind_spot_windows` should remain minimal relative to total processed triage windows.

### What to Do If the Agent Dies

If the telemetry collection agent crashes or terminates unexpectedly:
- **Do not automate background restart loops**.
- A human operator must manually inspect the reason for termination and restart the agent process:
  - In Windows PowerShell:
    ```powershell
    python -m telemetry.context_runner --agent-dir <agent_dir>
    ```
  - In Linux / macOS / Bash:
    ```bash
    python -m telemetry.context_runner --agent-dir <agent_dir>
    ```

---

## 12. Dashboard

The frontend dashboard provides a real-time web interface for inspecting registered devices, triage cascade steppers, live telemetry charts, and collection settings.

### Starting the Dashboard

1. Set the telemetry API key in your current shell session (**never store or save it in a file**):
   - In Windows PowerShell:
     ```powershell
     $env:TELEMETRY_API_KEY = Read-Host "API key"
     ```
   - In Linux / macOS / Bash:
     ```bash
     read -s -p "API key: " TELEMETRY_API_KEY
     export TELEMETRY_API_KEY
     ```

2. Optionally set the upstream telemetry server URL (defaults to `http://127.0.0.1:8000` if omitted):
   - In Windows PowerShell:
     ```powershell
     $env:TELEMETRY_SERVER_URL = "http://127.0.0.1:8000"
     ```
   - In Linux / macOS / Bash:
     ```bash
     export TELEMETRY_SERVER_URL="http://127.0.0.1:8000"
     ```

3. Run the frontend proxy server:
   ```bash
   python frontend/serve.py
   ```
   To override the listening port:
   ```bash
   python frontend/serve.py --port 8080
   ```

4. Open the local dashboard in your browser:
   ```
   http://127.0.0.1:8080
   ```

### Stopping the Dashboard

To stop the dashboard server:
- In the active terminal, press `Ctrl+C`.


