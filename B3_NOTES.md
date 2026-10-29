# B3 Collector Implementation Notes

## 1. Validated Components

### LiveProcessCollector (`src/telemetry/collectors_live.py`)
- **Lazy Imports**: `psutil` is imported lazily inside collection methods; importing `telemetry.collectors_live` incurs no psutil calls or native hooks.
- **Strict Validation Matrix**:
  - `pid`: integer > 0 (type `int`, rejects `bool`).
  - `create_time`: finite `float` > 0.
  - `name`: string of length 1 to 64 characters without path separators (`/` or `\`).
  - `cpu_pct`: finite numeric in `0.0 .. 6400.0`.
  - `memory_mb`: finite numeric in `0.0 .. 1_000_000.0`.
  - `read_bytes_rate` / `write_bytes_rate`: finite numeric >= 0.0.
  - Rejection: NaN, inf, negative values, and non-numeric strings are rejected and dropped, incrementing `validation_errors`.
- **Self-Exclusion**: Excludes the agent's own process by matching `(own_pid, own_create_time)`.
- **Capping and Ranking**: Returns the top N=40 processes per tick, sorted primarily by `cpu_pct` descending and secondarily by `memory_mb` descending.
- **Resilient Iteration**: Safely catches `psutil.NoSuchProcess`, `psutil.AccessDenied`, and `psutil.ZombieProcess` during process iteration without aborting the tick.
- **Sanitization**: Process records pass through `sanitize_process_sample` to drop prohibited fields (e.g., cmdline, full paths, arguments).

### LiveConnectionCollector (`src/telemetry/collectors_live.py`)
- **Endpoint Parsing**: `remote_ip` parsed via standard library `ipaddress.ip_address`.
- **Loopback and Unspecified Filtering**: Rejects loopback (e.g. `127.0.0.1`, `::1`) and unspecified (e.g. `0.0.0.0`, `::`) remote endpoints.
- **Port and Protocol Validation**:
  - `remote_port`: integer in range `0 .. 65535`.
  - `local_port`: integer in range `0 .. 65535` if provided.
  - `proto`: validated to `tcp` or `udp`.
- **Deduplication and Capping**:
  - Reuses the existing `filter_connection_events_cap` helper from `src/telemetry/triage.py`.
  - Sockets are grouped per-process and deduped by `(remote_ip, remote_port)` endpoint before capping at 50 per process.
  - Beacon Protection: Repeated junk sockets (e.g., 60 connections to the same endpoint) cannot evict distinct destination endpoints or beacon sockets from other processes.
- **AccessDenied Handling**: If connection enumeration fails with `psutil.AccessDenied`, the error is recorded in `collector_errors` and returns an empty list rather than raising an unhandled exception.
- **Sanitization**: Sockets pass through `sanitize_connection_event` to retain only allowed fields.

### ContextClient (`src/telemetry/context_client.py`)
- **Batch Construction**: `build_batch(tick)` produces payloads conforming to `/api/context/ingest` with canonical ISO-8601 UTC timestamps (`YYYY-MM-DDTHH:MM:SSZ`) across all rows.
- **Transmission**: POST requests via `requests` with bounded retries and exponential backoff.
- **API Key Privacy**: The API key is passed strictly in headers and is never output to logging messages or error strings.
- **Drop Policy**: Failed ingest posts are counted in `failed_posts` and dropped without local disk spooling.

### ContextRunner (`src/telemetry/context_runner.py`)
- **Consent Gate**: Refuses collection if `consent.json` is missing or unaccepted.
- **Heartbeat Reporting**: Emits honest `collector_heartbeat` events to `/api/events` with notes `{"connection_events": bool, "os_events": false}` reflecting current collector availability.
- **CLI Options**:
  - `--dry-run`: Uses fake collectors and prints a single formatted batch to stdout without running live collectors.
  - Live execution: Exits with code 2 if consent is not granted.

## 2. What Is Not Validated (Current Scope Limitations)

- **No OS Event Log Reader**: Live OS security/maintenance event collection is deferred. The runner currently reports `os_events: false` in heartbeats.
- **No Live Host Execution**: No live collector daemon was executed on this host machine. All collector logic is verified offline with mock fixtures and unit tests.
- **No Disk Spooling**: Ingestion failures are dropped rather than persisted to an offline spool file.

## 3. Metric Name and Unit Alignment Check

UNVERIFIED - open item

### Verified
- **System Metric `memory.percent`**: Measures overall host RAM usage as a percentage (`0.0% .. 100.0%`).
- **Process Metric `memory_mb`**: Measures per-process resident set size (RSS) normalized to megabytes (`MB`).
- **Live Process Collection**: `LiveProcessCollector` correctly extracts `memory_info().rss` and converts bytes to megabytes (`MB`).

### Unverified (Open Items)
- **Triage Heuristic Alignment**: Whether triage heuristics that evaluate memory spikes correctly correlate process-level `memory_mb` against host-level `memory.percent` across different total physical RAM configurations is unverified.
- **Dynamic Threshold Scaling**: Whether `memory_mb` thresholds dynamically scale with total host memory or assume a fixed RAM baseline is unverified.
- **Disk IO Unit Mismatch**: `diskio.*_delta` is a system-wide per-interval delta mapped onto a per-process rate name (`disk.*_bytes_rate`), as UNVERIFIED - unit mismatch.

## 4. Round D decisions

- **Triage Metric Sets Export**: `src/telemetry/triage.py` is frozen and defines `CPU_METRICS`, `MEM_METRICS`, `IO_METRICS` inside `triage()` rather than at module scope. (Note: The initial Round D approach in `telemetry/__init__.py` was superseded in Round E by `src/telemetry/triage_metrics.py` which reads the AST in read-only fashion without modifying `telemetry/__init__.py` or module namespaces).
- **Fail-Closed Metric Mapping**: In `ParquetDetectionSource`, detector metrics that are not in triage's CPU, MEM, or IO vocabularies (such as `conn.*` and unmapped counters) are passed through under their raw name to ensure triage's J1 rule fails closed (preventing spurious `explained_*` verdicts), and counted under `source.passthrough_unsupported_metrics`. Windows with only connection metrics are never skipped.
- **SignatureResolver Command Binding & Explorer Status**: In `evidence/sig_real_D0.txt`, explorer was reported as `unknown` instead of `microsoft` because the previous command invocation form (`powershell.exe -Command param($p) ... <path>`) treated the trailing path as an executable command invocation rather than binding it to parameter `$p`. (Note: The command invocation form was superseded in Round E by passing the path strictly via the `TELEMETRY_SIG_PATH` environment variable).
- **explain() Stored Alert Evidence Unpacking & Legacy Keys Removal**:
  - In `src/telemetry/alerts.py`, `explain()` previously unpacked `evidence_json` as `data = {**result_or_alert, "evidence": ev_data}`, which placed the outer triage result dict under `evidence` and caused `persistence_k`, `tier`, `secondary_finding`, and inner triage `evidence` dicts (`os_maintenance`, `network_analysis`, etc.) to be missed when explaining stored alerts from `list_alerts()` or `get_alert()`. Corrected to `{**result_or_alert, **ev_data}` with `data["evidence"] = ev_data["evidence"]`.
  - In `AlertStore.record_alert`, severity "none" stores no row (verdicts with `severity == "none"`, including `explained_*` nominal and `insufficient_context`, return `None` and store no row in the `alerts` table; only non-none severities are persisted).
  - Removed legacy guessed evidence keys from `explain()` that were not present in real triage engine outputs: `data.get("os_missing")`, `data.get("conn_missing")`, `data.get("context_missing")`, `evidence.get("context_missing")`, and tuple/set/list iterations on `sources_missing`.
- **Process Provenance & Interactive Ancestors**: Added named constants `INTERACTIVE_ANCESTORS` and `NON_INTERACTIVE_ROOTS` with docstrings. `ancestor_interactive` is evaluated by walking nearest-first up to 8 ancestor levels (True if `INTERACTIVE_ANCESTORS` encountered first, False if `NON_INTERACTIVE_ROOTS` encountered first, else None). `spawn_user_active` provenance is evaluated on first sight of `(pid, create_time)` in this collector instance: set to 1 ONLY if (a) not the collector's first collect pass, (b) process age `(now - create_time) <= 2 * tick_interval_s`, (c) `context_source.last_sample` has `is_user_active == 1`, and (d) that context sample is `<= 2 * tick_interval_s` old; otherwise 0. The flag is retained across ticks and pruned when the process terminates. Limits: processes started prior to agent startup, during the first collection pass, or when user idle context is missing/stale evaluate to 0 (conservative non-attribution).

## 5. Round E decisions

- **E1 (SignatureResolver Security & Hang)**: Path passed exclusively via `TELEMETRY_SIG_PATH` environment variable to child PowerShell process with fixed script string and no argument interpolation or re-parsing. Subprocess execution uses `Popen(..., shell=False, stdin=DEVNULL, creationflags=CREATE_NO_WINDOW)`; on timeout, entire process tree terminated via `taskkill /T /F /PID <pid>` with bounded communicate wait. `ThreadPoolExecutor` replaced with daemon worker threads on `queue.Queue` so Python interpreter exit never hangs on pending or stuck tasks. Python `parse_subject_for_microsoft` is the single authoritative implementation for Microsoft subject matching. Real verification rewritten as `tools/sig_real_check.py` without `os._exit`, verifying Explorer, Program Files signed exe, Python, missing file, temp copy with `;` and space, and injection marker non-existence within 40 s.
- **E2 (Alert Policy Revert)**: Reverted `record_alert` so that verdicts with `severity == "none"` (including `explained_*` nominal and `insufficient_context`) return `None` and do not store any rows in `alerts` table. Verified that `/api/alerts` never lists `severity == "none"` rows, and `explain()` on original nominal results still retains all 5 cascade steps.
- **E3 (Triage Metrics AST Export)**: Reverted `src/telemetry/__init__.py` to just `__version__ = "0.1.0"`. Created `src/telemetry/triage_metrics.py` which reads `CPU_METRICS`, `MEM_METRICS`, and `IO_METRICS` directly from `src/telemetry/triage.py` AST in read-only fashion without setting attributes on `telemetry.triage` or importing `telemetry.triage` at package import time. Definitions are verified to match across both function-local instances and exposed as `frozenset`.
- **E4 (explain Network Step De-duplication)**: De-duplicated identical suspicious network findings in first-seen order with `(xN)` counts, and capped the network step reason string at 400 characters.
- **E5 (Small Fixes & Outbox Dead Queue)**:
  - Removed dead `dropped_unmapped_metrics` attribute on `ParquetDetectionSource` and reset `passthrough_unsupported_metrics = 0` at the start of each `list_windows()` call.
  - Used modular tick arithmetic `((tick - dwTime) & 0xFFFFFFFF)` in `LiveContextCollector` to correctly handle 32-bit DWORD wrap past 0.
  - Implemented `alert_outbox_dead` table; rows with unparseable JSON or with attempts capped at 10 are deleted from `alert_outbox`, recorded into `alert_outbox_dead`, and reported under `alert_outbox_dead` in `get_health()`.

## 6. Round F decisions

- **F1 (Live Selftest Diagnostic Utility)**: Created `tools/live_selftest.py` with mandatory `--local-selftest` flag check (refusing with exit code 2 otherwise). Runs `LiveProcessCollector` twice (5s apart), `LiveConnectionCollector` once, and `LiveContextCollector` once, polling up to 45s for signature resolutions. Emits strictly aggregate counts and status fields; never outputs process names, executable paths, IP addresses, or ports. Protected by a hard 90s daemon watchdog timer calling `os._exit(1)` as a failsafe.
- **F2 (spawn_user_active Conservative Provenance)**: `LiveContextCollector` records `last_sample` and `last_collected_mono`. `LiveProcessCollector` accepts optional `context_source` and `tick_interval_s` (default 15s). Evaluates `spawn_user_active = 1` conservatively on first sight if and only if not the first pass, process age `<= 2 * interval`, context active, and context sample `<= 2 * interval` old. Pruned upon process termination. Wired into `create_live_collector_manager`.

## 7. Round K decisions

- **K1 (Bulk PPID Map Per Pass)**: Removed `ppid` from `attrs` passed to `process_iter` / `as_dict`. Live process collection invokes `psutil._ppid_map()` once per collection pass (with fallback to per-process `proc.ppid()` on `AttributeError`), preventing O(N^2) ppid lookups on Windows.
- **K2 (Protected Process CPU Sampling Mitigation)**: Protected processes are sampled for CPU usage at 1/4 the tick rate (`SLOW_PID_EVERY_N_TICKS = 4`). Protected/system processes encounter AccessDenied when querying `cpu_times()`, causing psutil to silently fall back to an ~8ms full system snapshot per protected PID (~162 PIDs = ~1.3s CPU penalty every tick). PIDs taking > 3ms (`SLOW_CPU_READ_S = 0.003`) are marked slow and re-read only every 4th tick, reusing the previous `cpu_pct` value on intermediate ticks. A reused value is not new information and avoids re-paying the fallback penalty on steady state ticks. The slow mark is pruned when the PID terminates. Selftest reports `slow_pids_flagged` count.

## 8. Round L decisions

- **L1 (Measurement Diagnostics)**: Added `--ticks N` (1..9, default 2) to run N passes and report `tick_cpu_seconds` and `slow_refreshed_per_tick` with dynamic watchdog scaling (`max(90, 60 + 8*N)`). Added `--ab-slow-cache` for 4-pass back-to-back comparison of uncached vs cached collectors without emitting PIDs or paths.
- **L2 (Staggered Slow PID Refresh)**: Staggered slow PID refreshes across ticks using deterministic per-PID phase assignment `(collect_pass_count + phase) % n == 0` spread evenly over `0..n-1`. Instead of all protected processes refreshing on the same tick (which caused ~1.8s refresh spikes every 4th tick), each tick refreshes ~1/4 of slow processes, flattening CPU usage to a constant low profile across passes. Refreshes are staggered so that slow PIDs are refreshed in balanced batches without refresh spikes.

## 9. Blocked
(None currently)
