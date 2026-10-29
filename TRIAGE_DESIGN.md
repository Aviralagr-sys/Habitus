# TRIAGE_DESIGN: Automatic Spike Triage Subsystem (V5)

Date: 2026-10-17  
Target Version: Telemetry Platform V5  
Authors: Platform & Data Science Engineering  

---

## 1. Executive Architecture

The V5 Triage Subsystem operates downstream of the existing STL/SARIMA detector. The detector continues to detect and flag candidate anomaly windows without any scoring or threshold changes. The triage engine inspects the window's granular process, context, OS maintenance, and network states to determine **why** the spike occurred.

In addition to the sequential cascade, a mandatory **Side-Scan** runs on **EVERY** flagged window (including windows that successfully find an explanation in Steps 1–3). If the side-scan detects active outbound beaconing, connections to suspicious ports, or strong threat traits, the findings are attached as a `secondary_finding` and the alert tier is elevated to `investigate`. An explanation in user activity or application history cannot mask concurrent suspicious network activity.

```mermaid
flowchart TD
    A["Detector Flag: Window [t_start, t_end]"] --> B{"Triage Cascade"}
    B --> S0["0. Context Coverage Gate (>= min_tick_coverage_ratio)"]
    S0 -->|"Coverage < 80%"| R0["insufficient_context (Tier: unknown)"]
    S0 -->|"Coverage >= 80%"| S05["0.5 Process Trait & Authenticode Pre-Gate"]
    S05 --> S1["1. User Activity & Inbound Flow Attribution"]
    S1 -->|"Explained"| R1["explained_user"]
    S1 -->|"No"| S2["2. App Behaviour Check (Median/MAD, Non-LOLBin)"]
    S2 -->|"Explained"| R2["explained_app"]
    S2 -->|"No"| S3["3. OS Maintenance Check (Routine Events, Wake!=SkipNet)"]
    S3 -->|"Explained"| R3["explained_os"]
    S3 -->|"No"| S4["4. Network Analysis & Beaconing"]
    S4 -->|"Suspicious + k >= 2 + Steps 1-3 Valid"| R4["unexplained_threat"]
    S4 -->|"Suspicious (k < 2 or missing OS/Proc data)"| R5["network_suspicious"]
    S4 -->|"No Network Anomaly"| R6["unexplained_no_network"]
    R1 & R2 & R3 --> SCAN{"Mandatory Side-Scan"}
    SCAN -->|"Beaconing / Suspicious Port / Strong Trait Found"| SEC["Attach secondary_finding & Raise Tier to investigate"]
    SCAN -->|"Clean"| NOM["Retain nominal Tier"]
```

### 1.1 Closed Verdict Set

The triage subsystem produces strictly one of seven mutually exclusive primary verdicts from a closed enumeration:

| Verdict | Severity Tier | Definition |
| :--- | :--- | :--- |
| `insufficient_context` | `unknown` | Missing process/context telemetry (<80% tick coverage) or historical window pre-dating V5. |
| `explained_user` | `nominal`* | Attributed to interactive user applications ($\ge 70\%$ share of fired metrics, sane path, valid signature, active input, or active-input provenance). |
| `explained_app` | `nominal`* | Attributed to known background non-interactive applications within historical median/MAD bounds ($\ge 70\%$ share of fired metrics; LOLBins excluded). |
| `explained_os` | `nominal`* | Attributed to genuine OS maintenance (Windows Update, routine Defender scans 1000/1001/2000; threat detections excluded). |
| `unexplained_threat` | `critical` | Persistent ($k \ge 2$) suspicious network beaconing or strong threat process traits with Steps 1–3 fully executed with valid data. |
| `network_suspicious` | `investigate` | Anomalous network indicators pending persistence verification ($k < 2$) or when OS/process telemetry is partially missing. |
| `unexplained_no_network` | `investigate` | Host spike unexplained by Steps 1–3 (or weak trait process), with network analysis verifying zero anomalous outbound connections or beaconing. |

*\*Note: If the mandatory Side-Scan detects concurrent suspicious network findings on an explained window, the verdict retains its primary label but its tier is elevated to `investigate` with `secondary_finding` populated.*

---

## 2. Database Schemas & Storage Design

Per **Hard Rule 2**, existing tables (`samples`, `events`, `devices`) are never rewritten, migrated, or deleted. All new telemetry is isolated in dedicated tables.
To maintain **Hard Rule 3** (where `loop_state/verify_protected.py` verifies the exact SHA-256 hash of `sqlite_master` in `server_data/telemetry.db`), the new tables reside in:
- **Primary architecture (`server_data/telemetry_context.db`)**: Completely decouples triage and process samples from the frozen baseline database, ensuring `verify_protected.py` passes without modifying `protected_hashes.json`.

### 2.1 Table Schemas

```sql
-- 1. Process Telemetry Samples (Top N per tick)
CREATE TABLE IF NOT EXISTS process_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL,
    ts TEXT NOT NULL,                         -- ISO-8601 UTC (e.g. '2026-10-17T12:00:00Z')
    pid INTEGER NOT NULL,
    create_time REAL NOT NULL,                -- Process creation timestamp (epoch seconds) for PID disambiguation
    name TEXT NOT NULL,                       -- Process name only (e.g. 'cargo.exe')
    exe_hash TEXT,                            -- SHA-256 content hash (lazy background computation; NULL until ready; 50MB cap)
    exe_class TEXT NOT NULL,                  -- 'system' | 'program_files' | 'user_profile' | 'temp' | 'other'
    is_signed INTEGER NOT NULL DEFAULT -1,    -- 1 = signed, 0 = unsigned, -1 = check unavailable
    category TEXT,                            -- From process_catalog.yaml (e.g. 'build_tool', 'self')
    parent_name TEXT,                         -- Parent process name (e.g. 'cmd.exe')
    ancestor_interactive INTEGER DEFAULT NULL,-- 1 = yes, 0 = no, NULL = unreadable (computed once at first sight)
    spawn_user_active INTEGER DEFAULT NULL,   -- 1 = yes, 0 = no, NULL = unreadable (user active when process spawned)
    cpu_percent REAL NOT NULL DEFAULT 0.0,    -- Raw psutil cpu_percent
    mem_rss_bytes INTEGER NOT NULL DEFAULT 0,
    mem_percent REAL NOT NULL DEFAULT 0.0,
    io_read_bytes_delta INTEGER NOT NULL DEFAULT 0,
    io_write_bytes_delta INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_proc_dev_ts ON process_samples(device_id, ts);
CREATE INDEX IF NOT EXISTS idx_proc_ts ON process_samples(ts);
CREATE INDEX IF NOT EXISTS idx_proc_dev_name ON process_samples(device_id, name);

-- 2a. Connection Events (New sockets vs previous snapshot; key includes local_port; capped at 50/proc/tick)
CREATE TABLE IF NOT EXISTS connection_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL,
    ts TEXT NOT NULL,                         -- ISO-8601 UTC tick timestamp
    pid INTEGER,                              -- Owning PID (nullable if transient)
    create_time REAL,                         -- Owning process creation timestamp
    process_name TEXT,                        -- Owning process name (e.g. 'msedge.exe')
    exe_hash TEXT,                            -- SHA-256 content hash of executable
    proto TEXT NOT NULL,                      -- 'tcp' | 'udp'
    local_addr TEXT NOT NULL,                 -- Local IP
    local_port INTEGER NOT NULL,              -- Local ephemeral port (included to capture distinct new socket opens)
    remote_addr TEXT NOT NULL,                -- Remote IP
    remote_port INTEGER NOT NULL,             -- Remote port
    state TEXT NOT NULL                       -- Socket state (e.g. 'ESTABLISHED', 'SYN_SENT')
);
CREATE INDEX IF NOT EXISTS idx_connev_dev_ts ON connection_events(device_id, ts);
CREATE INDEX IF NOT EXISTS idx_connev_remote ON connection_events(device_id, remote_addr, remote_port);

-- 2b. Aggregated Network Connection Flows (5-minute rolling flow window; local_port dropped for aggregation)
CREATE TABLE IF NOT EXISTS connection_flows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL,
    ts TEXT NOT NULL,                         -- ISO-8601 UTC flow aggregation window end
    pid INTEGER,                              -- Owning PID
    create_time REAL,                         -- Owning process creation timestamp
    process_name TEXT,                        -- Owning process name
    exe_hash TEXT,                            -- SHA-256 content hash of executable
    proto TEXT NOT NULL,                      -- 'tcp' | 'udp'
    local_addr TEXT NOT NULL,                 -- Local IP (local_port dropped to aggregate flows)
    remote_addr TEXT NOT NULL,                -- Remote IP
    remote_port INTEGER NOT NULL,             -- Remote destination port
    state TEXT NOT NULL,                      -- 'AGGREGATED_FLOW'
    flow_count INTEGER NOT NULL DEFAULT 1,    -- Total new connection transitions observed in 5-minute bucket
    first_seen TEXT NOT NULL,                 -- ISO-8601 UTC
    last_seen TEXT NOT NULL                   -- ISO-8601 UTC
);
CREATE INDEX IF NOT EXISTS idx_connflow_dev_ts ON connection_flows(device_id, ts);
CREATE INDEX IF NOT EXISTS idx_connflow_remote ON connection_flows(device_id, remote_addr, remote_port);
CREATE INDEX IF NOT EXISTS idx_connflow_proc ON connection_flows(device_id, process_name);

-- 3. Context & Foreground Samples
CREATE TABLE IF NOT EXISTS context_samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL,
    ts TEXT NOT NULL,                         -- ISO-8601 UTC
    foreground_process TEXT,                  -- Foreground process name only (e.g. 'Code.exe')
    user_idle_s REAL,                         -- Seconds since last user keyboard/mouse input
    is_user_active INTEGER DEFAULT NULL       -- 1 = active, 0 = idle, NULL = unknown/unreadable (fail-closed)
);
CREATE INDEX IF NOT EXISTS idx_ctx_dev_ts ON context_samples(device_id, ts);
CREATE INDEX IF NOT EXISTS idx_ctx_ts ON context_samples(ts);

-- 4. Operating System & Maintenance Events
CREATE TABLE IF NOT EXISTS os_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT NOT NULL,
    ts TEXT NOT NULL,                         -- ISO-8601 UTC event timestamp
    provider TEXT NOT NULL,                   -- e.g. 'Microsoft-Windows-WindowsUpdateClient'
    event_id INTEGER NOT NULL,                -- Documented Event ID
    event_name TEXT NOT NULL,                 -- Normalized name (e.g. 'defender_scan_start')
    level TEXT NOT NULL                       -- 'Information' | 'Warning' | 'Error'
);
CREATE INDEX IF NOT EXISTS idx_os_dev_ts ON os_events(device_id, ts);
CREATE INDEX IF NOT EXISTS idx_os_ts ON os_events(ts);
```

### 2.2 Retention, Privacy Policy & Volume Figures
- **Retention Period**: Strictly **14 days**.
- **Purge Job**: Uses strict ISO-8601 UTC string formatting (`strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-14 days')`) matching stored timestamps:
  ```sql
  DELETE FROM process_samples WHERE ts < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-14 days');
  DELETE FROM connection_events WHERE ts < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-14 days');
  DELETE FROM connection_flows WHERE ts < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-14 days');
  DELETE FROM context_samples WHERE ts < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-14 days');
  DELETE FROM os_events WHERE ts < strftime('%Y-%m-%dT%H:%M:%SZ', 'now', '-14 days');
  ```
- **Connection Data Volume & Per-Process Cap**:
  - `connection_events` records new sockets vs the previous snapshot, keyed by `(pid, create_time, local_addr, local_port, remote_addr, remote_port, proto)`.
  - To prevent runaway socket storms from connection-pooling applications (browsers opening hundreds of tabs, database connection churn), `connection_events` is capped at **50 new socket events per process per 15s tick**. Sockets exceeding this cap are tracked inside the aggregate flow counter in `connection_flows` without generating individual event rows.
  - Expected volume is an **unmeasured estimate** of **120–300 rows/hour** per active desktop endpoint for `connection_flows`, and **200–600 rows/hour** for `connection_events`. Real figures will be measured and reported during Phase 2 testing.
- **Executable Hashing Strategy (Lazy, Background)**:
  - Binary content hashing (SHA-256) is executed asynchronously in a dedicated low-priority background thread and never blocks the 15-second collection tick. The `exe_hash` column is initially stored as `NULL` and updated once the background worker finishes.
  - Hashing is cached in memory by `(path, mtime, size)` and bounded by a **50 MB size cap** (binaries $> 50\text{ MB}$ have only their initial 50 MB hashed).
  - Content hashing is preferred over path hashing because path hashing cannot detect binary replacement or shadow copies where an untrusted executable is copied over a trusted path name.
- **Access Control & Peer Write Scoping**: Scoped strictly by `device_id`. A peer key can only write context rows for its own `device_id`. Non-matching writes return HTTP 403 Forbidden.

### 2.3 Database Snapshots & Backup
- The database snapshot procedure (`Create DB Snapshot` in UI / `/api/backup`) uses the SQLite Online Backup API (`sqlite3_backup`) to snapshot both `telemetry.db` and `telemetry_context.db` atomically into `server_data/backups/`.

---

## 3. Agent Payload Extension & Interoperability

All context structures are optional additions to the batch ingest payload.

### 3.1 Pydantic Model Extensions (Server)

```python
class ProcessSampleIn(BaseModel):
    ts: str
    pid: int
    create_time: float
    name: str
    exe_hash: Optional[str] = None
    exe_class: str
    is_signed: int = -1
    category: Optional[str] = None
    parent_name: Optional[str] = None
    ancestor_interactive: Optional[int] = None
    spawn_user_active: Optional[int] = None
    cpu_percent: float = 0.0
    mem_rss_bytes: int = 0
    mem_percent: float = 0.0
    io_read_bytes_delta: int = 0
    io_write_bytes_delta: int = 0

class ConnectionEventIn(BaseModel):
    ts: str
    pid: Optional[int] = None
    create_time: Optional[float] = None
    process_name: Optional[str] = None
    exe_hash: Optional[str] = None
    proto: str
    local_addr: str
    local_port: int
    remote_addr: str
    remote_port: int
    state: str

class ConnectionFlowIn(BaseModel):
    ts: str
    pid: Optional[int] = None
    create_time: Optional[float] = None
    process_name: Optional[str] = None
    exe_hash: Optional[str] = None
    proto: str
    local_addr: str
    remote_addr: str
    remote_port: int
    state: str = "AGGREGATED_FLOW"
    flow_count: int = 1
    first_seen: str
    last_seen: str

class ContextSampleIn(BaseModel):
    ts: str
    foreground_process: Optional[str] = None
    user_idle_s: Optional[float] = None
    is_user_active: Optional[int] = None      # None / null = unknown

class OsEventIn(BaseModel):
    ts: str
    provider: str
    event_id: int
    event_name: str
    level: str

class Batch(BaseModel):
    device_id: str
    device: Dict[str, Any] = {}
    samples: List[Sample]
    process_samples: Optional[List[ProcessSampleIn]] = None
    connection_events: Optional[List[ConnectionEventIn]] = None
    connection_flows: Optional[List[ConnectionFlowIn]] = None
    context_samples: Optional[List[ContextSampleIn]] = None
    os_events: Optional[List[OsEventIn]] = None
```

### 3.4 Timestamp Canonicalization & Rejection Invariant
`canonical_ts` canonicalizes timestamps into ISO-8601 UTC format (`YYYY-MM-DDTHH:MM:SSZ`).
Any unparseable or corrupt timestamp string encountered during ingestion (either at the batch level `payload.ts` or at an individual child row/event `ts`) causes the ingestion pipeline to reject the entire batch immediately with **HTTP 422 (Unprocessable Entity)**.
The canonicalizer **never substitutes `now()`** on unparseable input. This guarantees data integrity, preserves audit trails, and prevents corrupted time records from silently masquerading as current observations.

---

## 4. Collection Budget & Overhead Management

### 4.1 Collection Constraints
- **Target Top N**: Top $N = 15$ processes per 15-second tick, selected by aggregate rank across CPU %, disk I/O delta, and memory RSS.
- **Resource Ceiling**:
  - **CPU**: $< 2.0\%$ additional CPU utilization.
  - **Memory (RAM)**: $< 40\text{ MB}$ additional resident set size (RSS).

### 4.2 Lightweight Collection Strategy & Startup Self-Test
1. **Startup Self-Tests & Metadata Reporting (`agent_start`)**:
   At startup, the agent performs self-tests:
   - Validates `ctypes` readability of `GetForegroundWindow()` and `GetLastInputInfo()`.
   - Queries console session ID via `ProcessIdToSessionId`.
   - Records metadata in the operational `agent_start` event details:
     ```json
     {
       "pid": 11496,
       "device_id": "laptop-aviral",
       "interval_s": 15,
       "flush_every": 4,
       "keep_awake": true,
       "agent_version": "5.0.0",
       "collectors_enabled": true,
       "foreground_readable": true,
       "idle_readable": true,
       "session_id": 1
     }
     ```
   If either call fails, `is_user_active` is emitted as `None` (`NULL`), guaranteeing fail-closed evaluation.
2. **Identification of Telemetry Self-Processes**:
   The telemetry agent and server are identified strictly by **PID plus process creation time** (`create_time`):
   - Agent identifies itself via `(os.getpid(), psutil.Process().create_time())`.
   - Server process is identified via reading `server_data/server.pid` or the locked server process handle and its creation time.
   - Self-processes are tagged `category = 'self'`. They are **never** matched by generic binary name (e.g. `python.exe` is explicitly removed from the self list so user Python scripts are not falsely excluded). Self-processes are excluded from explaining user or application spikes.
3. **CPU Normalization by Logical Core Count**:
   All process CPU percentages are normalized by the system's logical core count:
   $$\text{Normalized CPU \%} = \frac{\text{process cpu\_percent}}{\text{psutil.cpu\_count(logical=True)}}$$
4. **Attribution Denominator with Unattributed Remainder**:
   When computing attribution share, the denominator includes both the excess of tracked processes and the unattributed machine-wide remainder:
   $$\text{Attribution Share} = \frac{\sum \Delta \text{Metric}_{\text{attributed}}}{\text{Machine Metric Peak} - \text{Machine Baseline Median} + \text{Unattributed Remainder}}$$
5. **Event Log Query Bounding**:
   Queries use XPath filters bounded by timestamp (`TimeCreated[timediff(@SystemTime) <= 15000]`), reading only new events from the current tick.

### 4.3 Overhead Measurement Methodology (`scripts/measure_agent_overhead.py`)
- Spawns an isolated throwaway test server on an ephemeral port with a temporary database and unique test device ID (`test-overhead-measure`).
- To control for thermal throttling, system background tasks, and baseline drift, testing runs an **A/B/A/B pattern** across 100 sample ticks per phase:
  - **Phase A1**: Baseline collectors OFF (V4 metric polling only).
  - **Phase B1**: Collectors ON (V5 full process, context, and flow collection).
  - **Phase A2**: Baseline collectors OFF.
  - **Phase B2**: Collectors ON.
- Measures `psutil.Process().cpu_times()` (`user + system` delta) and RSS peak.
- Gate requirement: $\Delta \text{CPU\_times\_rate} < 2.0\%$ and $\Delta \text{RSS}_{\text{peak}} < 40\text{ MB}$.

---

## 5. Triage Cascade Engine & Configuration (`triage_config.yaml`)

### 5.1 Step-by-Step Cascade Rules

For any flagged anomaly window $[W_{\text{start}}, W_{\text{end}}]$ on `device_id`:

#### Step 0: Context Completeness & Coverage Gate
- Calculate the tick-coverage ratio:
  $$\text{coverage\_ratio} = \frac{\text{distinct 15s ticks with process \& context samples in } [W_{\text{start}}, W_{\text{end}}]}{\text{expected ticks in } [W_{\text{start}}, W_{\text{end}}]}$$
- If $\text{coverage\_ratio} < \text{min\_tick\_coverage\_ratio}$ (0.80):
  - **Return `insufficient_context` (Tier: `unknown`) immediately**.
  - **Honesty Rule**: Under no circumstances may `insufficient_context` escalate to `unexplained_threat`.

#### Step 0.5: Process Trait & Authenticode Pre-Gate (Weak vs. Strong Split)
Prior to evaluating Steps 1, 2, or 3, compute traits for all active processes in the window using Authenticode `signature_status`:
- **Signature Status Value Set (`signature_status`)**:
  - `signed`: Binary has a verified digital signature (including vendor-specific recognized signatures such as `microsoft`). Triggers neither unsigned traits nor unverified traits.
  - `unsigned`: Binary has no valid signature. Exclusively triggers unsigned traits (`unsigned_binary`, `unsigned_user_profile`, `temp_execution`, `unsigned_downloads`).
  - `unknown` (or NULL): Signature verification was unavailable or undetermined. Gives the weak trait `unverified`. An unverified process cannot explain a spike in Steps 1–2, but does NOT constitute threat evidence.
- **Weak Traits (Disqualifies from Explaining; NOT Threat Evidence)**:
  - Unsigned executable (`signature_status == 'unsigned'`).
  - Executable path in `user_profile` without digital signature (`unsigned_user_profile`).
  - Unverified executable (`signature_status` is `unknown` or NULL, trait: `unverified`).
  - *Effect*: Process cannot explain a spike in Steps 1–3, but weak traits do **not** constitute threat evidence and do not trigger threat escalation. A window unexplained due to weak traits evaluates to `unexplained_no_network` if network analysis is clean.
- **Strong Traits (Disqualifies from Explaining; Positive Threat Evidence)**:
  - System binary name (e.g. `svchost.exe`, `explorer.exe`, `lsass.exe`, or any process in `known_os_processes`) running from a non-system path (masquerading).
  - Unsigned executable located in `temp`, `downloads`, or `appdata_local_temp`.
  - Process first-seen $< 24\text{h}$ with sustained outbound network traffic to a rare destination.
  - *Effect*: Constitutes positive threat evidence for Step 4 / Step 5 escalation and triggers the side-scan finding.
- **Approved Developer Roots (`approved_dev_roots`)**:
  - Configured per-device in `triage_config.yaml` (default empty `[]`).
  - Without `approved_dev_roots` configured, an unsigned development binary carries a weak trait (`unsigned_binary`) which disqualifies it from Step 1 user explanation, causing the window to evaluate as unexplained (`unexplained_no_network`).
  - When the device has `approved_dev_roots` configured covering the binary path/class AND launched with interactive provenance (`ancestor_interactive == 1, spawn_user_active == 1`), the weak trait is cleared. This allows the spike to be explained in Step 1 as `explained_user` (tier: `nominal`).
  - Across consecutive windows ($k \ge 2$), approved developer roots prevent benign build tools from accumulating persistent suspicion.
  - **Crucial Rule**: Approved dev roots **never lift strong traits** (e.g. a masquerading binary or binary in `temp` is never excused by being inside an approved root).
- **Treatment of `user_profile`**:
  - Treated as a weak trait. If signed (`is_signed == 1`), standard user-profile software (e.g. VS Code, Chrome extensions, Discord) explains normally. If unsigned and not in `approved_dev_roots`, it cannot explain, but is never marked as a threat solely due to its user-profile path.

#### Step 1: User Activity & Network Inferred Attribution
- Read the metric(s) that triggered the detector flag (`cpu_percent`, `disk_io_rate`, `net_bytes_sent`, `net_bytes_recv`).
- **Interactive Provenance Rule**:
  - If a process was spawned during an active-input period (`spawn_user_active == 1`) AND its parent chain traces back to an interactive terminal or IDE (`ancestor_interactive == 1`), it **stays `explained_user`** while running, even if the user subsequently goes idle (e.g. long `cargo build`, local data processing, test suites).
  - **Crucial Invariant**: Interactive provenance **never lifts strong traits** and **never skips the side-scan**.
  - **Interpreters Rule**: This provenance chain is the **only path** by which interpreters / LOLBins (`python.exe`, `node.exe`, `powershell.exe`) can ever be evaluated as `explained_user`.
- **Host Metric Attribution (`cpu_percent`, `disk_io_rate`, `mem_used`)**:
  - Requires user active (`is_user_active == 1` and `user_idle_s <= idle_threshold_s`), or interactive provenance.
  - For interactive categories (`browser`, `ide`, `media`, `office`, `game`), active user input within `idle_threshold_s` is mandatory unless interactive provenance applies.
  - Attributing process must account for $\ge \text{min\_attribution\_share}$ (0.70) of excess.
- **Network Metric Inferred Attribution (`net_bytes_recv`, `net_bytes_sent`)**:
  - *Inbound-dominant spikes (`net_bytes_recv > net_bytes_sent`)*:
    - If an untainted user-category process (signed, sane path) owns $\ge \text{min\_connection\_share}$ (0.70) of the window's **NEW connections** (`connection_events`), and the user was active:
      - **Blocking Rule**: If an unexplained process opened new rare-destination connections in the same window, the explanation is **blocked** and the spike defers to Step 4.
      - If unblocked: **Verdict**: `explained_user` with evidence flag `"inferred: per-process bytes unavailable"`.
  - *Outbound-dominant spikes (`net_bytes_sent >= net_bytes_recv`) from a browser*:
    - Explained as `explained_user` **only** if the user was active AND the browser owns $\ge \text{min\_connection\_share}$ of new connections.
  - If network conditions are not met, Step 1 defers to Step 4.

#### Step 2: App Behaviour Evaluation (Median / MAD & LOLBin Exclusion)
- **LOLBin / Interpreter Exclusion**: Binaries in `never_explain_app` (`powershell.exe`, `cmd.exe`, `node.exe`, `python.exe`, `rundll32.exe`, etc.) **cannot** be explained as routine application behaviour in Step 2.
- Compute process baseline over the prior 7 days using robust statistics: **Median** and **Median Absolute Deviation (MAD)**:
  $$\text{Modified } Z = \frac{0.6745 \cdot |x - \text{median}|}{\text{MAD}}$$
- **Per-Metric Scale Floors for MAD**: A scale floor is enforced per metric category ($\text{effective\_MAD} = \max(\text{MAD}, \text{floor})$) to ensure low/zero variance history does not treat novel non-zero deviations as normal while scaling properly to metric units:
  - **CPU**: $1.0$ percentage point ($\text{floor} = 1.0$).
  - **Memory**: $\max(1.0\text{ MB}, 0.01 \cdot \text{median})$ ($1.0$ MB or 1% of historical median, whichever is greater).
  - **I/O**: $\max(1024.0\text{ B/s}, 0.01 \cdot \text{median})$ ($1$ KB/s or 1% of historical median, whichever is greater).
  Spikes against low-variance history evaluate against $\text{Modified } Z = \frac{0.6745 \cdot |x - \text{median}|}{\text{effective\_MAD}}$, ensuring both scale protection and metric-appropriate tolerance.
- **Clean Baseline Rule**: The baseline query explicitly excludes all historical windows previously flagged as unexplained (`unexplained_threat`, `network_suspicious`, `unexplained_no_network`), as well as windows that were explained with a secondary finding (`secondary_finding IS NOT NULL`).
- If process is untainted, not in `never_explain_app`, accounts for $\ge \text{min\_attribution\_share}$ (0.70) of excess, and modified $Z \le \text{zscore_mad_threshold}$ (3.0):
  - **Verdict**: `explained_app`. Stop cascade.

#### Step 3: Windows / OS Maintenance Evaluation
- Query `os_events` and maintenance processes within $[W_{\text{start}} - 60\text{s}, W_{\text{end}} + 60\text{s}]$:
  - **Microsoft Defender Antivirus (Source: Microsoft Learn - Review event logs and error codes to troubleshoot Microsoft Defender Antivirus)**:
    - `Event ID 1000`: `MALWAREPROTECTION_SCAN_STARTED` ("An antimalware scan started.")
    - `Event ID 1001`: `MALWAREPROTECTION_SCAN_COMPLETED` ("An antimalware scan finished.")
    - `Event ID 1002`: `MALWAREPROTECTION_SCAN_CANCELLED` ("An antimalware scan was stopped before it finished.")
    - `Event ID 2000`: `MALWAREPROTECTION_SIGNATURE_UPDATED` ("The antimalware definitions updated successfully.")
    - *Disallowed Event IDs*:
      - `Event ID 2001`: `MALWAREPROTECTION_SIGNATURE_UPDATE_FAILED` ("The security intelligence update failed" - error state, not routine maintenance).
      - `Event ID 1116`: `MALWAREPROTECTION_STATE_MALWARE_DETECTED` ("The antimalware platform detected malware or other potentially unwanted software" - active threat detection, NEVER maps to `explained_os`).
  - **Windows Update (unverified, from memory; DISABLED in config until verified)**: Event IDs 19, 20, 43, 44, or process `TiWorker.exe`, `TrustedInstaller.exe`.
  - **System Wake / Power Transitions (unverified, from memory; DISABLED in config until verified)**: Kernel-Power Event ID 107 explains transient CPU surge, but **CANNOT short-circuit Step 4**. If network activity accompanied the wake, Step 4 MUST execute.
- If matched:
  - **Verdict**: `explained_os`. Stop cascade.

#### Step 4: Network Analysis & Beaconing
- Query `connection_events` and `connection_flows` during $[W_{\text{start}}, W_{\text{end}}]$:
  - **Definition of Suspicious Network Activity**:
    - **Rare destination alone is NOT suspicious** (browsing to a new CDN, web service, or API is normal behaviour).
    - Suspicious activity is defined strictly as:
      1. Outbound beaconing (periodic connection requests to the same remote `(remote_addr, remote_port)` with FFT/autocorrelation jitter $\le \text{beacon\_jitter\_tolerance}$ across $\ge \text{beacon\_min\_intervals}$ intervals).
      2. Outbound connections to destination ports in `suspicious_ports` (`[4444, 1337, 8888, 6667, 31337]`).
      3. Outbound-dominant volume to a rare destination originating from an unknown or tainted process owner.

#### Step 5: Threat Escalation & Honesty Tiers
- **Persistence $k$ Definition**: Persistence $k$ is defined as consecutive windows with a suspicious finding on the **same process identity** (`exe_hash` or `(name, exe_class)`) OR the **same remote endpoint** (`(remote_addr, remote_port)`), aligning directly with the detector's persistence tracking.
- If Steps 1–3 did not explain the spike:
  - If Step 4 found suspicious network indicators:
    - **Fail-Closed Prerequisite for Threat Escalation**: Escalation to `unexplained_threat` requires that Steps 1–3 actually executed with non-empty context data. A data source (`os_events`, `connection_events`) is available only if it has rows within the **48-hour lookback window** prior to window end or an explicit collector heartbeat / `collectors_enabled` in `agent_start` within that lookback. If OS events or process data were missing/unreadable or only contain stale rows outside 48 hours, the verdict cannot escalate to critical threat and caps at `network_suspicious`.
    - If persistence criterion is met ($k \ge \text{min\_persistence\_k}$) AND Steps 1–3 executed with valid data:
      - **Verdict**: `unexplained_threat` (Tier: `critical`).
    - If persistence criterion is NOT met ($k < 2$) OR OS/process data was partially unavailable:
      - **Verdict**: `network_suspicious` (Tier: `investigate`, reason: "Suspicious network pattern, pending persistence validation k=1 or partial context").
  - If Step 4 found NO suspicious network indicators (zero network evidence or benign connections):
    - If the spike process has a strong threat trait (e.g., `temp` folder, `downloads`):
      - At $k \ge 2$ with full data availability: **Verdict**: `unexplained_threat` (Tier: `critical`).
      - At $k=1$ (or with missing sources): **Verdict**: `unexplained_no_network` (Tier: `investigate`, reason: "Host anomaly with strong trait, zero network evidence").
    - If the spike process has untainted or only weak traits:
      - **Verdict**: `unexplained_no_network` (Tier: `investigate`, reason: "Host anomaly unexplained by Steps 1-3, verified zero anomalous network activity").

#### Mandatory Side-Scan on Explained Windows
- For every window that resolved to `explained_user`, `explained_app`, or `explained_os`:
  - Run the Step 4 beaconing, suspicious-port, and strong-trait checks.
  - If any check detects suspicious indicators:
    - If the secondary finding persists for $k \ge 2$ consecutive windows on the same endpoint/identity AND required data sources (`os_events`, `connection_events`) are available within lookback:
      - **Verdict**: `unexplained_threat` (Tier: **`critical`**), with `secondary_finding` preserved in the record.
    - If persistence $k < 2$ OR data sources are gated/missing:
      - Primary verdict (`explained_*`) is preserved, but `secondary_finding` is attached with the details.
      - Severity tier is elevated from `nominal` to **`investigate`**.

### 5.2 Configurable Schema (`triage_config.yaml`)

```yaml
version: "1.0"
cascade:
  coverage:
    min_tick_coverage_ratio: 0.80
  user_activity:
    idle_threshold_s: 60.0
    min_attribution_share: 0.70
    min_connection_share: 0.70
    max_connection_events_per_proc_tick: 50
    interactive_categories:
      - build_tool
      - ide
      - browser
      - game
      - media
      - office
  app_behaviour:
    history_lookback_days: 7
    zscore_mad_threshold: 3.0
    min_historical_samples: 10
    min_attribution_share: 0.70
    never_explain_app:
      - powershell.exe
      - pwsh.exe
      - cmd.exe
      - cscript.exe
      - wscript.exe
      - mshta.exe
      - rundll32.exe
      - regsvr32.exe
      - certutil.exe
      - bitsadmin.exe
      - bash.exe
      - wsl.exe
      - python.exe
      - pythonw.exe
      - node.exe
  os_maintenance:
    event_window_buffer_s: 60
    defender_scan_event_ids: [1000, 1001, 1002, 2000]
    disallowed_threat_event_ids: [1116, 1117, 2001]
    # Unverified event IDs disabled until confirmed on this laptop via Get-WinEvent
    windows_update_enabled: false
    windows_update_event_ids: [19, 20, 43, 44]
    kernel_power_wake_enabled: false
    kernel_power_wake_event_id: 107
    known_os_processes:
      - TiWorker.exe
      - TrustedInstaller.exe
      - MsMpEng.exe
      - SearchIndexer.exe
      - msiexec.exe
      - DismHost.exe
      - System
  network:
    rare_dest_lookback_days: 14
    beacon_min_intervals: 4
    beacon_jitter_tolerance: 0.15
    suspicious_ports: [4444, 1337, 8888, 6667, 31337]
  threat_escalation:
    min_persistence_k: 2
    require_full_context_for_critical: true
  environment:
    hash_file_size_cap_mb: 50
    approved_dev_roots:
      # Per-device lists (default empty)
      laptop-aviral: []
```

---

## 6. Process Catalog & Knowledge Base (`process_catalog.yaml`)

```yaml
version: "1.0"
categories:
  # self processes identified dynamically by PID + create_time, not process name
  build_tool:
    - cargo.exe
    - rustc.exe
    - cl.exe
    - link.exe
    - gcc.exe
    - g++.exe
    - cmake.exe
    - ninja.exe
    - msbuild.exe
    - dotnet.exe
    - javac.exe
    - gradle.exe
  ide:
    - Code.exe
    - devenv.exe
    - idea64.exe
    - pycharm64.exe
    - sublime_text.exe
    - nvim.exe
  browser:
    - chrome.exe
    - msedge.exe
    - firefox.exe
    - brave.exe
    - opera.exe
  game:
    - steam.exe
    - EpicGamesLauncher.exe
    - RiotClientServices.exe
  media:
    - Teams.exe
    - Discord.exe
    - Slack.exe
    - Zoom.exe
    - obs64.exe
  os_maintenance:
    - TiWorker.exe
    - TrustedInstaller.exe
    - MsMpEng.exe
    - SearchIndexer.exe
    - msiexec.exe

never_explain_app:
  - powershell.exe
  - pwsh.exe
  - cmd.exe
  - cscript.exe
  - wscript.exe
  - mshta.exe
  - rundll32.exe
  - regsvr32.exe
  - certutil.exe
  - bitsadmin.exe
  - bash.exe
  - wsl.exe
  - python.exe
  - pythonw.exe
  - node.exe

suspicious_rules:
  strong_threat_paths:
    - temp
    - downloads
    - appdata_local_temp
  system_names_allowed_path:
    svchost.exe: "system"
    explorer.exe: "system"
    lsass.exe: "system"
    services.exe: "system"
    TiWorker.exe: "system"
    TrustedInstaller.exe: "system"
    MsMpEng.exe: "system"
    SearchIndexer.exe: "system"
    msiexec.exe: "system"
    DismHost.exe: "system"
    System: "system"
```

---

## 7. Cross-Platform Plan & Graceful Degradation

| Feature / Collector | Windows (Tier 1) | Linux (Degraded) | macOS (Degraded) |
| :--- | :--- | :--- | :--- |
| **Foreground Process** | `ctypes` (`GetForegroundWindow`) | Null (unless X11 `_NET_ACTIVE_WINDOW`) | Null (unless Quartz Accessibility granted) |
| **User Idle Time** | `ctypes` (`GetLastInputInfo`) | Null (unless `xprintidle`) | Null (unless `CGEventSourceSecondsSinceLastEventType`) |
| **Process Stats** | `psutil` (Full) | `psutil` (Full) | `psutil` (Full) |
| **Binary Signatures** | `wintrust.dll` Authenticode | `-1` (Not applicable for generic ELF) | `codesign -v` |
| **OS Maintenance Logs** | Windows Event Log | `journalctl` (if permitted) else Null | `log show` else Null |
| **Socket Attribution** | `psutil.net_connections()` | `psutil.net_connections()` | `psutil.net_connections()` |

When a collector returns `null`:
- The cascade step records `checked: true, found: false, missing_source: "<source_name>"`.
- The engine cleanly proceeds to subsequent steps.
- If both process and context data are absent, the engine safely returns `insufficient_context`.

---

## 8. Known Limitations & Disclosure

1. **15-Second Polling Misses Short Connections**:
   - Polling every 15 seconds misses short-lived network connections (e.g. sub-second TCP handshakes or transient UDP queries that open and close between polling ticks). Complete socket interception requires kernel drivers or ETW tracing.
2. **Per-Process Network Byte Accounting**:
   - `psutil` on Windows cannot read network bytes per socket/process without custom kernel-mode drivers (NDIS) or ETW tracing requiring Administrator privileges.
   - **Remedy**: The engine correlates active connection counts and remote endpoints with machine-wide network volume deltas. Network spikes cannot be attributed by CPU or disk usage under Step 1 or 2, but can be inferred from connection ownership over new sockets when inbound-dominant.
3. **Process Name Masquerading**:
   - Malware running from a user directory can name its executable `svchost.exe`.
   - **Remedy**: Checked via executable path classification (`exe_class`), parent process, and Authenticode signature. Any binary claiming a system name from a non-system directory triggers immediate strong threat flags.
4. **Elevated System Processes**:
   - An agent running with standard user privileges cannot inspect process attributes or memory of elevated Windows system services.
   - **Remedy**: Handled via standard `psutil.AccessDenied` exception wrappers, preserving stability without loop interruptions.
5. **Historical Windows**:
   - Any spike window prior to the introduction of V5 collectors lacks process/context records.
   - **Remedy**: Strictly evaluated as `insufficient_context` (Tier: `unknown`). No false threat alerts will be generated for historical baseline data.
6. **Strong-Trait Process in Explained Window at $k \ge 2$**:
   - A strong-trait process (e.g. temporary directory or unsigned binary) detected during side-scan in an explained window (`explained_user`, `explained_app`, `explained_os`) elevates the window tier to `investigate` with a `secondary_finding`. A strong-trait process in an explained window stays tier investigate even at k>=2 (known limit pending real telemetry), escalating to critical `unexplained_threat` only when suspicious outbound network beaconing endpoints are also detected under healthy context.

---

## 9. Planned Acceptance Suite (`acceptance_v5`) & Adversarial Test Cases

The upcoming `acceptance_v5` validation suite will enforce these strict invariants:

1. **Adversarial Browser Trait Check**: A `chrome.exe` process located in a temporary directory (`exe_class == 'temp'`) with an idle user (`user_idle_s > 60.0`) must **NOT** be evaluated as `explained_user`.
2. **Signed Browser Download with Active User**: A signed browser binary (`msedge.exe` / `chrome.exe`) downloading large inbound volume (`net_bytes_recv > net_bytes_sent`) from a previously unobserved CDN while user is active must evaluate as `explained_user` (inferred attribution), and **NOT** a threat.
3. **Defender Threat Detection Integrity**: A Windows Defender Event ID 1116 payload must **NOT** map to `explained_os` and must be rejected as routine maintenance.
4. **Tick-Coverage Gate**: A window with only one observed process row (insufficient coverage $< 80\%$) must evaluate to `insufficient_context` (Tier: `unknown`).
5. **Fail-Closed Threat Cap**: An anomaly window with detected outbound beaconing ($k \ge 2$) but missing `os_events` must cap at `network_suspicious` (investigate tier) rather than escalating to critical `unexplained_threat`.
6. **Unsigned User-Compiled Binary in Project Root**: An unsigned user-compiled binary located in an `approved_dev_roots` directory with persistence $k \ge 2$ must **NOT** evaluate as `unexplained_threat` (weak trait in approved dev root, no beaconing).
7. **Interactive Provenance Persistence**: A `cargo build` process launched while user was active that continues crunching CPU while user later goes idle must remain evaluated as `explained_user`.
8. **Interpreter / LOLBin Exclusion**: An idle `node.exe` or `powershell.exe` spike without active-input provenance must **NOT** be evaluated as `explained_app`.
9. **Cross-Metric Attribution Separation**: A spike triggering both high `cpu_percent` and a distinct `net_bytes_sent` anomaly cannot be explained solely by a high-CPU build tool (`cargo.exe`); the network anomaly must pass to Step 4.
10. **Self-Process Exclusion**: Resource consumption or network connections belonging to telemetry agent or server (identified by PID and `create_time`) must be excluded from user/app spike attribution.
11. **Median/MAD Clean Baseline**: Step 2 calculations must use Median/MAD and ignore any historical windows tagged as `unexplained_threat`, `network_suspicious`, or `unexplained_no_network`, as well as windows that were explained with a secondary finding (`secondary_finding IS NOT NULL`).
12. **Startup Context Self-Test**: The agent must self-test foreground and idle readability and publish status, `agent_version`, and `collectors_enabled` in `agent_start`.
13. **Side-Scan on Explained Window & Persistence Escalation**: An explained window (`explained_user`, `explained_app`, `explained_os`) that also exhibits outbound beaconing or suspicious network findings must attach `secondary_finding` and elevate its tier to `investigate`. If a secondary finding persists for $k \ge 2$ consecutive windows on the same endpoint, it escalates to `unexplained_threat` (Tier: `critical`) under the same data-availability gating (`os_events` and `connection_events` healthy and present).
14. **Host Trait Spike with Clean Network**: A process spike possessing a strong trait (e.g., `temp` folder, `downloads`) but with zero network evidence (or clean network) evaluates to `unexplained_no_network` (Tier: `investigate`) at $k=1$, rather than `network_suspicious` (Case 7).

---

## 10. Next Steps (Pending Human Approval)

Per the task protocol:
> **Phase 2 Implementation & Verification**.

### Known limits added at freeze (M round)
- A collector heartbeat counts only if it is within 2 x tick_interval_s of window_end and its collector flag is true. One fresh heartbeat attests the whole window; it does not prove every tick was collected.
- A config-injected heartbeat with no ts is treated as fresh. The DB path always has a timestamp, and real agents report through it.
- Collector allowlists drop unknown keys but do not validate values. Real collectors (B3) must validate types and lengths.