# Habitus architecture and data flow

Habitus is an early-warning aid for one or a few Windows laptops. It watches, correlates and explains; it is **not** antivirus and it blocks nothing by itself. Every box below that can fail says how it fails (silent is never "healthy").

```mermaid
flowchart LR
  subgraph Laptop["The laptop (your computer)"]
    AG["telemetry agent<br/>CPU, memory, disk, network counters<br/>every 15 s"]
    SS["security sampler<br/>consent-gated, names / classes / counts only"]
    FW["file watcher<br/>ReadDirectoryChangesW, counts per 10 s"]
    PS["PowerShell collectors<br/>event logs, posture, network, USB, admins"]
    RA["response agent<br/>runs only approved, policy-checked tasks"]
    FW --> SS
    PS --> SS
    RA --- SS
  end
  subgraph Server["Habitus server (gateway + per-user app)"]
    GW["gateway<br/>sessions, device keys, rate limits, CSP"]
    ING["POST /api/security/ingest<br/>strict schema, extra=forbid, 3 s gap, 128 KB cap"]
    ST["security_store<br/>findings, learning window"]
    INC["incidents.correlate<br/>severity AND confidence, timeline, status history"]
    SP["monitor + spike_runner<br/>per-device baselines (median / MAD)"]
    RSP["response<br/>policy, proposal, typed approval, audit, sealed evidence"]
    API["/api/security/* views<br/>summary, posture, ransomware, events, network, processes,<br/>agent-health, anomalies, config, incidents, responses"]
    GW --> ING --> ST --> INC
    SP --> INC
    INC --> RSP
    ST --> API
    INC --> API
    RSP --> API
  end
  UI["Dashboard (React SPA)<br/>Security tab: 12 sections"]
  AG -- "X-API-Key (device key)" --> GW
  SS -- "X-API-Key (device key)" --> GW
  RA -- "poll tasks / report result" --> GW
  API --> UI
  UI -- "cookie session, CSRF header" --> GW
```

A picture of the same diagram for viewers that do not render Mermaid: `docs/architecture.png`.

## Who is trusted with what

| Party | Can do | Cannot do |
|---|---|---|
| Device key (`cop_dev_...`) | upload telemetry and security snapshots for its own device; fetch and report its own approved tasks | read findings, grant consent, change policy, approve anything, touch another device or user |
| Signed-in user (cookie session) | read their own data, grant or withdraw consent, set policy, propose and approve responses | see another user's data (404), approve without typing the action name back |
| Admin key | everything on that server | (disclosed: the operator can read data on disk) |
| The sampler | send names, classes, counts and fingerprints | send paths, command lines, file or account names, contents, keystrokes (the schema rejects unknown fields) |

The server judges everything. Severity, confidence and "is this an incident" are never taken from the sender; a snapshot that claims otherwise is re-evaluated from its raw facts.

## Data flow, step by step

1. **Sample.** The agent sends metric samples every ~15 s. After the person presses *Allow*, the security sampler also collects: file-activity counts, Windows event-log counts, posture facts, network summary, USB fingerprints, administrator-group fingerprint (see `PRIVACY.md`).
2. **Ingest.** One snapshot per 3 s at most, validated against a closed schema. Unknown fields, oversized bodies, NaN and path-like strings are rejected.
3. **Judge.** Fixed, open rules (`security_catalog.yaml`, `ransomware_catalog.yaml`, `winevents.py`, `posture.py`, `netwatch.py`) turn facts into findings with a severity and a separate confidence. A reading that could not be taken is stored as *unknown*, never as healthy.
4. **Correlate.** `incidents.py` groups signals from the same window into one incident, raises severity when three or more attack stages appear together and raises confidence when different kinds of sign agree. Weak signals attach as context; they never open an incident alone.
5. **Respond.** High or critical incidents get an automatic, sealed evidence copy and a desktop alert. Sensitive actions (end a program, start a Defender scan) are off by default; see `RESPONSE_POLICY.md`.
6. **Show.** The dashboard reads the `/api/security/*` views. A request that fails is shown as an error, never as zero findings.

## Local versus public deployment

The two are kept apart on purpose.

| | Local | Public |
|---|---|---|
| Server | `python -m telemetry.server` or the gateway on `127.0.0.1` | Docker image behind Caddy (HTTPS) or a tunnel |
| Frontend | served by the server from `frontend/dist` | Vercel static site, `/api` rewritten to the backend |
| Browser headers | gateway sets CSP, frame, referrer, permissions | `vercel.json` sends the same set (a test keeps them identical) |
| Secrets | `server_data/api_key.txt` (never committed) | environment and the data volume |

Nothing in this repository publishes, deploys or exposes a service by itself.

## Where each claim is tested

`src/telemetry/threat_coverage.yaml` is the single source of truth for what Habitus claims to detect. Every item that is not "none" names the tests that prove it, and `tests/test_threat_coverage.py` fails if a cited test does not exist. `docs/THREAT_COVERAGE.md` is generated from it.
