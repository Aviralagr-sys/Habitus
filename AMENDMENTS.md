# AMENDMENTS.md: Frozen Suite Scan-Test Exclusions Amendment

Date: 2026-10-17  
Author: Engineering & Test Governance  
Status: Approved

---

## Purpose & Justification
The automated forbidden promotional words scanner (`test_f2_forbidden_promotional_words_scan` in v1, `test_v12_forbidden_words_scan` in v2, and `test_w7_forbidden_words_scan` in v3) scans tracked repository files for disallowed marketing buzzwords. When subsequent test suites (`acceptance_v3/` and `acceptance_v4/`) were added to test and enforce these rules, the earlier scanners required explicit exclusion of the newer acceptance test suites and Windows backslash normalization to avoid self-referential false positives.

This amendment records the authorized updates to the exclusion tuples across all three files and the corresponding hash updates in the frozen acceptance hash manifests.

---

## Modified Files & SHA-256 Checksums

| File Path | Old SHA-256 | New SHA-256 |
| :--- | :--- | :--- |
| `acceptance/test_scorecard_f_operations.py` | `b8bde4a1087dbe1912182d0c32a7e13be087d67dfc4cab14740d68cd54c2ffca` | `f74dd4be5a35eaf072cdbb0cecf07883f611a62b384c0301a127969411b14341` |
| `acceptance_v2/test_v12_docs_honesty.py` | `5759f21a4a094a9c26af940b5de39a6f5f37de65fac2e45f679fcd853930ba97` | `3400b92b07a6ce29f0fd2bef32377f64a4de8d95d254e47a4c8e9751550834a4` |
| `acceptance_v3/test_w5_w7_frontend_docs_integrity.py` | `7bec50ff078a3968382f0b2221224d04fd0af2b1605d60376538de95c3959218` | `82496d6b48a4863c00afb4de15abb07c3ea4fa1f697d3a55ae06618879900cb3` |

---

## Manifests Updated
- `loop_state/acceptance_hashes.json`: Updated entries for `acceptance\test_scorecard_f_operations.py` and `acceptance\\test_scorecard_f_operations.py`.
- `loop_state/acceptance_v2_hashes.json`: Updated entry for `acceptance_v2\test_v12_docs_honesty.py`.
- `loop_state/acceptance_v3_hashes.json`: Updated entry for `acceptance_v3/test_w5_w7_frontend_docs_integrity.py`.
- `.gitattributes`: Created with `eol=lf` rules for `acceptance*/**` and `loop_state/**`.

---

## Amendment 2: Database Events Cleanup & Verifier Cross-Platform Hardening

Date: 2026-10-17  
Author: Engineering & Test Governance  
Status: Approved

### 1. Database Events Table Scrubbing
- **Deleted Event IDs**: `3`, `4`, `5`
- **Deletion Method**: Invoked application REST endpoint `DELETE /api/events/{id}` with master API authentication.
- **Reason**: Removal of manual scratch test payloads staged during daemon restart diagnosis, preserving only genuine autonomous daemon events (`id=2` from initial baseline, `id=6` emitted autonomously by agent PID 11496 on 2026-10-17T12:09:49Z).
- **Untouched Rows**: `id=2` and `id=6` strictly preserved.

### 2. Protected Verifier Hardening (`loop_state/verify_protected.py`)
- Standardized verification across Linux, macOS, and Windows by normalizing path separators (`Path(*rel_path.replace("\\", "/").split("/"))`).
- Added strict assertion failing if any manifest-referenced frozen suite file is missing on disk (`assert p.exists()`).
- Added raw-key double-escape detection (`"\\\\" in rel_path`).

### 3. Acceptance Manifest Ghost Key Removal (`loop_state/acceptance_hashes.json`)
- Removed obsolete double-escaped entry `"acceptance\\\\test_scorecard_f_operations.py"` to ensure 0 verification findings.
- **Old SHA-256**: `5813ea8d3dec031687740a9acbf95e71a589b77db10628d4fa5624aca9a4bc83`
- **New SHA-256**: `dcde010767c4c71ce99c46dc034a43d565c6eb9324378ae958adb642c96789c4`


---

## Amendment 3: F1 scan exclusion for acceptance_v5 fixtures

Date: 2026-10-18
Author: Engineering & Test Governance
Status: Approved

### Reason
`acceptance_v5/test_g_engine_phase2.py` (lines 178-179) and `acceptance_v5/test_j_engine_hardening.py` (lines 170-174) contain Windows fixture paths of the form `C:/Users/<name>/...` that are required to test `classify_exe_path` temp/downloads classes. F1 matches the drive-and-Users pattern regardless of user name, so it failed on test data, not on a leaked path.

### Change
- `acceptance/test_scorecard_f_operations.py` line 44: added `acceptance_v5/` to the F1 exclusion tuple (same pattern as Adjudication 1 and the v3/v4 amendment).
- `loop_state/acceptance_hashes.json`: updated entry for `acceptance\test_scorecard_f_operations.py`.
- **Old SHA-256**: `f74dd4be5a35eaf072cdbb0cecf07883f611a62b384c0301a127969411b14341`
- **New SHA-256**: `6a46e26e88cf730d81e2431702675514f20d1901bf2afcf7509c14f7156af0da`

### Residual risk
F1 no longer scans `acceptance_v5/`. Manual guard before every freeze or release: `git grep -n -I -i -E "[a-z]:\\[\\]?(users|sem 5)" -- src tools` must print nothing.

---

## Amendment 4: Minimal router-mount for triage_api in server.py (T6.3)

Date: 2026-10-19  
Author: Engineering & Test Governance  
Status: Approved

### Reason
Expose triage alerts and the "Why Was This Flagged?" HTML/API dashboard (`GET /api/alerts`, `GET /api/alerts/{id}`, `GET /api/triage/health`, and `GET /triage`) via the central FastAPI server application (`create_app`), while preserving full backwards compatibility with existing telemetry ingest endpoints, atomicity, and schema constraints.

### Exact Lines Changed in `src/telemetry/server.py`
Added guarded import and router mount in `create_app`:
```python
    try:
        from telemetry.triage_api import create_triage_router
        triage_router = create_triage_router(api_key=api_key, context_db_path=context_db_path, auth_dep=auth)
        app.include_router(triage_router)
    except Exception as exc:
        logger.warning("Could not mount triage router: %s", exc)
```

### SHA-256 Checksum
- **Old SHA-256**: `30b498f13bc8d3755450c4af89e9e226f3a1a0e236082c6d5c922edb66bf7621`
- **New SHA-256**: `51d781731aeae27e99f400b940b56d372bbca0c5a3499392918ac409e0ebc8bd`


---

## Amendment 5: Live-monitor API mount, real pipeline numbers, and two security fixes in server.py

Date: 2026-10-23  
Author: Engineering (website redesign pass)  
Status: Applied; revert with `backups/2026-10-23-redesign/src/telemetry/server.py`

### Reason
The new Alerts page needs the monitor's results over HTTP, and a full review of the dashboard found four defects in `server.py`:
1. `/api/settings` and `/api/analytics/status` returned constants (`valid_bins = 240`, `hours_until = 28.0`, state `fallback_only`), so the site showed the same bin count forever. The hours estimate also multiplied bins by the 15 s sample interval although a bin is 5 minutes.
2. `POST /api/telemetry?device=X` authorised the key for device X but stored the rows under the `device_id` inside the body, so a per-device key could write into another device.
3. `create_app` accepted an empty API key, and `secrets.compare_digest("", "")` is true, which leaves every endpoint open.
4. No route exposed monitor advisories or monitor liveness.

### Exact changes in `src/telemetry/server.py`
- New helper `valid_bin_count(device=None)`: distinct non-empty 5-minute bins from `samples` (max over devices when no device is given).
- `/api/analytics/status`: `valid_bins` is the run manifest's integer `valid_bins` when it states one (frozen test `acceptance_v4/test_p1_tasks_preview.py` writes one), otherwise `valid_bin_count(device)`; `hours_remaining` uses 300 s per bin (was the 15 s sample interval); progress capped at 1.0. The pipeline's real manifest has no top-level `valid_bins`, so live use takes the database count.
- `/api/settings`: `valid_bins`, `hours_until` and `state` computed from the same helper (`seasonal_daily` once 576 bins exist).
- `/api/telemetry`: after the payload is resolved, `verify_ingest_auth` runs again for `b.device_id` whenever it differs from the device already checked.
- `create_app`: raises `ValueError` if the resolved API key is empty.
- Guarded router mount, same pattern as Amendment 4:
```python
    try:
        from telemetry.advisor_api import create_advisor_router
        app.include_router(create_advisor_router(context_db_path, auth_dep=auth))
    except Exception as exc:
        logger.warning("Could not mount advisories router: %s", exc)
```

### Companion changes
- `acceptance_v5/FROZEN_SHA256.txt`: the `src/telemetry/server.py` line updated to the new hash below (the triage freeze pins this file).
- New files (no frozen file touched): `src/telemetry/advisor.py`, `advisor_api.py`, `monitor.py`, `tests/test_advisor_monitor.py`, `tests/test_monitor_api_and_server_fixes.py`.
- No change to `telemetry.db` or its schema. The monitor writes only to `telemetry_context.db` (`advisories`, `monitor_status`).

### SHA-256 Checksum
- **Old SHA-256**: `51d781731aeae27e99f400b940b56d372bbca0c5a3499392918ac409e0ebc8bd`
- **New SHA-256**: `35457eb93d1349957f31bdcd92eda91d149e917fad4dc0b4c153134c7e976a44`

### Residual risk
The triage freeze no longer matches the pre-amendment `server.py`; `tools/verify_triage_freeze.py` passes only with the updated manifest line. Any reader who needs the original behaviour can restore the backup copy named above.

## Amendment 6: Activity-awareness router mount in server.py

Date: 2026-10-24  
Author: Engineering (activity detection)  
Status: Applied; revert with `backups/2026-10-24-activity/src/telemetry/server.py`

### Reason
The product has to say what the person was doing (gaming, many browser tabs, video, coding...) when memory or CPU spikes, and it needs a consent screen on the website that the person controls. Both need HTTP routes, so `server.py` mounts one more router.

### Exact change in `src/telemetry/server.py`
One guarded mount after the advisories router, same pattern as Amendments 4 and 5. It passes the existing `auth`, `check_ingest_auth_header` and `verify_ingest_auth` functions, so activity routes use the same keys (admin key; per-device peer keys for the sampler):
```python
    try:
        from telemetry.activity_api import create_activity_router
        app.include_router(create_activity_router(
            context_db_path, auth_dep=auth, ingest_dep=check_ingest_auth_header, verify_ingest=verify_ingest_auth))
    except Exception as exc:
        logger.warning("Could not mount activity router: %s", exc)
```

### Companion changes
- `acceptance_v5/FROZEN_SHA256.txt`: the `src/telemetry/server.py` line updated to the new hash below.
- New files (no frozen file touched): `activity.py`, `activity_store.py`, `activity_sampler.py`, `activity_api.py`, `activity_catalog.yaml`, `tests/test_activity.py`. Edited non-frozen files: `advisor.py`, `advisor_api.py`, `monitor.py`.
- No change to `telemetry.db` or its schema. New tables `activity_consent`, `activity_samples`, `activity_apps` live in `telemetry_context.db`; nothing is collected until the person presses Allow on the website.

### SHA-256 Checksum
- **Old SHA-256**: `35457eb93d1349957f31bdcd92eda91d149e917fad4dc0b4c153134c7e976a44`
- **New SHA-256**: `948fd7fa6204aab720fa2a2594049b0c100782fcc0cb90a7af5d6f2923ec6e43`

### Residual risk
The activity feature is only as accurate as `activity_catalog.yaml`: a program that is not listed shows up by file name as "unrecognised". Names alone can be spoofed, so the sampler also flags programs that run from Temp/Downloads. Revert with the backup copy named above.

## Amendment 7: per-device keys may log their own system events; pyproject dependencies

Date: 2026-10-24  
Author: Engineering (security hardening)  
Status: Applied; revert with `backups/2026-10-24-fixfirst/`

### Reason
The agent and the samplers used the admin key, which can read everything and grant consent; that key was also displayed in an IDE chat panel. They now use a per-device key (the existing `peers` scheme). The agent posts its `agent_start` and collector-heartbeat events to `/api/events`, which accepted only the admin key, so a device key needs to be allowed there for its own system events. Separately, `pyproject.toml` did not declare `pyyaml`, `numpy` or `statsmodels`, which the code imports, and did not ship the YAML catalogs in a wheel.

### Exact change in `src/telemetry/server.py`
`POST /api/events` now depends on `check_ingest_auth_header` instead of `auth`, and the handler starts with:
```python
        _, is_admin = verify_ingest_auth(x_api_key, e.device_id)
        if not is_admin and (e.source != "system" or e.label != "system"):
            raise HTTPException(403, "a device key can only record its own system events")
```
The admin key behaves exactly as before. A device key can write only `label="system", source="system"` events for its own device (not `*`), so it cannot create labels or incidents that the evaluation uses.

### Exact change in `pyproject.toml`
Core dependencies gain `numpy>=1.24` and `pyyaml>=6.0`; the `server` extra gains `statsmodels>=0.14`; new `analysis` (`statsmodels`, `scipy`) and `dev` (`pytest`, `httpx`) extras; `[tool.setuptools.package-data] telemetry = ["*.yaml"]`.

### Companion changes
- `acceptance_v5/FROZEN_SHA256.txt`: the `server.py` and `pyproject.toml` lines updated to the hashes below.
- New: `tools/rotate_keys.py` (new admin key + device key, run with the server stopped), `tests/test_keys_and_events.py`.
- `server_data/run_agent.ps1`, `run_activity_sampler.ps1`, `run_security_sampler.ps1` read `server_data/device_key.txt` (falling back to the admin key with a logged warning).

### SHA-256 Checksums
- `src/telemetry/server.py`: **Old** `948fd7fa6204aab720fa2a2594049b0c100782fcc0cb90a7af5d6f2923ec6e43` → **New** `c71b72bbb622134da8bf78b7bd3c62f50b0814d791b84005c7e89ce4ea99694c`
- `pyproject.toml`: **Old** `dfb1a98694c82e30b084f3b2602721c8460ef4efb8cf91512da4181eb71e1e7a` → **New** `485d1125a28366939534e6faa0e23c9de2aedbf64f89bd0ea3d428fba1e49513`

### Residual risk
A device key can still send false telemetry and system events for its own device. The admin key file on disk is as safe as the user account that owns it.

## Amendment 8: GPU metrics in the server's metric catalog

Date: 2026-10-24  
Author: Engineering (sensors)  
Status: Applied; revert with `backups/2026-10-24-gpu/src/telemetry/server.py`

### Reason
On Windows psutil has no temperature or fan sensors, so the dashboard showed "Temperature: not reported". Reading the CPU sensor or the fans on this HP OMEN needs administrator rights (ACPI thermal zones are denied; the HP BIOS WMI interface needs elevation; `Win32_Fan` reports no speed). The NVIDIA driver's `nvidia-smi` does work without admin, so the agent now reports GPU temperature, load, power, video-memory use and (when the driver gives it) GPU fan speed. `/api/telemetry/series` rejects metric keys that are not in `METRICS_CATALOG`, so the catalog needs the new keys for the Metrics page to chart them.

### Exact change in `src/telemetry/server.py`
Five entries added to `METRICS_CATALOG`, directly after `sys.fan_mean_rpm`: `gpu.temp_c` (°C), `gpu.util_pct` (%), `gpu.power_w` (W), `gpu.mem_used_pct` (%), `gpu.fan_pct` (%). Nothing else in the file changes.

### Companion changes
- `acceptance_v5/FROZEN_SHA256.txt`: the `server.py` line updated to the hash below.
- `src/telemetry/collect.py`: `gpu_readings()` (nvidia-smi, 3 s timeout, no console window; `{}` when there is no NVIDIA GPU).
- `src/telemetry/advisor.py`: a "GPU temperature" rule (warn 87 °C, critical 93 °C, sustained ~2 min) with what-to-do tips; `monitor.py` attributes it like CPU heat.
- Website: the Overview temperature tile shows the GPU temperature when no CPU sensor is available. New test `tests/test_gpu.py`.

### SHA-256 Checksum
- **Old**: `c71b72bbb622134da8bf78b7bd3c62f50b0814d791b84005c7e89ce4ea99694c`
- **New**: `29ddca47a19717ba6090751f2d2c5f923694fd9a52fcea37c82e89d7405653f7`

### Residual risk
The GPU sensor is not the CPU temperature: a CPU that overheats while the GPU idles is still not seen. Machines without an NVIDIA GPU report nothing new.

## Amendment 9: Input limits on event notes, event device id and peer enrolment

Date: 2026-10-26  
Author: Engineering (review follow-up)  
Status: Applied; revert with `backups/2026-10-26-upgrade/src/telemetry/server.py`

### Reason
The 2026-10-26 review showed the server accepted a 1,000,000-character event note (it stretched the Events and Timeline pages), and enrolled peers with names such as `bad user!` and `dev id/../x`, although the Settings page states a safe pattern.

### Exact change in `src/telemetry/server.py`
- `EventIn`: `notes` limited to 2,000 characters; `device_id` must be `*` or match the existing `DEVICE_ID_REGEX` (max 128).
- `PeerCreateIn`: `username` and `device_id` must match `DEVICE_ID_REGEX` and be at most 64 characters (stripped first).
No route, response shape or stored column changed. Existing rows are untouched.

### Companion changes
- `acceptance_v5/FROZEN_SHA256.txt`: the `server.py` line updated to the hash below.
- Website: matching checks in the label form and both peer-enrolment forms, so the user sees the message before the server refuses.

### SHA-256 Checksum
- **Old**: `29ddca47a19717ba6090751f2d2c5f923694fd9a52fcea37c82e89d7405653f7`
- **New**: `ac05559a29836db4d041f5fe18527ecb9025c01481661aaefd7cabc24c1bec1e`

### Residual risk
A note over 2,000 characters sent by an old script is now refused with HTTP 422 instead of stored.

## Amendment 10: Faster device and settings queries, and a row cap on CSV export

Date: 2026-10-27  
Author: Engineering (production audit findings F-11, F-12)  
Status: Applied; revert with `git revert` of the commit that carries it

### Reason
Measured on 999,000 samples: `/api/devices` took 0.26-0.31 s and `/api/settings` 0.76-0.82 s (the dashboard calls them every 15 s), and one `/api/export.csv` streamed 92 MB over 21 s with no limit. The cost was not `COUNT(*)` (15-40 ms) but `MIN(ts), MAX(ts)` asked in one query, which SQLite answers with a range scan, and the readiness bin count, a full-table `COUNT(DISTINCT ...)`.

### Exact change in `src/telemetry/server.py`
- `/api/devices` and `/api/settings`: count, `MIN` and `MAX` are separate sub-selects, so each `MIN`/`MAX` uses the index. Same fields, same values.
- `valid_bin_count()`: when a scan took more than 0.1 s its result is reused for 30 s. Small tables are always counted fresh.
- `/api/export.csv` gets `limit` (default 200,000, 1 to 1,000,000). When more rows exist the file holds the first `limit` rows and the response carries header `X-Row-Limit-Reached: 1`.
- `import time` added. No route, field name or stored column changed.

### Companion changes
- `src/telemetry/export.py`: `load_wide(..., limit=None)` adds `LIMIT` to the query; the command-line exporter is unchanged.
- `acceptance_v5/FROZEN_SHA256.txt`: the `server.py` line updated to the hash below.
- New test `test_export_is_capped_and_counts_stay_exact_for_small_tables` in `tests/test_multiuser.py`.

### Result (same 999,000-sample database, cloud VM)
`/api/devices` 0.26-0.31 s to about 0.12 s; `/api/settings` 0.8 s to 0.6 s once, then 0.03 s; export of the first 200,000 rows 4.6 s / 18 MB instead of 21 s / 92 MB.

### SHA-256 Checksum
- **Old**: `ac05559a29836db4d041f5fe18527ecb9025c01481661aaefd7cabc24c1bec1e`
- **New**: `64107918cd0c598ab28ad679dbe9d75ce240324c12daff97355da4bc63b4a4ba`

### Residual risk
The readiness bin count on a table large enough to need the reuse can lag by up to 30 s. A script that relied on an unlimited export now gets at most 200,000 rows unless it passes `limit`, and can detect truncation from the header.

## Amendment 11: The Anomaly analytics page is removed from the dashboard

Date: 2026-10-30  
Author: Engineering (owner's request)  
Status: Applied; revert with `git revert` of the commit that carries it

### Reason
The owner asked for the Anomaly analytics page (view id `analytics`) to be removed from the website. Spike alerts, the Security section *Resource anomalies* and the Overview status rows remain.

### Exact change
- `frontend/src/components/views/AnomalyAnalytics.tsx` deleted; its route, menu entry, the Command centre and Overview links and the `analytics` view id are removed. The Command centre *Spike detector* tile now opens Alerts.
- The server API (`/api/analytics/*`) and the daily-pattern model are unchanged; only the page is gone.
- Tests that read the page's source are removed because the page no longer exists, not because they failed: `test_v9_frontend_chart_contract` (`acceptance_v2/test_v9_frontend_charts.py`), `test_w5_frontend_chart_and_tier_components` (`acceptance_v3/test_w5_w7_frontend_docs_integrity.py`) and the source-honesty block of `test_h1_frontend_contract_and_static_quality` (`acceptance/test_scorecard_h_frontend.py`). The lint, `tsc -b` and build checks in those files are unchanged.
- No protected file (`acceptance_v5/FROZEN_SHA256.txt`) is touched.

### Residual risk
The three removed checks required the page to show its honest-state banners and a threshold line. Nothing on the dashboard now shows the daily-pattern model's per-bin scores; the Overview still states whether the model is ready.
