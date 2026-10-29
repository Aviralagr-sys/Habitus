# System Limitations & Hardening Log

**Habitus:** multi-device behavioural telemetry and security monitoring  
**Endpoint Monitored:** `laptop-aviral` (Windows 11, 24 logical cores)  
**Database Path:** `server_data/telemetry.db` (SQLite WAL mode)  

---

## 1. Concrete System Limitations

1. **Single Device Operation:**
   - Currently, single device only (`laptop-aviral`) streams telemetry to the central database.
   - Cross-device correlation and peer-corroboration are untested on multiple physical machines.

2. **Transport Security (Plain HTTP):**
   - The central server currently communicates over unencrypted plain HTTP (`http://127.0.0.1:8765/`).
   - Authentication relies on an `X-API-Key` HTTP header verified using constant-time string comparison (`secrets.compare_digest`).
   - Outside local testing, transport layer encryption or a secure VPN tunnel is required.

3. **Fallback State Limitations:**
   - Fallback state cannot detect sustained anomalies or prolonged level shifts because the simple trailing window adapts to shifts within hours.
   - Seasonal daily SARIMA requires at least 48 hours (576 bins at 5-minute sampling) of continuous data before seasonal parameters can be estimated.

4. **Exfiltration vs. Legitimate Upload Ambiguity:**
   - Exfiltration vs legitimate cloud backup / upload is inherently ambiguous without process or destination metadata.
   - The telemetry agent deliberately omits process names, command lines, remote IPs, URLs, and file paths.
   - The separate, consent-gated security sampler (see `PRIVACY.md`) does send program names, folder *classes* and destination addresses for a few conditions (for example an unsigned program holding a steady outside connection), because those facts are the evidence. It still sends no paths, file names, command lines, window titles or contents.

5. **Threshold Calibration:**
   - Detection thresholds ($\tau = 0.6$, $k = 2$) are uncalibrated on real labelled events, as no ground-truth security incidents exist in real fleet data yet.

6. **Hardware Sensor API Coverage:**
   - Standard user-mode Windows NT APIs via `psutil` do not provide direct motherboard thermal diode readings or fan tachometers without third-party kernel drivers.
   - Columns `sys.temp_mean_c`, `sys.temp_max_c`, and `sys.fan_mean_rpm` are correctly marked as NaN and excluded from baseline modeling.

7. **Severity Tiers and Inbound Triage:**
   - The analytical pipeline uses explicit severity tiers: `log` < `investigate` < `alert`.
   - By design, inbound-only traffic (such as high-volume downloads, video streaming, software updates, and local compile/build shapes) is triaged as `investigate` and capped below the alert threshold ($\tau = 0.60$).
   - Promoting an anomaly to the `alert` tier strictly requires corroborating evidence from outbound bytes (`net.bytes_sent_delta`), connection novelty (`conn.unique_remote_hosts`, `conn.syn_sent`), periodicity ($\ge 0.60$), or sustained level shifts.

8. **Causal Shift Detector Latency:**
   - The causal level-shift detector uses a trailing baseline strictly using data $\le t$ and excluding the test slice to eliminate look-ahead leakage.
   - To distinguish sustained shifts from transient single-bin spikes, detection requires $m = 2$ consecutive elevated trailing bins, introducing an intrinsic latency of 10 minutes before the initial shift flag is raised.

---

## 2. Hardening Measures Implemented

1. **Secret Masking:**
   - Server startup logs and diagnostics never print the secret API key.
   - The key is read from `server_data/api_key.txt` and verified in constant time.

2. **Causal Forecasting (Zero Look-Ahead Leakage):**
   - Forecasts $\hat{y}_t$ and residual standardisation $z_t$ strictly use historical observations from steps $< t$.
   - Contamination-resilient Median Absolute Deviation (MAD) is used to prevent attack spikes from inflating denominator variance.

3. **Resampling Integrity:**
   - Counter metrics ending in `_delta` are summed during resampling.
   - Gauge metrics are averaged.
   - Empty bins remain NaN and are never zero-filled. Gaps $\le 15$ minutes are linearly interpolated; gaps $> 15$ minutes remain as missing intervals.

4. **Privacy Protection:**
   - The telemetry agent records no process names, command lines, IP addresses, ports, URLs, file contents, or keystrokes: only aggregated performance counters and socket state tallies.
   - The security sampler is off until the person presses *Allow* (versioned notice), is bounded by a closed server-side schema, and its data can be switched off and deleted at any time. See `PRIVACY.md`.

5. **Process Supervision & Watchdog:**
   - A supervisory watchdog script (`server_data/watchdog.ps1`) runs every 60 seconds to verify process liveness for both `telemetry.server` and `telemetry.agent`.
   - The watchdog operates detached from the interactive IDE session and is registered in user startup (HKCU) via `server_data/install_user_startup.ps1` to ensure autonomous restart upon unexpected termination.

---

## 3. Security-part limitations (Habitus)

Full detail is in `THREAT_COVERAGE.md`, `RANSOMWARE_INDICATORS.md`, `EVENT_SOURCES.md` and `RESPONSE_POLICY.md`. The ones that change what a person may rely on:

1. **Indicators, not verdicts.** Habitus does not detect malware. It reports counts and patterns with a confidence level; a quiet dashboard is not proof of safety.
2. **Visibility is one laptop.** Network checks see this device's connections, its gateway and DNS settings; nothing about other devices or the content of traffic.
3. **Administrator-only sources.** The Windows Security log, Firewall log, BitLocker and TPM need an elevated sampler. Unelevated they show *needs administrator*; this state was verified on a real non-admin laptop, the elevated state was not.
4. **Program attribution is an estimate.** Windows does not say which program changed which file; the heavy-writer list is machine-wide and can name an innocent program. Ending a program is therefore off by default, needs a typed approval, and is refused for protected names and for programs whose signature cannot be verified inside Windows or Program Files.
5. **Slow or quiet attacks.** Low-volume encryption (a few files a minute), activity outside the watched folders, and events lost under a flood are not reliably seen. The polling fallback (non-Windows) cannot see renames.
6. **Timing.** File windows are 10 s, resource spikes are ~15 s granular, Windows events are polled every 2 min. The server trusts a sender's clock within +/-120 s.
7. **Not independently verified:** real malware, an elevated sampler, a real public host with TLS and SMTP, and the Vercel front end against a live backend. The privacy notice has not had legal review.
