# What Habitus protects you from (and what it does not)

Generated from `src/telemetry/threat_coverage.yaml` by `tools/gen_threat_coverage_doc.py`. `tests/test_threat_coverage.py` checks that every rule named here exists, that every claim cites tests that exist, and that this file is up to date. The same list is shown on the Security page.

Habitus warns about suspicious activity. It is **not** an antivirus and cannot promise protection from every attack.

**17 detected, 9 partly, 5 not covered.**


## Someone weakening your defences

### Antivirus real-time protection switched off - Detected
- **How:** Reads Windows Defender's protection state on every check and raises a high alert while it is off.
- **Limits:** Another antivirus in charge is reported as "not checked", not as off.
- **What you can do:** Turn Real-time protection back on in Windows Security, then scan.
- **Rules:** security:defender_off
- **Tests:** `tests/test_security.py::test_posture_rules`, `tests/test_security.py::test_a_state_finding_resolves_only_when_measured_and_clear`

### Out-of-date virus definitions - Detected
- **How:** Warns when Defender's signatures are 7 days old, and again at 14.
- **Limits:** Says nothing about whether the laptop is actually infected.
- **What you can do:** Run Windows Update.
- **Rules:** security:defender_stale
- **Tests:** `tests/test_security.py::test_posture_rules`

### Firewall turned off - Detected
- **How:** Checks the Domain, Private and Public profiles; Public off is rated high.
- **Limits:** Does not inspect individual firewall rules.
- **What you can do:** Turn the firewall back on in Windows Security.
- **Rules:** security:firewall_off
- **Tests:** `tests/test_security.py::test_posture_rules`

### Event logs cleared to hide what happened - Detected
- **How:** Counts Windows "log cleared" events (Security 1102, System 104) in each collection window and raises a high finding for each new one.
- **Limits:** The Security log needs administrator rights; without them only the System log is read and the dashboard says so. A person with full control can still clear logs before the sampler looks.
- **What you can do:** Treat it as a possible intrusion if you did not do it; check the other findings.
- **Rules:** security:win_event
- **Tests:** `tests/test_security_v2.py::test_clearing_the_security_log_is_a_high_finding`, `tests/test_security_v2.py::test_the_collector_output_maps_to_event_types_and_ignores_unknown_ids`

### Defender switched off, its settings changed, or tamper protection tripped - Detected
- **How:** Reads Defender's own operational log for real-time protection or scanning being disabled and for tamper-protection blocks, in addition to the live protection state.
- **Limits:** Defender can be disabled with no event if malware has already won; the live state check then still reports it off.
- **What you can do:** Turn protection back on, run an offline scan.
- **Rules:** security:win_event, security:defender_off
- **Tests:** `tests/test_security.py::test_posture_rules`, `tests/test_security_v2.py::test_defender_log_events_map_to_high_findings_and_plain_settings_changes_do_not`

### Weak system protections (BitLocker, Secure Boot, UAC, SmartScreen, tamper protection, Windows updates) - Detected
- **How:** Reads each setting and shows healthy, warning, failed, unknown (not readable) or unsupported, with the evidence, the permission needed and how to fix it.
- **Limits:** BitLocker, TPM and restore points need administrator rights and are shown as "not read" without them. It checks settings, not whether an attacker has already changed them back.
- **What you can do:** Follow the fix shown on each row.
- **Rules:** security:posture_fail
- **Tests:** `tests/test_security_v2.py::test_failed_posture_raises_a_finding_and_a_measured_fix_resolves_it`, `tests/test_security_v2.py::test_posture_findings_are_skipped_when_the_group_was_not_measured`


## Malware and malicious software

### Malware that Windows Defender catches - Detected
- **How:** Reads Defender's own detection events (blocked, cleaned, or failed to clean) and shows the worst outcome per threat.
- **Limits:** Only as good as Defender. Habitus does not scan files itself.
- **What you can do:** Follow the steps on the alert; run a full scan.
- **Rules:** security:defender_detection
- **Tests:** `tests/test_security.py::test_defender_events_use_the_worst_outcome_per_threat`

### A malicious document, PDF or web page that launches a command shell - Detected
- **How:** Flags Office, PDF readers, browsers and script hosts starting PowerShell, cmd, mshta, certutil and similar. Only program names are compared.
- **Limits:** Misses attacks that never start a shell. Browser to cmd.exe is deliberately ignored because extension helpers use it.
- **What you can do:** Close the document, do not enable macros, scan.
- **Rules:** security:suspicious_chain
- **Tests:** `tests/test_security.py::test_suspicious_chains`, `tests/test_security.py::test_ordinary_chains_are_ignored_even_if_a_sender_reports_them`

### Programs that start with Windows (persistence) - Detected
- **How:** Compares Run keys, Startup folders, scheduled tasks and services against what was normal when you switched monitoring on.
- **Limits:** Malware that hides outside these four places is not seen. Programs present when you start are treated as normal.
- **What you can do:** Review the new entry; use Mark as safe if it is yours.
- **Rules:** security:persistence_new
- **Tests:** `tests/test_security.py::test_new_startup_entries_after_learning_are_rated_by_how_risky_they_look`, `tests/test_security.py::test_known_entries_are_not_flagged_again`

### Unsigned or disguised programs behind a resource spike - Partly
- **How:** When CPU, memory or disk spikes, the culprit is checked for a fake system name, running from Temp or Downloads, and a missing signature.
- **Limits:** Only runs when something spikes. Quiet malware is not examined by this check.
- **What you can do:** Open the alert, check the program, end it if you do not recognise it.
- **Rules:** triage:masquerade, triage:temp_execution, triage:unsigned_downloads, triage:unsigned_binary
- **Tests:** `acceptance_v5/test_g_engine_phase2.py::test_g1_downloads_class_always_strong_trait_regardless_of_roots`, `acceptance_v5/test_g_engine_phase2.py::test_g2_unsigned_status_gives_unsigned_binary_weak_trait`, `acceptance_v5/test_g_engine_phase2.py::test_g7_temp_folder_unsigned_user_category_never_explained_user`, `acceptance_v5/test_v5_spike_triage_acceptance.py::test_n5_approved_dev_roots_per_device_and_no_trait_lifting`

### Cryptominers and other resource abuse - Partly
- **How:** Sustained high CPU or GPU heat is alerted, and the program responsible is named.
- **Limits:** A legitimate heavy job looks the same. The alert says what is using the machine; it cannot prove intent.
- **What you can do:** Check the named program in Task Manager.
- **Rules:** advisor:cpu.percent_total, advisor:gpu.temp_c, triage:temp_execution
- **Tests:** `tests/test_activity.py::test_unrecognised_temp_program_hogging_cpu_raises_a_security_warning`, `tests/test_advisor_monitor.py::test_threat_verdict_raises_security_alert`, `tests/test_spikes.py::test_steady_unexplained_load_alerts`

### Ransomware and other mass file destruction - Partly
- **How:** A watcher on Documents, Desktop, Pictures, Downloads, Videos and Music counts files created, changed, deleted and renamed every 10 seconds, the extensions that appear, ransom-note-like names, program files changed and backup locations touched. The server scores a minute at a time and reports an evidence score with a confidence level and the exact numbers. Missing backup protection (restore points, Controlled folder access) is shown on the Posture view.
- **Limits:** It detects behaviour, not malware, and it does not stop or undo anything, so some files may already be encrypted when it fires. Backups, unzips, photo imports and builds can look similar (the confidence level and the "could also be" list say so). Only the watched folders are covered. It was tested with synthetic file bursts in temporary folders, never with real ransomware.
- **What you can do:** Follow the steps on the finding; keep an offline backup; turn on Controlled folder access.
- **Rules:** security:file_burst, security:win_event, security:posture_fail
- **Tests:** `tests/test_ransomware.py::test_classic_ransomware_pattern_is_high_confidence`, `tests/test_ransomware.py::test_unzip_of_a_big_archive_is_not_ransomware`, `tests/test_ransomware.py::test_polling_watcher_sees_a_synthetic_mass_rename_with_notes`, `tests/test_incidents.py::test_a_ransomware_burst_opens_one_incident_with_evidence_and_both_ratings`

### Keyloggers, spyware, rootkits, remote-access trojans - Not covered
- **How:** Not detected directly. Only the indirect signals above (Defender, persistence, beaconing) may catch them.
- **Limits:** A rootkit can hide from any program running on the same laptop.
- **What you can do:** Rely on Defender and keep Windows updated.


## Network and remote-access attacks

### Remote Desktop switched on - Detected
- **How:** Reports whether Remote Desktop is enabled.
- **Limits:** Does not tell you whether it is reachable from the internet; your router decides that.
- **What you can do:** Turn it off in Settings > System > Remote Desktop unless you need it.
- **Rules:** security:rdp_enabled
- **Tests:** `tests/test_security.py::test_posture_rules`

### Password guessing against Windows sign-in - Detected
- **How:** Counts failed Windows sign-ins in the last 15 minutes (medium at 10, high at 50).
- **Limits:** Needs administrator rights to read the Security log. Counts only; it does not show who or from where.
- **What you can do:** Use a long password or PIN; turn off Remote Desktop.
- **Rules:** security:failed_logons
- **Tests:** `tests/test_security.py::test_failed_logon_thresholds`

### A new program accepting connections from the network - Detected
- **How:** Reports programs listening on an address other devices can reach, once they are not part of the learned baseline.
- **Limits:** Programs listening only on this laptop are ignored on purpose.
- **What you can do:** Check the program; block it in the firewall if unexpected.
- **Rules:** security:new_listener
- **Tests:** `tests/test_security.py::test_listeners_only_matter_when_reachable_from_the_network`, `tests/test_security.py::test_listeners_present_during_learning_become_the_baseline`

### Malware phoning home at a steady rhythm - Partly
- **How:** Flags unsigned or Temp/Downloads programs that contact one outside server again and again at a near-fixed interval.
- **Limits:** Only unsigned programs are judged. Checks every 5 s so very fast or very irregular rhythms are missed. Content is never inspected.
- **What you can do:** Check the program's location and signature; end it if unknown.
- **Rules:** security:beaconing
- **Tests:** `tests/test_security.py::test_beacons_are_only_judged_for_unsigned_or_risky_programs`, `tests/test_security.py::test_detect_beacons_finds_a_steady_rhythm_and_ignores_the_rest`, `tests/test_security.py::test_the_server_rechecks_the_rhythm_instead_of_trusting_the_sender`

### Port scans, exploit attempts, denial of service - Not covered
- **How:** Habitus does not see inbound packets or firewall logs.
- **Limits:** Needs a router log or a network monitor.
- **What you can do:** Keep the firewall on and the router firmware updated.

### Router impersonation (ARP spoofing) and DNS changes on the network you are on - Partly
- **How:** While the laptop stays on one network, a change in the router's hardware fingerprint or an unexpected new DNS server is flagged. Only fingerprints and addresses are kept.
- **Limits:** Sees only this laptop's view of the router. It cannot see other devices, DNS queries, or an evil-twin Wi-Fi that looks like a new network. A network switch looks the same as a spoof for a moment, so confidence is medium or low.
- **What you can do:** Leave the network, use mobile data or a VPN, and recheck on a trusted network.
- **Rules:** security:gateway_mac_changed, security:dns_changed
- **Tests:** `tests/test_security_v2.py::test_the_router_fingerprint_changing_while_on_the_same_network_is_flagged`, `tests/test_security_v2.py::test_moving_to_another_network_is_not_flagged`, `tests/test_security_v2.py::test_an_unexpected_dns_server_on_the_same_network_is_flagged_and_a_known_resolver_is_lower`

### Traffic redirected through a proxy - Detected
- **How:** Compares the Windows proxy setting (none, local, private, public, automatic script) with what was normal when monitoring began.
- **Limits:** Only the system proxy is read; programs with their own proxy settings are not. VPN and developer tools set proxies on purpose (Mark as safe).
- **What you can do:** Settings > Network & internet > Proxy.
- **Rules:** security:proxy_changed
- **Tests:** `tests/test_security_v2.py::test_a_proxy_in_place_when_monitoring_began_is_learned_and_a_new_one_is_a_finding`, `tests/test_security_v2.py::test_marking_a_proxy_safe_stops_it_coming_back`

### A suspicious program talking to an outside server - Partly
- **How:** Programs with an invalid signature, or running from Temp or Downloads, are listed with the public address and port they connect to. Steady rhythms are flagged separately.
- **Limits:** Signed programs in normal folders are never named, so malware that blends in is missed. The traffic's content is never seen.
- **What you can do:** Check the program's location and signature; end it if unknown.
- **Rules:** security:outbound_risky, security:beaconing
- **Tests:** `tests/test_security_v2.py::test_outbound_connections_are_named_only_for_risky_programs_and_rated_by_risk`, `tests/test_security.py::test_beacons_are_only_judged_for_unsigned_or_risky_programs`

### Wi-Fi evil twin (a rogue access point with a familiar name) and man-in-the-middle on the wireless link - Not covered
- **How:** Not detected. The laptop cannot tell a copy of your Wi-Fi from the real one, and it cannot see the radio layer.
- **Limits:** Only the router-fingerprint and DNS checks above may notice the effects afterwards, and only if you stay on the network.
- **What you can do:** Use a VPN on public Wi-Fi; do not ignore browser certificate warnings.


## Accounts, devices and physical access

### Stolen online accounts (Microsoft, Google, GitHub) - Not covered
- **How:** Account activity lives with the provider, not on this laptop.
- **Limits:** Cannot be seen from endpoint data.
- **What you can do:** Turn on two-step sign-in; check each provider's security page.

### New or elevated local accounts - Detected
- **How:** Watches the size and fingerprint of the local Administrators group and, with administrator rights, the Windows events for accounts created, enabled, deleted and added to Administrators.
- **Limits:** Names are never read. Without administrator rights only the group fingerprint is available. Online accounts (Microsoft, Google) are not visible.
- **What you can do:** Settings > Accounts; remove accounts you do not recognise.
- **Rules:** security:admins_changed, security:win_event
- **Tests:** `tests/test_security_v2.py::test_a_change_in_the_administrators_group_is_flagged_after_learning`, `tests/test_security_v2.py::test_the_collector_output_maps_to_event_types_and_ignores_unknown_ids`

### Unknown USB storage devices - Partly
- **How:** Remembers each USB storage device as an irreversible fingerprint and flags one it has not seen, after the learning period.
- **Limits:** It does not scan the drive or stop autorun, and a device you have used before is trusted. Names and serial numbers are never kept.
- **What you can do:** Scan the drive before opening anything on it.
- **Rules:** security:usb_new
- **Tests:** `tests/test_security_v2.py::test_a_usb_drive_present_at_the_start_is_learned_and_a_new_one_is_flagged`

### Theft and boot-level tampering - Partly
- **How:** Reports BitLocker, Secure Boot and TPM status.
- **Limits:** BitLocker and TPM need administrator rights to read. Physical access cannot be detected.
- **What you can do:** Turn on BitLocker or Device Encryption and a lock screen.
- **Rules:** security:posture_fail
- **Tests:** `tests/test_security_v2.py::test_failed_posture_raises_a_finding_and_a_measured_fix_resolves_it`

### Missing Windows updates - Partly
- **How:** Checks how long ago Windows last installed an update, whether a restart is pending, and the age of Defender's definitions.
- **Limits:** Third-party app versions are not checked. The date comes from Windows' own records.
- **What you can do:** Run Windows Update regularly.
- **Rules:** security:posture_fail, security:defender_stale
- **Tests:** `tests/test_security_v2.py::test_failed_posture_raises_a_finding_and_a_measured_fix_resolves_it`, `tests/test_security.py::test_posture_rules`

### Webcam, microphone and screen-capture spying - Not covered
- **How:** No device-use monitoring.
- **Limits:** Windows Settings > Privacy shows which apps used the camera and microphone.
- **What you can do:** Review app permissions in Windows Privacy settings.


## Is Habitus itself being tampered with?

### The monitoring stops or goes silent - Detected
- **How:** The dashboard shows when the monitor has not checked in, a stopped data feed is not treated as "all clear", and a service that keeps crashing raises a desktop alert.
- **Limits:** An attacker with full control of the laptop can also stop Habitus.
- **What you can do:** Check the Command centre status; restart the service.
- **Rules:** platform:monitor_heartbeat, platform:watchdog
- **Tests:** `tests/test_monitor_api_and_server_fixes.py::test_status_endpoint_running_and_stale`, `tests/test_service_supervisor.py::test_a_crash_loop_raises_one_alert_for_the_person`

### A fake device or forged alert - Detected
- **How:** Device keys can only upload data and only for their own device. The server re-judges what a device claims instead of trusting its severity.
- **Limits:** A stolen device key can still upload false readings for that one device.
- **What you can do:** Revoke the key on the Account page and create a new one.
- **Rules:** platform:device_keys, platform:server_rechecks
- **Tests:** `tests/test_security.py::test_a_device_key_cannot_grant_consent_or_read_findings`, `tests/test_security.py::test_the_server_rechecks_the_rhythm_instead_of_trusting_the_sender`

### One user reading another user's data - Detected
- **How:** Every account has its own database folder; cross-user requests return 404. Tested by the security probe and the test suite.
- **Limits:** Anyone with the server's admin key sees everything on it.
- **What you can do:** Keep the admin key secret and rotate it if it leaks.
- **Rules:** platform:per_user_isolation
- **Tests:** `tests/test_multiuser.py::test_users_see_only_their_own_data`, `tests/test_multiuser_response.py::test_incidents_responses_and_evidence_are_per_user_and_device_keys_cannot_decide`
