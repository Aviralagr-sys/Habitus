# Privacy: what Habitus collects, keeps and never touches

This summarises the consent notice (version 3) that the dashboard shows before *Allow*. The notice in `src/telemetry/security.py` is the authority; `tests/test_security.py::test_the_notice_matches_the_real_collection_and_states_its_limits` fails if the notice and the collection drift apart. **This text is a technical description, not legal advice. Have it reviewed before offering Habitus to people outside your own devices.**

Version 3 collects nothing new; it adds disclosure of incidents, sealed evidence, the optional approved actions and every retention period, so devices that accepted version 2 are asked again.

Nothing in the security part is collected until the person presses *Allow* for that device. Pressing *Turn off* stops collection within seconds, and *Delete my security data* removes everything stored for the device immediately. A notice older than the current version does not count: the person must accept again.

## Collected (after Allow)

| Group | What leaves the laptop | In what form |
|---|---|---|
| Protection state | Defender real-time and definitions age, firewall profiles, Remote Desktop on or off | booleans and a number of days |
| Defender detections | the detection *name* and when | text from a fixed pattern, no file path |
| Startup entries, scheduled tasks, services | program name, a coarse folder class (system, Program Files, user profile, Temp, Downloads), signed or not | enums and a cleaned name |
| Listening programs | program name and port | |
| Shell chains | the two program names when an Office file, PDF reader, browser or script host starts a shell | |
| Steady outside connections | program, destination address and port, rhythm, only for unsigned or Temp/Downloads programs | |
| Failed sign-ins | a number | no account names, no sources |
| File activity | per 10 s: counts of created, modified, deleted, renamed files, folders touched, extension frequencies, appended-extension count, ransom-note-like name count | counts; extensions only as the extension text |
| Heavy writers during a burst | up to 3 program names, megabytes, folder class, signed or not | an estimate (see `RANSOMWARE_INDICATORS.md`) |
| Windows events | how often a fixed list of event types happened, and minutes since the newest | counts |
| Security settings | BitLocker, Secure Boot, TPM, UAC, SmartScreen, tamper protection, restore point, update age, remote-access services | yes/no facts and small numbers |
| Network summary | gateway address, DNS servers, proxy *class*, connection counts, top programs by connection count | the router's hardware address only as a 16-character irreversible fingerprint |
| USB and administrators | a fingerprint per USB storage device; the count and a fingerprint of local administrators | never names or serial numbers |
| Agent health | version, platform, whether it runs as administrator, which logs it could read, its own error counts | |

## Never collected

Window titles, web addresses, browsing history, file names, folder names, file or document contents, ransom-note text, any program's command line, passwords, browser cookies or saved logins, keystrokes, screenshots, the clipboard, microphone or camera, private messages, account names, event messages, script contents, DNS queries, the content or volume of network traffic, any other device's traffic.

The sampler cannot send what the server's schema does not allow: every snapshot is validated against a closed model that rejects unknown fields, path-like strings and oversized bodies. Tests assert this (`tests/test_hardening_security.py::test_unknown_or_extra_fields_anywhere_in_a_snapshot_are_refused`, `test_event_messages_have_no_field_to_carry_text`, `tests/test_security.py::test_nothing_stored_looks_like_a_path_or_command_line`).

## Where it goes and how long it stays

- Only to **your own** Habitus server, over the connection you set up (HTTPS when public). No AI service, antivirus cloud or other third party is called; the rules are fixed and open (`security_catalog.yaml`, `ransomware_catalog.yaml`, `winevents.py`, `posture.py`, `netwatch.py`).
- Stored in that server's database file for the user (per-user folders in the multi-user gateway; another user gets a 404).
- Retention: findings 30 days after they are resolved, incidents 30 days after they close, file-activity windows 24 hours, sealed evidence 30 days, audit log 365 days. Only the newest snapshot is kept. The numbers are shown read-only on the *Configuration* tab.
- The operator of the server can read what is on its disk. That is a trust decision, disclosed in the notice, not a technical control.

## What a person can do

Turn collection off, delete the stored data, see exactly what is stored (*Show what is stored*), mark a finding safe (audited), and preview the next snapshot on their own machine without sending anything: `python -m telemetry.security_sampler --device-id <name> --dry-run`.

## Sensitive actions

Ending a program or starting a Defender scan is off by default per device and needs a typed approval each time (see `RESPONSE_POLICY.md`).
