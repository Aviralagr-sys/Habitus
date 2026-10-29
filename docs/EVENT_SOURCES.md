# Windows event sources

What the sampler reads, what it needs, and how it tells "nothing happened" from "I could not look".

The sampler asks Windows (through one PowerShell run every 2 minutes) how many events of a fixed list of IDs happened in each log since the last check. It sends **counts and the age of the newest one**. It never sends an event's text, account names, script contents, file paths or command lines. Event IDs and severities live in `src/telemetry/winevents.py`; the server re-judges them, so a sender cannot declare an event "harmless" or "critical".

## Logs and what each needs

| Source | Windows log | Needs | Normal state | Status values you can see |
|---|---|---|---|---|
| Windows Security log | `Security` | administrator rights, or membership of *Event Log Readers* | readable only when elevated | `available`, `needs_admin` |
| Windows System log | `System` | nothing special | readable | `available` |
| Microsoft Defender log | `Microsoft-Windows-Windows Defender/Operational` | nothing special | readable | `available` |
| Windows Firewall log | `Microsoft-Windows-Windows Firewall With Advanced Security/Firewall` | administrator rights on most builds | varies | `available`, `needs_admin` |
| PowerShell log | `Microsoft-Windows-PowerShell/Operational` | nothing special | on by default; only *warning-level* script-block events are counted | `available` |
| Task Scheduler log | `Microsoft-Windows-TaskScheduler/Operational` | the log must be switched on (Task Scheduler > Enable All Tasks History) | off by default | `disabled`, `available` |

The five statuses and what they mean on the **Windows events** tab:

- `available`: the log was opened and counted. Zero events then really means zero.
- `needs_admin`: Windows refused access. Nothing from this log is monitored, and the tab says so.
- `disabled`: the log exists but is switched off in Windows, so there is nothing to read.
- `unavailable`: the log could not be opened for another reason (does not exist on this Windows version, or the read failed).
- `not_reported`: the sampler has not reported on that log yet (shown before the first snapshot, or when an old sampler version is running).

A source that is not `available` makes the detections that depend on it show as **not active** on the Threat coverage tab (`/api/security/coverage/live`). A rule whose input cannot be read is never shown as protecting you.

## Event types

| Log | Event ID | Type | Meaning | Severity / confidence | MITRE |
|---|---|---|---|---|---|
| Microsoft Defender | 5001 | `defender_disabled` | real-time protection switched off | high / high | T1562.001 |
| Microsoft Defender | 5010, 5012 | `defender_scan_disabled` | scanning switched off | high / high | T1562.001 |
| Microsoft Defender | 5013 | `defender_tamper_blocked` | tamper protection stopped a change | high / medium | T1562.001 |
| Microsoft Defender | 5004, 5007 | `defender_config_changed` | a setting changed (shown, never raises a finding) | info / low | |
| Windows Firewall | 2002, 2003 | `firewall_settings_changed` | a profile or setting changed | medium / medium | T1562.004 |
| Windows Firewall | 2004, 2005, 2006 | `firewall_rule_added`, `firewall_rule_changed`, `firewall_rule_deleted` | a rule changed | low / low | T1562.004 |
| PowerShell | 4104 (warning) | `ps_suspicious` | PowerShell's own heuristics flagged a script block | low / low | T1059.001 |
| Security | 1102 | `audit_cleared` | the Security log was cleared | high / high | T1070.001 |
| System | 104 | `log_cleared` | an event log was cleared | high / high | T1070.001 |
| Security | 4624 (logon type 10) | `logon_remote` | Remote Desktop sign-in | medium / medium | T1021.001 |
| Security, System | 4697, 7045 | `service_installed` | a new service | medium / low | T1543.003 |
| Security, Task Scheduler | 4698, 106, 140 | `task_created` | a scheduled task created or changed | low / low | T1053.005 |
| Security | 4719 | `audit_policy_changed` | what Windows records changed | medium / medium | T1562.002 |
| Security | 4720 | `account_created` | a local account was created | medium / medium | T1136.001 |
| Security | 4722, 4726 | `account_enabled`, `account_deleted` | an account enabled or removed | low / medium | T1098, T1531 |
| Security | 4732 (Administrators) | `admin_group_add` | someone joined Administrators | high / high | T1098 |
| System | 41, 6008 | `unexpected_reboot` | power loss, crash or forced shutdown | info / low | |
| System | 7034, 7040 | `service_crash`, `service_start_changed` | a service died or its start type changed | info / low | |

A repeated crash (5 or more in one window) raises `service_crash` to a low finding. Events that arrive in two overlapping windows are counted once.

### Why PowerShell warnings are only "low"

This was measured, not assumed. On the development laptop (Windows 11, a developer's normal day), PowerShell logged about 400 warning-level script-block events in one hour, and 405 of 412 came from ordinary tooling (terminal integrations, installers, automation). Rating that medium would have put a permanent alert on every developer machine. It is therefore shown as evidence and can add to an incident, but it never opens one and never alerts by itself.

## Other persistence and account sources (not event logs)

| What | How it is read | Needs | Where it appears |
|---|---|---|---|
| Startup entries | registry Run and RunOnce keys, the Startup folder | nothing special | `persistence_new` finding after the learning window |
| Scheduled tasks and auto-start services | PowerShell `Get-ScheduledTask`, `Win32_Service` (non-Microsoft only) | nothing special | same |
| Administrators group | size and a fingerprint of the member list | nothing special | `admins_changed` finding when the fingerprint changes after learning |
| USB storage and HID devices | fingerprints only (never name or serial) | nothing special | `usb_new` finding when a new fingerprint appears after learning |
| Audit policy and log clearing | events 4719, 1102, 104 above | Security log needs administrator rights | `audit_policy_changed`, `audit_cleared`, `log_cleared` |

"After learning" means after the first 10 minutes following *Allow*: things already present become the baseline, while anything clearly dangerous (for example a program running from Temp) is still flagged during that time.

## Running as administrator

Everything above works without administrator rights **except** the Security log, the Firewall log on most builds, BitLocker, TPM and restore-point checks. Those show as `needs_admin` or *not read*. Running the sampler elevated unlocks them. Habitus does not elevate itself and never asks Windows to.

## How to check this on your own laptop

```
python -m telemetry.security_sampler --device-id my-laptop --dry-run
```

prints exactly what would be sent, including the `eventsrc` list above, and checks it against the server's schema. Nothing is sent.
