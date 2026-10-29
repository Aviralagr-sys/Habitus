"""
src/telemetry/winevents.py: Windows event-log collection and judgement, with an honest map of what can be read.

Collection (laptop side) asks Windows for the event IDs below, one log at a time, counts them over the last collection
window and reports only COUNTS and AGE per event type. It never reports an event's message, account names, process
names, command lines or script text. The sampler also reports, per log, whether it could be read at all, because a log that
cannot be read must never look like a log with nothing wrong in it.

Judgement (server side) turns those counts into findings with fixed severities (SEVERITY below). The sender's own
opinion of how bad something is does not exist in the wire format.

Event IDs (documented by Microsoft; checked on the laptop with Get-WinEvent -ListProvider, see docs/EVENT_SOURCES.md):
  Security              1102 audit log cleared | 4698 scheduled task created | 4719 audit policy changed | 4720 account created
                        4722 account enabled | 4726 account deleted | 4732 member added to a local group
                        (admin group only: target SID S-1-5-32-544) | 4624 logon (LogonType 10 = Remote Desktop)
                        | 4697 service installed. Readable only with administrator rights (or Event Log Readers membership).
  System                7045 service installed | 7034 service terminated unexpectedly | 7040 service start type changed
                        104 an event log was cleared | 41 Kernel-Power unexpected restart | 6008 unexpected shutdown
  Defender/Operational  5001 real-time protection disabled | 5004 real-time config changed | 5007 configuration changed
                        5010 anti-spyware scanning disabled | 5012 antivirus scanning disabled | 5013 tamper protection blocked a change
  Firewall              2002/2003 setting changed | 2004 rule added | 2005 rule modified | 2006 rule deleted
  PowerShell/Operational 4104 script block, level Warning = PowerShell itself marked it suspicious (the script is NOT read)
  TaskScheduler/Operational 106 task registered | 140 task updated (this log is off by default)
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

# (log key, event id, sub-condition) -> event type
EVENT_MAP: Dict[Tuple[str, int, str], str] = {
    ("security_log", 4720, ""): "account_created",
    ("security_log", 4722, ""): "account_enabled",
    ("security_log", 4726, ""): "account_deleted",
    ("security_log", 4732, "admin"): "admin_group_add",
    ("security_log", 4698, ""): "task_created",
    ("security_log", 4697, ""): "service_installed",
    ("security_log", 1102, ""): "audit_cleared",
    ("security_log", 4719, ""): "audit_policy_changed",
    ("security_log", 4624, "rdp"): "logon_remote",
    ("system_log", 7045, ""): "service_installed",
    ("system_log", 7034, ""): "service_crash",
    ("system_log", 7040, ""): "service_start_changed",
    ("system_log", 104, ""): "log_cleared",
    ("system_log", 41, ""): "unexpected_reboot",
    ("system_log", 6008, ""): "unexpected_reboot",
    ("defender_log", 5001, ""): "defender_disabled",
    ("defender_log", 5010, ""): "defender_scan_disabled",
    ("defender_log", 5012, ""): "defender_scan_disabled",
    ("defender_log", 5007, ""): "defender_config_changed",
    ("defender_log", 5004, ""): "defender_config_changed",
    ("defender_log", 5013, ""): "defender_tamper_blocked",
    ("firewall_log", 2004, ""): "firewall_rule_added",
    ("firewall_log", 2005, ""): "firewall_rule_changed",
    ("firewall_log", 2006, ""): "firewall_rule_deleted",
    ("firewall_log", 2002, ""): "firewall_settings_changed",
    ("firewall_log", 2003, ""): "firewall_settings_changed",
    ("powershell_log", 4104, "warning"): "ps_suspicious",
    ("taskscheduler_log", 106, ""): "task_created",
    ("taskscheduler_log", 140, ""): "task_created",
}

LOG_NAMES = {
    "security_log": "Security",
    "system_log": "System",
    "defender_log": "Microsoft-Windows-Windows Defender/Operational",
    "firewall_log": "Microsoft-Windows-Windows Firewall With Advanced Security/Firewall",
    "powershell_log": "Microsoft-Windows-PowerShell/Operational",
    "taskscheduler_log": "Microsoft-Windows-TaskScheduler/Operational",
}
LOG_LABEL = {
    "security_log": "Windows Security log", "system_log": "Windows System log", "defender_log": "Microsoft Defender log",
    "firewall_log": "Windows Firewall log", "powershell_log": "PowerShell log", "taskscheduler_log": "Task Scheduler log",
}
LOG_NEEDS = {
    "security_log": "Administrator rights (or membership of the 'Event Log Readers' group). Account, group, task and audit events live here.",
    "firewall_log": "Administrator rights; the firewall log is also switched off by default (wf.msc > Properties > Logging).",
    "taskscheduler_log": "This log is off by default: Task Scheduler > Enable All Tasks History. Without it new scheduled tasks are still seen by the startup scan.",
    "powershell_log": "PowerShell's operational log is on by default; only its 'suspicious script' warnings are counted, never the script.",
    "defender_log": "Readable without administrator rights.",
    "system_log": "Readable without administrator rights.",
}

# Fixed judgement. (severity, confidence, MITRE id, name). "info" types are shown on the Events page but raise no finding.
SEVERITY: Dict[str, Tuple[str, str, Optional[Tuple[str, str]]]] = {
    "account_created": ("medium", "medium", ("T1136.001", "Create Account: Local Account")),
    "account_enabled": ("low", "medium", ("T1098", "Account Manipulation")),
    "account_deleted": ("low", "medium", ("T1531", "Account Access Removal")),
    "admin_group_add": ("high", "high", ("T1098", "Account Manipulation")),
    "task_created": ("low", "low", ("T1053.005", "Scheduled Task")),
    "service_installed": ("medium", "low", ("T1543.003", "Windows Service")),
    "audit_cleared": ("high", "high", ("T1070.001", "Indicator Removal: Clear Windows Event Logs")),
    "log_cleared": ("high", "high", ("T1070.001", "Indicator Removal: Clear Windows Event Logs")),
    "audit_policy_changed": ("medium", "medium", ("T1562.002", "Impair Defenses: Disable Windows Event Logging")),
    "firewall_rule_added": ("low", "low", ("T1562.004", "Impair Defenses: Disable or Modify System Firewall")),
    "firewall_rule_changed": ("low", "low", ("T1562.004", "Impair Defenses: Disable or Modify System Firewall")),
    "firewall_rule_deleted": ("low", "low", ("T1562.004", "Impair Defenses: Disable or Modify System Firewall")),
    "firewall_settings_changed": ("medium", "medium", ("T1562.004", "Impair Defenses: Disable or Modify System Firewall")),
    "defender_disabled": ("high", "high", ("T1562.001", "Impair Defenses: Disable or Modify Tools")),
    "defender_scan_disabled": ("high", "high", ("T1562.001", "Impair Defenses: Disable or Modify Tools")),
    "defender_config_changed": ("info", "low", None),
    "defender_tamper_blocked": ("high", "medium", ("T1562.001", "Impair Defenses: Disable or Modify Tools")),
    # low/low on purpose: measured on a real developer laptop, PowerShell logged ~400 "suspicious script block" warnings in one hour and
    # 405 of 412 came from ordinary tooling (terminal integrations, installers, automation). It stays visible as evidence and can add
    # to an incident, but it never raises a medium alert or leads an incident by itself.
    "ps_suspicious": ("low", "low", ("T1059.001", "Command and Scripting Interpreter: PowerShell")),
    "logon_remote": ("medium", "medium", ("T1021.001", "Remote Services: Remote Desktop Protocol")),
    "unexpected_reboot": ("info", "low", None),
    "service_crash": ("info", "low", None),
    "service_start_changed": ("info", "low", None),
}
CRASH_LOOP_N = 5          # a service that dies this many times in one window is worth a low finding

TITLE = {
    "account_created": "A new Windows user account was created",
    "account_enabled": "A Windows user account was enabled",
    "account_deleted": "A Windows user account was deleted",
    "admin_group_add": "Someone was added to the Administrators group",
    "task_created": "A scheduled task was created or changed",
    "service_installed": "A new Windows service was installed",
    "audit_cleared": "The Windows Security log was cleared",
    "log_cleared": "A Windows event log was cleared",
    "audit_policy_changed": "The audit policy was changed",
    "firewall_rule_added": "A firewall rule was added",
    "firewall_rule_changed": "A firewall rule was changed",
    "firewall_rule_deleted": "A firewall rule was deleted",
    "firewall_settings_changed": "Windows Firewall settings were changed",
    "defender_disabled": "Microsoft Defender real-time protection was switched off",
    "defender_scan_disabled": "Microsoft Defender scanning was switched off",
    "defender_config_changed": "Microsoft Defender settings changed",
    "defender_tamper_blocked": "Defender's tamper protection blocked an attempt to change its settings",
    "ps_suspicious": "PowerShell flagged a script as suspicious",
    "logon_remote": "Someone signed in over Remote Desktop",
    "unexpected_reboot": "The laptop restarted unexpectedly",
    "service_crash": "A Windows service stopped unexpectedly",
    "service_start_changed": "A Windows service's start type was changed",
}
WHY = {
    "account_created": "Attackers create accounts to keep access. Expected if you or an installer just added one.",
    "account_enabled": "A dormant account being enabled is a common way to regain access.",
    "account_deleted": "Removing accounts can cover tracks or lock you out.",
    "admin_group_add": "Administrators can change anything. Unexpected additions are a classic privilege-escalation step.",
    "task_created": "Scheduled tasks are a common way for malware to start again after a restart. Installers and updaters also create them.",
    "service_installed": "Malware and remote-admin tools install services to run with high privileges. Drivers and software installers do too.",
    "audit_cleared": "Clearing the Security log erases the evidence of what happened. There is rarely a good reason to do it.",
    "log_cleared": "Clearing an event log erases evidence. Windows itself rarely does this.",
    "audit_policy_changed": "Changing what Windows records can hide later activity.",
    "firewall_rule_added": "A new allow rule can open the laptop to the network. Installers and games add rules routinely.",
    "firewall_rule_changed": "Changed rules can quietly open the laptop to the network.",
    "firewall_rule_deleted": "Deleting a rule can remove a protection.",
    "firewall_settings_changed": "Firewall settings changed (for example a profile switched off).",
    "defender_disabled": "Malware often switches off real-time protection before doing damage.",
    "defender_scan_disabled": "Malware often switches off scanning before doing damage.",
    "defender_config_changed": "Usually a normal setting change.",
    "defender_tamper_blocked": "Something tried to turn Defender's protections off and was stopped.",
    "ps_suspicious": "PowerShell's own heuristics marked a script block as suspicious. Developer tools, installers and automation trigger this all the time, so a count alone proves little; it matters when it comes with other signs. The script itself is never read by Habitus.",
    "logon_remote": "A Remote Desktop sign-in. Expected only if you set up Remote Desktop and used it.",
    "unexpected_reboot": "Power loss, a crash or a forced shutdown.",
    "service_crash": "A service crashing repeatedly can be a fault or an attack.",
    "service_start_changed": "A service's start type was changed.",
}

# ----------------------------------------------------------------------- collection script (PowerShell)

def script(window_s: int, is_admin: bool) -> str:
    """One PowerShell run that counts the events above and probes each log. Output: one JSON line."""
    return f"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$since = (Get-Date).AddSeconds(-{int(window_s)})
$isAdmin = {'$true' if is_admin else '$false'}
$logs = [ordered]@{{
  security_log='Security'; system_log='System'; defender_log='Microsoft-Windows-Windows Defender/Operational';
  firewall_log='Microsoft-Windows-Windows Firewall With Advanced Security/Firewall';
  powershell_log='Microsoft-Windows-PowerShell/Operational'; taskscheduler_log='Microsoft-Windows-TaskScheduler/Operational' }}
$ids = @{{
  security_log=@(4720,4722,4726,4732,4698,4697,1102,4719,4624); system_log=@(7045,7034,7040,104,41,6008);
  defender_log=@(5001,5004,5007,5010,5012,5013); firewall_log=@(2002,2003,2004,2005,2006);
  powershell_log=@(4104); taskscheduler_log=@(106,140) }}
$o = [ordered]@{{ events=@(); sources=@() }}
foreach ($k in $logs.Keys) {{
  $name = $logs[$k]; $status = 'available'
  $li = Get-WinEvent -ListLog $name -ErrorAction SilentlyContinue
  if ($li -and -not $li.IsEnabled) {{ $status = 'disabled' }}
  else {{
    try {{ $null = Get-WinEvent -LogName $name -MaxEvents 1 -ErrorAction Stop }}
    catch {{
      if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') {{ $status = 'available' }}
      elseif ($_.Exception -is [System.UnauthorizedAccessException] -or $_.Exception.Message -match 'unauthorized|denied|privilege') {{ $status = 'needs_admin' }}
      else {{ $status = 'unavailable' }}
    }}
  }}
  $o.sources += @{{ id=$k; status=$status }}
  if ($status -ne 'available') {{ continue }}
  $f = @{{ LogName=$name; Id=$ids[$k]; StartTime=$since }}
  if ($k -eq 'powershell_log') {{ $f.Level = 3 }}
  try {{ $ev = Get-WinEvent -FilterHashtable $f -MaxEvents 500 -ErrorAction Stop }} catch {{ continue }}
  foreach ($grp in ($ev | Group-Object Id)) {{
    $items = @($grp.Group); $id = [int]$grp.Name; $sub = ''
    if ($k -eq 'security_log' -and $id -eq 4732) {{ $items = @($items | Where-Object {{ $_.Properties.Count -gt 4 -and [string]$_.Properties[4].Value -eq 'S-1-5-32-544' }}); $sub = 'admin' }}
    if ($k -eq 'security_log' -and $id -eq 4624) {{ $items = @($items | Where-Object {{ $_.Properties.Count -gt 8 -and [string]$_.Properties[8].Value -eq '10' }}); $sub = 'rdp' }}
    if ($k -eq 'powershell_log') {{ $sub = 'warning' }}
    if ($items.Count -eq 0) {{ continue }}
    $newest = ($items | Sort-Object TimeCreated -Descending | Select-Object -First 1).TimeCreated
    $o.events += @{{ log=$k; id=$id; sub=$sub; n=$items.Count; age=[int]((Get-Date) - $newest).TotalMinutes }}
  }}
}}
$o | ConvertTo-Json -Depth 5 -Compress
"""


def parse(raw: Any) -> Tuple[Optional[List[Dict[str, Any]]], Optional[List[Dict[str, str]]]]:
    """
    raw: the decoded JSON from script(). Returns (events, sources): events as [{type, n, age_min}] merged by type,
    sources as [{id, status}]. Either is None when the script returned nothing usable (nothing was learned this time).
    """
    if not isinstance(raw, dict):
        return None, None
    srcs = []
    for s in _lst(raw.get("sources")):
        if s.get("id") in LOG_NAMES and s.get("status") in ("available", "needs_admin", "disabled", "unavailable"):
            srcs.append({"id": s["id"], "status": s["status"]})
    merged: Dict[str, Dict[str, int]] = {}
    for e in _lst(raw.get("events")):
        try:
            typ = EVENT_MAP.get((str(e["log"]), int(e["id"]), str(e.get("sub") or "")))
            n, age = int(e["n"]), max(0, int(e.get("age", 0)))
        except (KeyError, TypeError, ValueError):
            continue
        if typ is None or n < 1:
            continue
        cur = merged.setdefault(typ, {"n": 0, "age_min": age})
        cur["n"] += n
        cur["age_min"] = min(cur["age_min"], age)
    events = [{"type": t, "n": min(v["n"], 1_000_000), "age_min": min(v["age_min"], 43200)} for t, v in sorted(merged.items())]
    return events, srcs


def _lst(x: Any) -> List[Dict[str, Any]]:
    if x is None:
        return []
    return [i for i in (x if isinstance(x, list) else [x]) if isinstance(i, dict)]


# ----------------------------------------------------------------------- judgement (server side)

def judge(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Findings for the event types that deserve one. {rule, key, severity, confidence, data}."""
    out = []
    for e in events:
        sev, conf, _m = SEVERITY.get(e["type"], ("info", "low", None))
        if e["type"] == "service_crash" and e["n"] >= CRASH_LOOP_N:
            sev = "low"
        if sev == "info":
            continue
        out.append({"rule": "win_event", "key": e["type"], "severity": sev, "confidence": conf,
                    "data": {"type": e["type"], "n": e["n"], "age_min": e["age_min"]}})
    return out


def describe(data: Dict[str, Any]) -> Dict[str, Any]:
    typ = data.get("type", "")
    n = int(data.get("n", 1))
    title = TITLE.get(typ, typ.replace("_", " "))
    m = SEVERITY.get(typ, (None, None, None))[2]
    summary = WHY.get(typ, "")
    if n > 1:
        summary = f"{n} times in the last check. {summary}"
    steps = ["If you did this, or installed or updated software just now, this is expected: acknowledge it.",
             "If you did not, open Event Viewer > Windows Logs and look at the entries around that time, then run a full Defender scan."]
    if typ in ("admin_group_add", "account_created", "account_enabled"):
        steps.insert(1, "Settings > Accounts, or `net localgroup administrators` in a terminal, shows who has access. Remove any account you do not recognise.")
    if typ in ("audit_cleared", "log_cleared"):
        steps.insert(0, "Treat this as a possible intrusion: someone with administrator rights erased evidence. Disconnect from the network and check the other signs on the Security page.")
    if typ in ("defender_disabled", "defender_scan_disabled", "defender_tamper_blocked"):
        steps.insert(1, "Windows Security > Virus & threat protection: turn protection back on and run a full scan.")
    return {"title": title, "summary": summary, "steps": steps,
            "evidence": [{"label": "Times", "value": str(n)}, {"label": "Most recent (min ago)", "value": str(data.get("age_min", 0))}],
            "mitre": ({"id": m[0], "name": m[1], "url": "https://attack.mitre.org/techniques/" + m[0].replace(".", "/") + "/"} if m else None)}


def source_report(sources: List[Dict[str, str]]) -> List[Dict[str, str]]:
    """The 'which event sources can I see' diagnostic, in plain words, including sources never reported."""
    have = {s["id"]: s["status"] for s in sources}
    out = []
    for sid in LOG_NAMES:
        st = have.get(sid, "not_reported")
        out.append({"id": sid, "label": LOG_LABEL[sid], "status": st, "log": LOG_NAMES[sid], "needs": LOG_NEEDS[sid],
                    "detail": {"available": "Readable. Events from this log are being counted.",
                               "needs_admin": "Cannot be read with the agent's current rights. Nothing from this log is monitored.",
                               "disabled": "The log is switched off in Windows, so there is nothing to read.",
                               "unavailable": "The log does not exist or could not be opened on this Windows version.",
                               "not_reported": "The agent has not reported on this log yet."}[st]})
    return out
