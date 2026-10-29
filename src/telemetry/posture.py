"""
src/telemetry/posture.py: Windows security posture ("is this laptop configured safely?"). Pure judgement plus the PowerShell
that reads the facts.

Every check has one of five statuses and says WHY:
  healthy      measured, and fine
  warning      measured, works but weaker than it should be
  failed       measured, and the protection is missing or broken
  unknown      not measured this time (needs administrator rights, command failed, another product is in charge).
               An unreadable setting is NEVER shown as healthy.
  unsupported  this check does not exist on this system (not Windows, no UEFI Secure Boot...)

Each row carries: evidence (the value seen), observed_at, why it matters, what permission reading it needs, and a fix.
Only plain facts leave the laptop: booleans, small numbers and enum words. See security_models.Posture2In.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

STATUSES = ("healthy", "warning", "failed", "unknown", "unsupported")
ADMIN_ONLY = {"bitlocker", "tpm", "backup"}      # Windows only lets administrators read these

# id -> (label, group, why it matters, how to fix)
INFO: Dict[str, Tuple[str, str, str, str]] = {
    "defender_realtime": ("Defender real-time protection", "Malware protection",
                          "Without it, files are not checked as they are opened.",
                          "Windows Security > Virus & threat protection > Manage settings > Real-time protection: On."),
    "defender_signatures": ("Virus definitions up to date", "Malware protection",
                            "Old definitions miss recent threats.", "Windows Security > Virus & threat protection > Protection updates > Check for updates."),
    "defender_tamper": ("Defender tamper protection", "Malware protection",
                        "Stops malware (and scripts) switching Defender off.", "Windows Security > Virus & threat protection > Manage settings > Tamper Protection: On."),
    "defender_cfa": ("Controlled folder access (ransomware protection)", "Ransomware",
                     "Blocks untrusted programs from changing files in your Documents, Pictures and Desktop folders.",
                     "Windows Security > Virus & threat protection > Ransomware protection > Controlled folder access: On."),
    "firewall_domain": ("Firewall: domain networks", "Network", "Filters incoming connections on work networks.", "Windows Security > Firewall & network protection."),
    "firewall_private": ("Firewall: private networks", "Network", "Filters incoming connections on home networks.", "Windows Security > Firewall & network protection."),
    "firewall_public": ("Firewall: public networks", "Network", "Public Wi-Fi is where other devices can reach you most easily.", "Windows Security > Firewall & network protection > Public network > On."),
    "rdp": ("Remote Desktop", "Remote access", "Anyone with your password could sign in over the network.", "Settings > System > Remote Desktop: Off, unless you set it up on purpose."),
    "rdp_nla": ("Remote Desktop requires Network Level Authentication", "Remote access",
                "Without NLA, the sign-in screen is exposed to anyone who can reach the port.", "Settings > System > Remote Desktop > Require devices to use Network Level Authentication."),
    "remote_services": ("Other remote-access services", "Remote access",
                        "WinRM, SSH, Remote Registry and similar services let someone control the laptop remotely.", "Services (services.msc): stop and disable the ones you do not use."),
    "windows_updates": ("Windows updates", "Patching", "Unpatched Windows is how most known attacks get in.", "Settings > Windows Update > Check for updates, then restart."),
    "bitlocker": ("Disk encryption (BitLocker)", "Data protection", "If the laptop is lost or stolen, an unencrypted disk can be read by anyone.",
                  "Settings > Privacy & security > Device encryption (or BitLocker). Back up the recovery key first."),
    "secure_boot": ("Secure Boot", "Boot integrity", "Blocks bootkits that load before Windows.", "Enable Secure Boot in the UEFI/BIOS setup."),
    "tpm": ("TPM (security chip)", "Boot integrity", "Stores encryption keys safely and is required by Windows 11.", "Enable the TPM / fTPM / PTT in the UEFI/BIOS setup."),
    "uac": ("User Account Control", "Account protection", "UAC stops programs getting administrator rights silently.", "Control Panel > User Accounts > Change User Account Control settings."),
    "smartscreen": ("SmartScreen", "Malware protection", "Warns before running unknown or reputation-poor downloads.", "Windows Security > App & browser control > Reputation-based protection."),
    "local_admins": ("Local administrator accounts", "Account protection", "Every extra administrator is another account that can take over the laptop.", "Settings > Accounts: make daily-use accounts standard users."),
    "backup": ("A way to recover files", "Recovery", "Ransomware deletes shadow copies first. Without a backup or restore point there is nothing to roll back to.",
               "Turn on File History or OneDrive backup, and keep one copy offline."),
    "agent_permissions": ("Monitoring rights", "Monitoring", "The sampler can only report what the Windows account it runs under can read.",
                          "Optional: run the sampler from an elevated terminal to read BitLocker, TPM, shadow copies and the Security log."),
}
# (status at which a finding is raised) -> severity. Defender/firewall/RDP findings already exist as their own rules (security.py).
FINDING = {
    "defender_tamper": {"warning": "low"},
    "bitlocker": {"failed": "medium", "warning": "low"},
    "secure_boot": {"failed": "medium"},
    "tpm": {"warning": "low"},
    "uac": {"failed": "high"},
    "smartscreen": {"warning": "low"},
    "windows_updates": {"warning": "low", "failed": "medium"},
    "rdp_nla": {"failed": "medium"},
    "remote_services": {"warning": "low"},
    "backup": {"warning": "low"},
    "local_admins": {"warning": "low"},
}

UPDATE_WARN_DAYS, UPDATE_FAIL_DAYS = 45, 90
ADMINS_WARN = 3
MAX_RESTORE_AGE_DAYS = 45


def _row(cid: str, status: str, evidence: str, needs: Optional[str] = None, observed_at: Optional[str] = None) -> Dict[str, Any]:
    label, group, why, fix = INFO[cid]
    return {"id": cid, "label": label, "group": group, "status": status, "evidence": evidence, "why": why,
            "remediation": fix if status in ("warning", "failed", "unknown") else "", "needs": needs, "observed_at": observed_at}


def assess(snap: Optional[Dict[str, Any]], observed_at: Optional[str] = None) -> List[Dict[str, Any]]:
    """The full posture table for the newest snapshot. [] when there is no snapshot yet."""
    if not snap:
        return []
    agent = snap.get("agent") or {}
    p = snap.get("posture") or {}
    p2 = snap.get("posture2") or {}
    cov = snap.get("coverage") or {}
    is_admin = agent.get("is_admin")
    platform = agent.get("platform", "win32")
    rows: List[Dict[str, Any]] = []

    def unread(cid: str, reason: str = "") -> Dict[str, Any]:
        if platform != "win32":
            return _row(cid, "unsupported", "This check is Windows-only.", None, observed_at)
        if cid in ADMIN_ONLY and is_admin is not True:
            return _row(cid, "unknown", "Not read: Windows only lets administrators read this.", "administrator", observed_at)
        return _row(cid, "unknown", reason or "Could not be read on this check.", None, observed_at)

    def add(cid: str, status: str, evidence: str) -> None:
        rows.append(_row(cid, status, evidence, None, observed_at))

    # --- Defender
    rt = p.get("defender_realtime")
    if rt is None:
        rows.append(unread("defender_realtime", "Could not be read. Another antivirus may be managing protection."))
    else:
        add("defender_realtime", "healthy" if rt else "failed", "On." if rt else "Off. Files are not being checked as they open.")
    age = p.get("defender_sig_age_days")
    if age is None:
        rows.append(unread("defender_signatures"))
    else:
        add("defender_signatures", "failed" if age >= 14 else "warning" if age >= 7 else "healthy",
            "Updated today." if age < 1 else f"Updated {age} day{'s' if age != 1 else ''} ago.")
    tp = p2.get("defender_tamper")
    rows.append(unread("defender_tamper") if tp is None else
                _row("defender_tamper", "healthy" if tp else "warning", "On." if tp else "Off.", None, observed_at))
    cfa = p2.get("defender_cfa")
    rows.append(unread("defender_cfa") if cfa is None else
                _row("defender_cfa", "healthy" if cfa else "warning", "On." if cfa else "Off. (Optional protection; not on by default.)", None, observed_at))
    ss = p2.get("smartscreen")
    rows.append(unread("smartscreen") if ss is None else
                _row("smartscreen", "warning" if ss == "off" else "healthy", {"on": "On (blocks).", "warn": "On (warns).", "off": "Off."}[ss], None, observed_at))

    # --- Firewall per profile
    fw = p.get("firewall") or {}
    for prof in ("domain", "private", "public"):
        v = fw.get(prof)
        cid = "firewall_" + prof
        rows.append(unread(cid) if v is None else _row(cid, "healthy" if v else "failed", "On." if v else "Off.", None, observed_at))

    # --- Remote access
    rdp = p.get("rdp_enabled")
    rows.append(unread("rdp") if rdp is None else _row("rdp", "warning" if rdp else "healthy", "On." if rdp else "Off.", None, observed_at))
    nla = p2.get("rdp_nla")
    if rdp is False:
        rows.append(_row("rdp_nla", "healthy", "Not applicable: Remote Desktop is off.", None, observed_at))
    elif nla is None:
        rows.append(unread("rdp_nla"))
    else:
        add("rdp_nla", "healthy" if nla else "failed", "Required." if nla else "Not required.")
    rs = p2.get("remote_services")
    if "posture2" not in cov or not cov.get("posture2"):
        rows.append(unread("remote_services"))
    else:
        rs = [x for x in (rs or []) if not (x == "TermService" and rdp is False)]
        add("remote_services", "warning" if rs else "healthy", ("Running: " + ", ".join(rs) + ".") if rs else "None of WinRM, SSH, Remote Registry, Telnet or SNMP is running.")

    # --- Patching
    up = p2.get("updates") or {}
    hf = up.get("last_hotfix_age_days")
    reboot = up.get("reboot_pending")
    if hf is None and reboot is None:
        rows.append(unread("windows_updates"))
    else:
        st, parts = "healthy", []
        if hf is not None:
            parts.append(f"Last update installed {hf} day{'s' if hf != 1 else ''} ago.")
            st = "failed" if hf > UPDATE_FAIL_DAYS else "warning" if hf > UPDATE_WARN_DAYS else "healthy"
        else:
            parts.append("Last install date could not be read.")
        if reboot:
            parts.append("A restart is waiting to finish an update.")
            st = "warning" if st == "healthy" else st
        if up.get("pending_count"):
            parts.append(f"{up['pending_count']} update(s) waiting.")
            st = "warning" if st == "healthy" else st
        add("windows_updates", st, " ".join(parts))

    # --- Data and boot protection
    bl = p2.get("bitlocker")
    rows.append(unread("bitlocker") if bl is None else
                _row("bitlocker", {"on": "healthy", "suspended": "warning", "off": "failed"}[bl],
                     {"on": "System drive encrypted.", "suspended": "Protection is suspended (the disk is readable without the key).", "off": "System drive is not encrypted."}[bl],
                     None, observed_at))
    if p2.get("secure_boot_supported") is False:
        rows.append(_row("secure_boot", "unsupported", "This computer boots in legacy BIOS mode, which has no Secure Boot.", None, observed_at))
    elif p2.get("secure_boot") is None:
        rows.append(unread("secure_boot"))
    else:
        add("secure_boot", "healthy" if p2["secure_boot"] else "failed", "On." if p2["secure_boot"] else "Off.")
    if p2.get("tpm_present") is None:
        rows.append(unread("tpm"))
    elif not p2["tpm_present"]:
        add("tpm", "warning", "No TPM found.")
    else:
        ready = p2.get("tpm_ready")
        add("tpm", "healthy" if ready in (True, None) else "warning", "Present and ready." if ready else "Present." if ready is None else "Present but not ready.")
    uac = p2.get("uac_enabled")
    rows.append(unread("uac") if uac is None else _row("uac", "healthy" if uac else "failed", "On." if uac else "Off. Programs can get administrator rights without asking.", None, observed_at))

    # --- Accounts
    ac = snap.get("accounts")
    if not ac:
        rows.append(unread("local_admins"))
    else:
        n = ac.get("admins_n", 0)
        add("local_admins", "warning" if n > ADMINS_WARN else "healthy", f"{n} account(s) in the local Administrators group.")

    # --- Recovery
    sc, rp = p2.get("shadow_copies"), p2.get("restore_point_age_days")
    if sc is None and rp is None:
        rows.append(unread("backup"))
    else:
        has = bool(sc) or (rp is not None and rp <= MAX_RESTORE_AGE_DAYS)
        ev = []
        if sc is not None:
            ev.append(f"{sc} shadow cop{'y' if sc == 1 else 'ies'}.")
        if rp is not None:
            ev.append(f"Newest restore point is {rp} day{'s' if rp != 1 else ''} old.")
        add("backup", "healthy" if has else "warning", " ".join(ev) + ("" if has else " No recent recovery point found. (Cloud or external backups are not visible here.)"))

    # --- Our own reach
    if platform != "win32":
        rows.append(_row("agent_permissions", "unsupported", f"Running on {platform}; most Windows checks do not apply.", None, observed_at))
    else:
        blind = [r["label"] for r in rows if r["status"] == "unknown"]
        if is_admin is True:
            add("agent_permissions", "healthy", "Running with administrator rights: all checks can be read.")
        elif is_admin is False:
            add("agent_permissions", "warning" if blind else "healthy",
                (f"Running as a standard user. {len(blind)} check(s) could not be read: " + ", ".join(blind[:6]) + ("..." if len(blind) > 6 else "") + ".") if blind
                else "Running as a standard user; everything could still be read.")
        else:
            add("agent_permissions", "warning", "The sampler did not report whether it has administrator rights.")
    return rows


def measured(cid: str, snap: Dict[str, Any]) -> bool:
    """True when the newest snapshot actually read this check (so a clear result can close its finding)."""
    r = next((x for x in assess(snap) if x["id"] == cid), None)
    return r is not None and r["status"] in ("healthy", "warning", "failed")


def findings(snap: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out = []
    for r in assess(snap):
        sev = FINDING.get(r["id"], {}).get(r["status"])
        if sev:
            out.append({"rule": "posture_fail", "key": r["id"], "severity": sev, "confidence": "high",
                        "data": {"id": r["id"], "status": r["status"], "evidence": r["evidence"]}})
    return out


def describe(data: Dict[str, Any]) -> Dict[str, Any]:
    cid = data.get("id", "")
    label, group, why, fix = INFO.get(cid, (cid, "", "", ""))
    status = data.get("status", "failed")
    title = f"{label}: {'not in place' if status == 'failed' else 'could be stronger'}"
    return {"title": title, "summary": f"{why} {data.get('evidence', '')}".strip(), "steps": [fix] if fix else [],
            "evidence": [{"label": "Status", "value": status}, {"label": "Seen", "value": str(data.get("evidence", ""))}], "mitre": None}


# ----------------------------------------------------------------------- collection (PowerShell, one run, JSON out)

def script(is_admin: bool) -> str:
    """Reads the facts for Posture2In. Registry and CIM reads need no rights; the admin-only ones run only when elevated."""
    admin = "$true" if is_admin else "$false"
    return r"""
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$isAdmin = """ + admin + r"""
$o = [ordered]@{}
$os = Get-CimInstance Win32_OperatingSystem
if ($os) { $o.os_caption = [string]$os.Caption; $o.os_build = [string]$os.BuildNumber }
$sb = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\SecureBoot\State'
if ($sb -and $sb.UEFISecureBootEnabled -ne $null) { $o.secure_boot = ([int]$sb.UEFISecureBootEnabled -eq 1); $o.secure_boot_supported = $true }
else { $o.secure_boot_supported = $false }
$lua = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
if ($lua -and $lua.EnableLUA -ne $null) { $o.uac_enabled = ([int]$lua.EnableLUA -eq 1) }
$ss = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer'
$sp = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System'
# A policy wins; then the Windows Security setting; with neither set, Windows 10/11 ships with it on (warns).
if ($sp -and $sp.EnableSmartScreen -ne $null) { $o.smartscreen = $(if ([int]$sp.EnableSmartScreen -eq 0) { 'off' } elseif ($sp.ShellSmartScreenLevel -eq 'Block') { 'on' } else { 'warn' }) }
elseif ($ss -and $ss.SmartScreenEnabled) { $v = [string]$ss.SmartScreenEnabled; $o.smartscreen = $(if ($v -eq 'Off') { 'off' } elseif ($v -eq 'Warn') { 'warn' } else { 'on' }) }
elseif ($os -and [int]$os.BuildNumber -ge 10240) { $o.smartscreen = 'warn' }
$nla = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
if ($nla -and $nla.UserAuthentication -ne $null) { $o.rdp_nla = ([int]$nla.UserAuthentication -eq 1) }
$o.remote_services = @(Get-Service -Name WinRM,sshd,TermService,RemoteRegistry,tlntsvr,SNMP -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' } | ForEach-Object { [string]$_.Name })
try { $m = Get-MpComputerStatus -ErrorAction Stop; if ($m.IsTamperProtected -ne $null) { $o.defender_tamper = [bool]$m.IsTamperProtected } } catch {}
try { $mp = Get-MpPreference -ErrorAction Stop; if ($mp.EnableControlledFolderAccess -ne $null) { $o.defender_cfa = ([int]$mp.EnableControlledFolderAccess -eq 1) } } catch {}
$up = [ordered]@{}
$ages = @()
try { $h = Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1; if ($h) { $ages += [int]((Get-Date) - $h.InstalledOn).TotalDays } } catch {}
$wu = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install'
if ($wu -and $wu.LastSuccessTime) { try { $ages += [int]((Get-Date) - [datetime]$wu.LastSuccessTime).TotalDays } catch {} }
if ($ages.Count -gt 0) { $up.last_hotfix_age_days = [int](($ages | Measure-Object -Minimum).Minimum) }
$up.reboot_pending = [bool]((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'))
$o.updates = $up
if ($isAdmin) {
  try { $t = Get-Tpm -ErrorAction Stop; $o.tpm_present = [bool]$t.TpmPresent; $o.tpm_ready = [bool]$t.TpmReady } catch {}
  try { $b = Get-BitLockerVolume -MountPoint $env:SystemDrive -ErrorAction Stop; if ($b) { $o.bitlocker = $(if ($b.ProtectionStatus -eq 'On' -or [int]$b.ProtectionStatus -eq 1) { 'on' } elseif ($b.VolumeStatus -eq 'FullyEncrypted' -and $b.ProtectionStatus -ne 'On') { 'suspended' } else { 'off' }) } } catch {}
  try { $o.shadow_copies = @(Get-CimInstance Win32_ShadowCopy -ErrorAction Stop).Count } catch {}
  try { $r = Get-ComputerRestorePoint -ErrorAction Stop | Sort-Object CreationTime -Descending | Select-Object -First 1; if ($r) { $o.restore_point_age_days = [int]((Get-Date) - [Management.ManagementDateTimeConverter]::ToDateTime($r.CreationTime)).TotalDays } else { $o.restore_point_age_days = $null } } catch {}
}
$o | ConvertTo-Json -Depth 4 -Compress
"""


def parse(raw: Any) -> Optional[Dict[str, Any]]:
    """Decoded JSON from script() -> a dict that validates as Posture2In, or None when nothing usable came back."""
    if not isinstance(raw, dict) or not raw:
        return None
    out: Dict[str, Any] = {}
    for k in ("secure_boot", "secure_boot_supported", "tpm_present", "tpm_ready", "uac_enabled", "rdp_nla", "defender_tamper", "defender_cfa"):
        if isinstance(raw.get(k), bool):
            out[k] = raw[k]
    for k in ("os_caption",):
        v = raw.get(k)
        if isinstance(v, str):
            import re
            v = re.sub(r"[^\w .()+\-/]", "", v).strip()[:80]
            if v:
                out[k] = v
    b = raw.get("os_build")
    if isinstance(b, str) and b.replace(".", "").isdigit():
        out["os_build"] = b[:32]
    if raw.get("smartscreen") in ("on", "warn", "off"):
        out["smartscreen"] = raw["smartscreen"]
    if raw.get("bitlocker") in ("on", "off", "suspended"):
        out["bitlocker"] = raw["bitlocker"]
    rs = raw.get("remote_services")
    rs = [rs] if isinstance(rs, str) else rs
    if isinstance(rs, list):
        out["remote_services"] = [x for x in rs if x in ("WinRM", "sshd", "TermService", "RemoteRegistry", "tlntsvr", "SNMP")][:8]
    for k in ("shadow_copies", "restore_point_age_days"):
        if isinstance(raw.get(k), int) and not isinstance(raw.get(k), bool) and raw[k] >= 0:
            out[k] = min(raw[k], 100_000)
    up = raw.get("updates")
    if isinstance(up, dict):
        u: Dict[str, Any] = {}
        if isinstance(up.get("last_hotfix_age_days"), int) and up["last_hotfix_age_days"] >= 0:
            u["last_hotfix_age_days"] = min(up["last_hotfix_age_days"], 36500)
        if isinstance(up.get("reboot_pending"), bool):
            u["reboot_pending"] = up["reboot_pending"]
        out["updates"] = u
    return out or None
