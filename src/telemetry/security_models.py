"""
src/telemetry/security_models.py: the strict wire format of the security snapshot (what the laptop may send).

Every field is typed, bounded and pattern-checked, and unknown fields are rejected, not ignored: a sender cannot smuggle
a window title, URL, command line, file name or path through any of these. Values that look like free text are limited
to a program's own name, a Defender threat name, or a file extension. The server still judges everything itself: no field
here carries a severity, a verdict or a "this is bad" flag.

Version history lives in security.NOTICE_VERSION (the privacy notice the person agreed to).
"""

from __future__ import annotations

import ipaddress
from typing import List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from telemetry import security

Loc = Literal["system", "program_files", "user_profile", "dev_root", "temp", "downloads", "other", "unknown"]
Sig = Literal["signed", "microsoft", "unsigned", "invalid", "unknown"]
Name = Field(pattern=security.NAME_RE)
ISO_Z = r"^20\d\d-\d\d-\d\dT\d\d:\d\d:\d\dZ$"
HEX16 = r"^[0-9a-f]{16}$"
HEX8 = r"^[0-9a-f]{8}$"

EVENT_TYPES = (
    "account_created", "account_enabled", "account_deleted", "admin_group_add", "task_created", "service_installed",
    "audit_cleared", "log_cleared", "audit_policy_changed", "firewall_rule_added", "firewall_rule_changed",
    "firewall_rule_deleted", "firewall_settings_changed", "defender_disabled", "defender_scan_disabled",
    "defender_config_changed", "defender_tamper_blocked", "ps_suspicious", "logon_remote", "unexpected_reboot",
    "service_crash", "service_start_changed",
)
EVENT_SOURCES = ("security_log", "system_log", "defender_log", "firewall_log", "powershell_log", "taskscheduler_log")


class Strict(BaseModel):
    """Anything not listed (window titles, URLs, command lines, paths...) is rejected, not ignored."""
    model_config = ConfigDict(extra="forbid")


class ExtCountIn(Strict):
    ext: str = Field(pattern=r"^[a-z0-9_]{1,12}$")
    n: int = Field(ge=1, le=1_000_000)


class WriterIn(Strict):
    proc: str = Name
    mb: float = Field(ge=0, le=10_000_000)
    loc: Loc = "unknown"
    sig: Sig = "unknown"


class FileWindowIn(Strict):
    """Counts for one ~10 s window. No file names, no paths."""
    start: str = Field(pattern=ISO_Z)
    secs: float = Field(ge=1, le=60)
    created: int = Field(ge=0, le=1_000_000)
    modified: int = Field(ge=0, le=1_000_000)
    deleted: int = Field(ge=0, le=1_000_000)
    renamed: int = Field(ge=0, le=1_000_000)
    dirs: int = Field(ge=0, le=1_000_000)
    exts: List[ExtCountIn] = Field(default=[], max_length=8)
    double_ext: int = Field(default=0, ge=0, le=1_000_000)
    note_like: int = Field(default=0, ge=0, le=1_000_000)
    exec_changed: int = Field(default=0, ge=0, le=1_000_000)
    backup_touch: int = Field(default=0, ge=0, le=1_000_000)
    dropped: int = Field(default=0, ge=0, le=1_000_000_000)
    overflow: bool = False
    writers: List[WriterIn] = Field(default=[], max_length=3)


class UpdatesIn(Strict):
    last_hotfix_age_days: Optional[int] = Field(default=None, ge=0, le=36500)
    pending_count: Optional[int] = Field(default=None, ge=0, le=10_000)
    reboot_pending: Optional[bool] = None


class Posture2In(Strict):
    os_caption: Optional[str] = Field(default=None, pattern=r"^[\w .()+\-/]{1,80}$")
    os_build: Optional[str] = Field(default=None, pattern=r"^[0-9.]{1,32}$")
    secure_boot: Optional[bool] = None
    secure_boot_supported: Optional[bool] = None
    tpm_present: Optional[bool] = None
    tpm_ready: Optional[bool] = None
    bitlocker: Optional[Literal["on", "off", "suspended"]] = None
    uac_enabled: Optional[bool] = None
    smartscreen: Optional[Literal["on", "warn", "off"]] = None
    rdp_nla: Optional[bool] = None
    remote_services: List[Literal["WinRM", "sshd", "TermService", "RemoteRegistry", "tlntsvr", "SNMP"]] = Field(default=[], max_length=8)
    defender_tamper: Optional[bool] = None
    defender_cfa: Optional[bool] = None
    shadow_copies: Optional[int] = Field(default=None, ge=0, le=100_000)
    restore_point_age_days: Optional[int] = Field(default=None, ge=0, le=36500)
    updates: UpdatesIn = UpdatesIn()


class EventAggIn(Strict):
    type: Literal[EVENT_TYPES]  # type: ignore[valid-type]
    n: int = Field(ge=1, le=1_000_000)
    age_min: int = Field(ge=0, le=60 * 24 * 30)


class EventSrcIn(Strict):
    id: Literal[EVENT_SOURCES]  # type: ignore[valid-type]
    status: Literal["available", "needs_admin", "disabled", "unavailable"]


def _ip(v: str, public: bool = False, private: bool = False) -> str:
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        raise ValueError("not an IP address")
    if public and not ip.is_global:
        raise ValueError("not a public address")
    if private and not (ip.is_private or ip.is_link_local):
        raise ValueError("not a private address")
    return str(ip)


class ConnSummaryIn(Strict):
    established: int = Field(ge=0, le=1_000_000)
    outbound_public: int = Field(ge=0, le=1_000_000)
    outbound_private: int = Field(ge=0, le=1_000_000)
    distinct_public_hosts: int = Field(ge=0, le=1_000_000)
    listening_exposed: int = Field(ge=0, le=100_000)


class ProcConnIn(Strict):
    proc: str = Name
    n: int = Field(ge=1, le=1_000_000)
    hosts: int = Field(ge=0, le=1_000_000)


class OutboundIn(Strict):
    """Only for programs that merit a look (unsigned, invalid or running from Temp/Downloads), never for browsers or signed apps."""
    proc: str = Name
    dest: str
    port: int = Field(ge=1, le=65535)
    n: int = Field(default=1, ge=1, le=100_000)
    loc: Loc = "unknown"
    sig: Sig = "unknown"

    @field_validator("dest")
    @classmethod
    def _public(cls, v: str) -> str:
        return _ip(v, public=True)


class NetIn(Strict):
    gateway_ip: Optional[str] = None
    gateway_mac: Optional[str] = Field(default=None, pattern=HEX16)    # first 16 hex of SHA-256 of the MAC: change detection only
    dns: List[str] = Field(default=[], max_length=6)
    proxy: Optional[Literal["none", "local", "private", "public", "auto_config"]] = None
    vpn: Optional[bool] = None
    wifi: Optional[bool] = None
    conn: Optional[ConnSummaryIn] = None
    top: List[ProcConnIn] = Field(default=[], max_length=5)
    outbound: List[OutboundIn] = Field(default=[], max_length=30)

    @field_validator("gateway_ip")
    @classmethod
    def _gw(cls, v: Optional[str]) -> Optional[str]:
        return None if v is None else _ip(v, private=True)

    @field_validator("dns")
    @classmethod
    def _dns(cls, v: List[str]) -> List[str]:
        return [_ip(x) for x in v]


class UsbDeviceIn(Strict):
    id: str = Field(pattern=HEX8)
    kind: Literal["storage", "other"]


class UsbIn(Strict):
    devices: List[UsbDeviceIn] = Field(default=[], max_length=20)


class AccountsIn(Strict):
    admins_n: int = Field(ge=0, le=1000)
    admins_fp: str = Field(pattern=HEX16)


class AgentIn(Strict):
    version: str = Field(pattern=r"^[\w.\-]{1,32}$")
    platform: Literal["win32", "linux", "darwin"]
    is_admin: Optional[bool] = None
    sampler_errors: int = Field(default=0, ge=0, le=1_000_000)
    files_mode: Optional[Literal["events", "polling", "off"]] = None
    files_unsent: int = Field(default=0, ge=0, le=1_000_000)
    files_dropped: int = Field(default=0, ge=0, le=1_000_000)
    uptime_s: int = Field(default=0, ge=0, le=10**9)
