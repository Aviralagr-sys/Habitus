"""
src/telemetry/security_collect_ext.py: the laptop-side collectors added with notice v2, composed by security_sampler.SecurityCollector.

  files     folder watcher (file_watcher.py): counts per 10 s, started only after consent, stopped when it is withdrawn
  events    Windows event-log counts and which logs could be read (winevents.py), every 2 min
  posture2  security settings (posture.py), every 10 min
  net       gateway / DNS / proxy (netwatch.py), every minute
  usb       fingerprints of connected USB devices, every 5 min
  accounts  size + fingerprint of the local Administrators group, every 5 min

Each collector either returns data or marks its coverage flag false: "could not read" is always visible to the server and never
looks like "nothing wrong". PowerShell runs through the sampler's runner (script passed encoded, nothing written to disk).
"""

from __future__ import annotations

import hashlib
import json
import logging
import sys
import time
from typing import Any, Callable, Dict, List, Optional

from telemetry import netwatch, posture, winevents

logger = logging.getLogger(__name__)

EVENT_S = 120.0
POSTURE_S = 600.0
NET_S = 60.0
INVENTORY_S = 300.0
EVENT_OVERLAP_S = 30
EVENT_MAX_WINDOW_S = 900
URGENT_CHANGES = 150          # a window with this many file changes is posted without waiting for the 30 s cycle
AGENT_VERSION = "1.0"

_USB_PS = r"""
$ErrorActionPreference = 'SilentlyContinue'
$o = @()
foreach ($d in @(Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue | Where-Object { $_.InstanceId -like 'USBSTOR\*' -or ($_.InstanceId -like 'USB\VID_*' -and $_.Class -eq 'HIDClass') })) {
  $o += @{ id = [string]$d.InstanceId; kind = $(if ($d.InstanceId -like 'USBSTOR\*') { 'storage' } else { 'other' }) }
}
@{ devices = $o } | ConvertTo-Json -Depth 3 -Compress
"""
_ADMINS_PS = r"""
$ErrorActionPreference = 'Stop'
try { $m = @(Get-LocalGroupMember -SID 'S-1-5-32-544'); @{ sids = @($m | ForEach-Object { [string]$_.SID.Value }) } | ConvertTo-Json -Compress } catch { '{}' }
"""


def is_admin() -> Optional[bool]:
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return None


def _fp(text: str, n: int) -> str:
    return hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()[:n]


def _json_last_line(text: Optional[str]) -> Any:
    if not text:
        return None
    for line in reversed(text.strip().splitlines()):
        line = line.strip()
        if line.startswith("{") or line.startswith("["):
            try:
                return json.loads(line)
            except ValueError:
                return None
    return None


class ExtCollector:
    def __init__(self, runner: Callable[[str], Optional[str]], is_windows: bool, clock: Callable[[], float] = time.monotonic,
                 watcher: Any = None, watcher_factory: Optional[Callable[[], Any]] = None, admin: Optional[bool] = None):
        self.runner = runner
        self.is_windows = is_windows
        self.clock = clock
        self._watcher = watcher
        self._factory = watcher_factory
        self.admin = is_admin() if admin is None and is_windows else admin
        self.errors = 0
        self.started = clock()
        self.cov = {k: False for k in ("files", "posture2", "events", "net", "usb", "accounts")}
        self.data: Dict[str, Any] = {"posture2": None, "events": [], "eventsrc": [], "net": None, "usb": None, "accounts": None}
        self._last: Dict[str, Optional[float]] = {k: None for k in ("events", "posture2", "net", "inventory")}
        self._events_since: Optional[float] = None
        self._events_sent = True          # events go out in exactly one accepted snapshot; the server also drops repeats

    # ------------------------------------------------------------------ file watcher (consent-gated by the caller)

    def start_files(self) -> bool:
        if self._watcher is None and self._factory is not None:
            try:
                self._watcher = self._factory()
            except Exception:
                logger.exception("file watcher could not be created")
                self.errors += 1
                self._watcher = None
        if self._watcher is None:
            return False
        try:
            ok = bool(self._watcher.start())
        except Exception:
            logger.exception("file watcher failed to start")
            self.errors += 1
            ok = False
        self.cov["files"] = ok
        return ok

    def stop_files(self) -> None:
        if self._watcher is not None:
            try:
                self._watcher.stop()
            except Exception:
                self.errors += 1
        self.cov["files"] = False

    def tick_files(self) -> None:
        if self._watcher is not None and self.cov["files"]:
            try:
                self._watcher.tick()
            except Exception:
                logger.exception("file watcher tick failed")
                self.errors += 1

    def windows(self, limit: int = 12) -> List[Dict[str, Any]]:
        return self._watcher.peek(limit) if self._watcher is not None and self.cov["files"] else []

    def ack(self, n: int) -> None:
        if self._watcher is not None and n:
            self._watcher.ack(n)

    def posted(self, n_files: int) -> None:
        """The dashboard accepted the last snapshot: forget what it contained."""
        self.ack(n_files)
        self._events_sent = True

    def urgent(self) -> bool:
        """True when a pending window is big enough that waiting for the normal 30 s cycle would only add delay."""
        for w in self.windows(40):
            if (w.get("created", 0) + w.get("modified", 0) + w.get("deleted", 0) + w.get("renamed", 0)) >= URGENT_CHANGES or w.get("overflow"):
                return True
        return False

    # ------------------------------------------------------------------ PowerShell collectors

    def _due(self, name: str, every: float) -> bool:
        t = self._last.get(name)
        return t is None or self.clock() - t >= every

    def due(self) -> bool:
        return self.is_windows and (self._due("events", EVENT_S) or self._due("posture2", POSTURE_S) or self._due("net", NET_S) or self._due("inventory", INVENTORY_S))

    def scan(self) -> None:
        """Run whichever collectors are due. Never raises; a failed one marks its coverage false."""
        if not self.is_windows:
            return
        for name, every, fn in (("events", EVENT_S, self._scan_events), ("posture2", POSTURE_S, self._scan_posture),
                                ("net", NET_S, self._scan_net), ("inventory", INVENTORY_S, self._scan_inventory)):
            if self._due(name, every):
                try:
                    fn()
                except Exception:
                    logger.exception("%s collector failed", name)
                    self.errors += 1
                self._last[name] = self.clock()

    def _scan_events(self) -> None:
        now = self.clock()
        window = EVENT_MAX_WINDOW_S if self._events_since is None else min(EVENT_MAX_WINDOW_S, int(now - self._events_since) + EVENT_OVERLAP_S)
        raw = _json_last_line(self.runner(winevents.script(max(60, window), bool(self.admin))))
        events, sources = winevents.parse(raw)
        if events is None:
            self.cov["events"] = False
            self.errors += 1
            return
        self.data["events"], self.data["eventsrc"] = events, sources
        self._events_sent = not events
        self.cov["events"] = any(s["status"] == "available" for s in sources)
        self._events_since = now

    def _scan_posture(self) -> None:
        p = posture.parse(_json_last_line(self.runner(posture.script(bool(self.admin)))))
        self.data["posture2"] = p
        self.cov["posture2"] = p is not None
        if p is None:
            self.errors += 1

    def _scan_net(self) -> None:
        n = netwatch.parse(_json_last_line(self.runner(netwatch.script())))
        self.data["net"] = n
        self.cov["net"] = n is not None
        if n is None:
            self.errors += 1

    def _scan_inventory(self) -> None:
        raw = _json_last_line(self.runner(_USB_PS))
        if isinstance(raw, dict):
            devs = raw.get("devices")
            devs = [devs] if isinstance(devs, dict) else (devs or [])
            seen, out = set(), []
            for d in devs:
                if isinstance(d, dict) and d.get("kind") in ("storage", "other") and d.get("id"):
                    i = _fp("usb:" + str(d["id"]), 8)
                    if i not in seen:
                        seen.add(i)
                        out.append({"id": i, "kind": d["kind"]})
            self.data["usb"] = {"devices": out[:20]}
            self.cov["usb"] = True
        else:
            self.cov["usb"] = False
        raw = _json_last_line(self.runner(_ADMINS_PS))
        sids = raw.get("sids") if isinstance(raw, dict) else None
        if isinstance(sids, (list, str)):
            sids = [sids] if isinstance(sids, str) else sids
            self.data["accounts"] = {"admins_n": min(len(sids), 1000), "admins_fp": _fp(",".join(sorted(map(str, sids))), 16)}
            self.cov["accounts"] = True
        else:
            self.cov["accounts"] = False

    # ------------------------------------------------------------------ what goes into the snapshot

    def agent(self, files_mode: Optional[str] = None) -> Dict[str, Any]:
        h = self._watcher.health() if self._watcher is not None and self.cov["files"] else {}
        mode = h.get("mode") if h else ("off" if files_mode is None else files_mode)
        out: Dict[str, Any] = {"version": AGENT_VERSION, "platform": {"win32": "win32", "darwin": "darwin"}.get(sys.platform, "linux"),
                               "sampler_errors": min(self.errors, 1_000_000), "files_mode": mode,
                               "files_unsent": min(int(h.get("unsent_windows", 0)), 1_000_000), "files_dropped": min(int(h.get("dropped_windows", 0)), 1_000_000),
                               "uptime_s": int(self.clock() - self.started)}
        if self.admin is not None:
            out["is_admin"] = self.admin
        return out

    def snapshot_part(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"files": self.windows(), "events": [] if self._events_sent else self.data["events"], "eventsrc": self.data["eventsrc"], "agent": self.agent()}
        for k in ("posture2", "net", "usb", "accounts"):
            if self.data[k] is not None:
                out[k] = self.data[k]
        out["coverage"] = dict(self.cov)
        return out
