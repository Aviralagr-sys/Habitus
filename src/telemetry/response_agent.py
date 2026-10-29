"""
src/telemetry/response_agent.py: the laptop-side half of controlled response. It can do exactly two things, and only when the dashboard
hands it an approved task for this device; it has no way to run anything else.

  terminate_process   end up to 5 running copies of ONE program, after re-checking on this laptop that
                      - the name is not on the protected list, is not this sampler, and is not a signed Windows / Program Files program
                      - each copy's folder class and signature still match what the finding recorded
  defender_scan       start Microsoft Defender's own quick scan (MpCmdRun.exe); nothing is deleted or quarantined by us

The task contains only an action name and, for terminate_process, a program name + folder class + signature class. There is no field
for a command line, a path or a script, so there is nothing to inject into.
"""

from __future__ import annotations

import glob
import logging
import os
import subprocess
from typing import Any, Callable, Dict, List, Optional, Tuple

from telemetry import response, security

logger = logging.getLogger(__name__)


def _scan_binary() -> Optional[str]:
    cands = [os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Windows Defender", "MpCmdRun.exe")]
    cands += sorted(glob.glob(os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Microsoft", "Windows Defender", "Platform", "*", "MpCmdRun.exe")), reverse=True)
    return next((c for c in cands if os.path.isfile(c)), None)


def _spawn(argv: List[str]) -> bool:
    try:
        subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, creationflags=0x08000000 if os.name == "nt" else 0)
        return True
    except OSError:
        return False


def execute(task: Dict[str, Any], ps: Any, loc_of: Callable[[str], str], sig_of: Callable[[str, str], str], own_pid: Optional[int] = None,
            spawn: Callable[[List[str]], bool] = _spawn, scan_binary: Callable[[], Optional[str]] = _scan_binary) -> Tuple[bool, str, int]:
    """(ok, outcome, count). Never raises."""
    try:
        action = task.get("action")
        if action == "defender_scan":
            exe = scan_binary()
            return (True, "done", 1) if exe and spawn([exe, "-Scan", "-ScanType", "1"]) else (False, "error", 0)
        if action == "terminate_process":
            return _terminate(task.get("target") or {}, ps, loc_of, sig_of, own_pid if own_pid is not None else os.getpid())
        return False, "error", 0
    except Exception:
        logger.exception("response action failed")
        return False, "error", 0


# "unknown" (the signature could not be checked) inside Windows or Program Files is treated like signed: when in doubt, leave it running
TRUSTED_SIGS = ("signed", "microsoft", "unknown")


def _terminate(target: Dict[str, Any], ps: Any, loc_of: Callable[[str], str], sig_of: Callable[[str, str], str], own_pid: int) -> Tuple[bool, str, int]:
    name = str(target.get("proc", "")).lower()
    want_loc, want_sig = target.get("loc", "unknown"), target.get("sig", "unknown")
    if not name or response.is_protected(name):
        return False, "refused_protected", 0
    if want_loc in security.TRUSTED_LOCS and want_sig in TRUSTED_SIGS:
        return False, "refused_trusted", 0
    matches, mismatched = [], 0
    for p in ps.process_iter(["pid", "name"]):
        try:
            if (p.info.get("name") or "").lower() != name or p.info["pid"] == own_pid:
                continue
            exe = p.exe()
            loc = loc_of(exe)
            sig = sig_of(exe, loc)
        except Exception:
            continue          # a process we cannot inspect is a process we do not touch
        if loc in security.TRUSTED_LOCS and sig in TRUSTED_SIGS:
            return False, "refused_trusted", 0
        if loc != want_loc or sig != want_sig:
            mismatched += 1
            continue
        matches.append(p)
    if not matches:
        return (False, "refused_mismatch", 0) if mismatched else (False, "no_match", 0)
    ended = 0
    for p in matches[: response.MAX_KILL]:
        try:
            p.terminate()
            try:
                p.wait(3)
            except Exception:
                p.kill()
            ended += 1
        except Exception:
            continue
    return (ended > 0), ("done" if ended else "error"), ended


def poll_and_run(http: Any, server: str, key: str, device: str, collector: Any, timeout: float = 5.0) -> int:
    """Fetch approved tasks for this device, run each, report each result. Returns how many were run."""
    try:
        r = http.get(f"{server}/api/security/agent/tasks", params={"device_id": device}, headers={"x-api-key": key}, timeout=timeout)
        tasks = r.json().get("tasks", []) if r.status_code == 200 else []
    except Exception:
        return 0
    n = 0
    for t in tasks[: response.MAX_PENDING]:
        ok, outcome, count = execute(t, collector.ps, collector._loc, collector._sig_of)
        try:
            http.post(f"{server}/api/security/agent/tasks/{int(t['id'])}/result", params={"device_id": device},
                      json={"ok": ok, "outcome": outcome, "count": count}, headers={"x-api-key": key}, timeout=timeout)
        except Exception:
            logger.warning("could not report the result of task %s", t.get("id"))
        n += 1
    return n
