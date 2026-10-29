"""
src/telemetry/activity_sampler.py: the part that runs on the laptop and reports "what is running".

It reads, per process, only: file name, memory in use, CPU use. Plus the foreground program's name and
seconds since the last input (via the existing LiveContextCollector, which never reads a window title).
It never calls cmdline/cwd/environ/open_files/connections. The program's folder is checked in memory
only to flag a program running out of Temp/Downloads (a disguise); the path is dropped immediately.

It does not touch any process until the dashboard says the person pressed Allow, and it asks again every
cycle, so pressing "Turn off" stops it within one interval. Nothing is written to local disk.

Run:  python -m telemetry.activity_sampler --server http://localhost:8765 --key-file server_data/api_key.txt --device-id laptop-aviral
"""

from __future__ import annotations

import argparse
import logging
import os
from pathlib import Path
import sys
import time
from typing import Any, Dict, List, Optional

from telemetry.activity import RISKY_CLASSES, Catalog, aggregate, load_catalog

logger = logging.getLogger(__name__)

MB = 1024 * 1024


class ActivitySampler:
    def __init__(self, cat: Optional[Catalog] = None, ps: Any = None, context: Any = None):
        if ps is None:
            import psutil as ps  # lazy: importing this module must work without psutil
        self.ps = ps
        self.cat = cat or load_catalog()
        self.context = context  # object with .collect() -> {"foreground_process", "user_idle_s"}; None = unavailable

    def _context(self) -> Dict[str, Any]:
        if self.context is None:
            try:
                from telemetry.collectors_live import LiveContextCollector
                self.context = LiveContextCollector()
            except Exception:
                return {}
        try:
            return self.context.collect() or {}
        except Exception:
            return {}

    def _risk(self, pid: int) -> str:
        from telemetry.catalog import classify_exe_path
        try:
            return "suspect" if classify_exe_path(self.ps.Process(pid).exe()) in RISKY_CLASSES else "ok"
        except Exception:
            return "ok"  # AccessDenied on system processes is normal; we only ever raise a flag on evidence

    def prime(self) -> None:
        """psutil reports 0% CPU on the first reading of each process; read once so the next sample is real."""
        for p in self.ps.process_iter(["cpu_percent"]):
            pass
        self.ps.cpu_percent(None)

    def sample(self) -> Dict[str, Any]:
        ps = self.ps
        procs: List[Dict[str, Any]] = []
        for p in ps.process_iter(["pid", "name", "memory_info", "cpu_percent"]):
            i = p.info
            if not i.get("name") or i.get("memory_info") is None:
                continue
            procs.append({"pid": i["pid"], "name": i["name"], "mem_mb": i["memory_info"].rss / MB,
                          "cpu_pct": i.get("cpu_percent") or 0.0})
        vm = ps.virtual_memory()
        ncores = ps.cpu_count(logical=True) or 1
        ctx = self._context()
        fg = ctx.get("foreground_process")
        idle = ctx.get("user_idle_s")
        return {
            "mem_total_mb": round(vm.total / MB, 1),
            "mem_used_pct": float(vm.percent),
            "cpu_pct": float(ps.cpu_percent(None)),
            "idle_s": float(idle) if isinstance(idle, (int, float)) else None,
            "fg_app": self.cat.resolve_name(fg) if fg else None,
            "apps": aggregate(procs, self.cat, ncores=ncores, risk_of=self._risk),
        }


def consent_granted(http: Any, server: str, key: str, device: str, timeout: float = 5.0) -> Optional[bool]:
    """True/False from the server, None when the server can't be reached or answers oddly (treated as 'no')."""
    try:
        r = http.get(f"{server}/api/activity/consent", params={"device_id": device},
                     headers={"x-api-key": key}, timeout=timeout)
        if r.status_code != 200:
            return None
        return bool(r.json().get("accepted"))
    except Exception:
        return None


def post_sample(http: Any, server: str, key: str, device: str, snap: Dict[str, Any], timeout: float = 5.0) -> int:
    try:
        r = http.post(f"{server}/api/activity/ingest", json={**snap, "device_id": device},
                      headers={"x-api-key": key}, timeout=timeout)
        return r.status_code
    except Exception:
        return 0


def run(server: str, key: str, device: str, interval: float = 15.0, once: bool = False,
        sampler: Optional[ActivitySampler] = None, http: Any = None, sleep=time.sleep) -> int:
    """Poll consent every cycle; sample and post only while it is granted. Returns samples posted (for tests)."""
    if http is None:
        import requests as http
    sampler = sampler or ActivitySampler()
    server = server.rstrip("/")
    posted = 0
    allowed = False
    while True:
        ok = consent_granted(http, server, key, device)
        if ok and not allowed:
            logger.info("activity awareness is ON for %s; sampling every %.0fs", device, interval)
            sampler.prime()
            sleep(min(2.0, interval))
        elif not ok and allowed:
            logger.info("activity awareness turned off (or server unreachable); sampling stopped")
        allowed = bool(ok)
        if allowed:
            code = post_sample(http, server, key, device, sampler.sample())
            if code == 200:
                posted += 1
            elif code == 403:
                allowed = False  # consent was withdrawn between the check and the post
            else:
                logger.warning("activity post failed (status %s)", code)
        if once:
            return posted
        sleep(interval)


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Activity sampler: reports which programs use memory/CPU, only after consent.")
    ap.add_argument("--server", default="http://localhost:8765")
    ap.add_argument("--key-file", default="", help="file holding the API key (preferred over --key)")
    ap.add_argument("--key", default="", help="API key (visible in process listings; prefer --key-file or TELEMETRY_API_KEY)")
    ap.add_argument("--device-id", required=True)
    ap.add_argument("--interval", type=float, default=15.0)
    ap.add_argument("--once", action="store_true")
    a = ap.parse_args(argv)
    key = a.key or os.environ.get("TELEMETRY_API_KEY", "")
    if a.key_file:
        key = Path(a.key_file).read_text(encoding="utf-8").strip()
    if not key:
        sys.stderr.write("no API key: use --key-file or TELEMETRY_API_KEY\n")
        return 2
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    try:
        run(a.server, key, a.device_id, interval=max(5.0, a.interval), once=a.once)
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
