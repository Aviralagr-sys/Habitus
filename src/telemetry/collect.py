"""
collect.py — the "Telegraf replacement": reads system metrics via psutil and
returns ONE flat dict per sample, e.g. {"cpu.percent_total": 12.5, ...}.

Metric groups (mirrors Telegraf's cpu, mem, swap, disk, diskio, net, netstat,
processes, system, temp, sensors/battery inputs):

  cpu.*      total/min/max-core %, user/system/idle/iowait %, freq, ctx switches,
             interrupts, load averages
  mem.*      used %, available, used, total, buffers/cached where exposed
  swap.*     used %, used, sin/sout deltas
  disk.*     usage % (max + root), free bytes
  diskio.*   read/write bytes, ops, time (deltas per interval)
  net.*      bytes/packets/errors/drops (deltas per interval)
  conn.*     connection counts by TCP state (counts only)
  proc.*     process count, thread count, counts by status (counts only)
  sys.*      uptime, logged-in users, battery, temperature

PRIVACY: counts and aggregates only. No process names, command lines, remote
addresses/ports, URLs, file names, window titles, or keystrokes — ever.

Counters that psutil reports as cumulative totals are converted to per-interval
deltas by the Sampler (keys end in `_delta`).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from collections import Counter
from typing import Dict, Optional

import psutil

TCP_STATES = [
    "ESTABLISHED", "SYN_SENT", "SYN_RECV", "FIN_WAIT1", "FIN_WAIT2",
    "TIME_WAIT", "CLOSE", "CLOSE_WAIT", "LAST_ACK", "LISTEN", "CLOSING",
]
PROC_STATUSES = ["running", "sleeping", "disk-sleep", "stopped", "zombie", "idle"]


def _safe(fn, default=None):
    """Call a psutil function that may be unsupported / permission-denied."""
    try:
        return fn()
    except (AttributeError, NotImplementedError, PermissionError,
            psutil.AccessDenied, OSError, RuntimeError):
        return default


class Sampler:
    """Stateful sampler: keeps previous counters so it can emit deltas."""

    def __init__(self) -> None:
        self._prev: Dict[str, object] = {}
        self._prev_t: Optional[float] = None
        psutil.cpu_percent(interval=None)                # prime
        psutil.cpu_percent(interval=None, percpu=True)
        psutil.cpu_times_percent(interval=None)

    # ---- helpers ---------------------------------------------------------
    def _delta(self, key: str, value: Optional[float]) -> Optional[float]:
        """Per-interval delta of a cumulative counter. First call -> None."""
        if value is None:
            return None
        prev = self._prev.get(key)
        self._prev[key] = value
        if prev is None:
            return None
        return max(value - prev, 0)       # guard counter resets/wraps

    # ---- main entry -------------------------------------------------------
    def sample(self) -> Dict[str, Optional[float]]:
        m: Dict[str, Optional[float]] = {}
        now = time.time()
        m["interval_s"] = round(now - self._prev_t, 3) if self._prev_t else None
        self._prev_t = now

        # --- CPU -----------------------------------------------------------
        percpu = _safe(lambda: psutil.cpu_percent(interval=None, percpu=True), [])
        m["cpu.percent_total"] = _safe(lambda: psutil.cpu_percent(interval=None))
        m["cpu.percent_max_core"] = max(percpu) if percpu else None
        m["cpu.percent_min_core"] = min(percpu) if percpu else None
        m["cpu.count_logical"] = psutil.cpu_count(logical=True)
        t = _safe(lambda: psutil.cpu_times_percent(interval=None))
        if t:
            for f in ("user", "system", "idle", "iowait", "irq", "softirq", "steal", "nice"):
                if hasattr(t, f):
                    m[f"cpu.{f}_percent"] = getattr(t, f)
        freq = _safe(psutil.cpu_freq)
        m["cpu.freq_mhz"] = freq.current if freq else None
        st = _safe(psutil.cpu_stats)
        if st:
            m["cpu.ctx_switches_delta"] = self._delta("ctx", st.ctx_switches)
            m["cpu.interrupts_delta"] = self._delta("intr", st.interrupts)
            m["cpu.syscalls_delta"] = self._delta("sysc", st.syscalls)
        la = _safe(psutil.getloadavg)
        if la:
            m["cpu.load1"], m["cpu.load5"], m["cpu.load15"] = la

        # --- Memory / swap -------------------------------------------------
        vm = _safe(psutil.virtual_memory)
        if vm:
            m["mem.percent"] = vm.percent
            m["mem.total"] = vm.total
            m["mem.available"] = vm.available
            m["mem.used"] = vm.used
            for f in ("buffers", "cached", "shared"):
                if hasattr(vm, f):
                    m[f"mem.{f}"] = getattr(vm, f)
        sw = _safe(psutil.swap_memory)
        if sw:
            m["swap.percent"] = sw.percent
            m["swap.used"] = sw.used
            m["swap.sin_delta"] = self._delta("sin", sw.sin)
            m["swap.sout_delta"] = self._delta("sout", sw.sout)

        # --- Disk usage ----------------------------------------------------
        usages = []
        for p in _safe(lambda: psutil.disk_partitions(all=False), []):
            u = _safe(lambda p=p: psutil.disk_usage(p.mountpoint))
            if u:
                usages.append(u)
        if usages:
            m["disk.usage_percent_max"] = max(u.percent for u in usages)
            m["disk.free_bytes_total"] = sum(u.free for u in usages)
        root = _safe(lambda: psutil.disk_usage(os.path.abspath(os.sep)))
        m["disk.usage_percent_root"] = root.percent if root else None

        # --- Disk I/O ------------------------------------------------------
        d = _safe(psutil.disk_io_counters)
        if d:
            m["diskio.read_bytes_delta"] = self._delta("dr", d.read_bytes)
            m["diskio.write_bytes_delta"] = self._delta("dw", d.write_bytes)
            m["diskio.read_count_delta"] = self._delta("drc", d.read_count)
            m["diskio.write_count_delta"] = self._delta("dwc", d.write_count)
            if hasattr(d, "read_time"):
                m["diskio.read_time_ms_delta"] = self._delta("drt", d.read_time)
                m["diskio.write_time_ms_delta"] = self._delta("dwt", d.write_time)

        # --- Network I/O (aggregate over all NICs) -------------------------
        n = _safe(psutil.net_io_counters)
        if n:
            m["net.bytes_sent_delta"] = self._delta("ns", n.bytes_sent)
            m["net.bytes_recv_delta"] = self._delta("nr", n.bytes_recv)
            m["net.packets_sent_delta"] = self._delta("nps", n.packets_sent)
            m["net.packets_recv_delta"] = self._delta("npr", n.packets_recv)
            m["net.err_in_delta"] = self._delta("nei", n.errin)
            m["net.err_out_delta"] = self._delta("neo", n.errout)
            m["net.drop_in_delta"] = self._delta("ndi", n.dropin)
            m["net.drop_out_delta"] = self._delta("ndo", n.dropout)

        # --- Connections: counts by state only (no addresses!) -------------
        conns = _safe(lambda: psutil.net_connections(kind="inet"))
        if conns is not None:
            c = Counter(x.status for x in conns)
            m["conn.total"] = len(conns)
            for s in TCP_STATES:
                m[f"conn.{s.lower()}"] = c.get(s, 0)
            m["conn.udp"] = sum(1 for x in conns if x.type == 2)   # SOCK_DGRAM
            m["conn.unique_remote_hosts"] = len({x.raddr.ip for x in conns if x.raddr})
        else:
            m["conn.total"] = None   # e.g. macOS without root

        # --- Processes: counts only (never names/cmdlines) -----------------
        statuses, threads, total = Counter(), 0, 0
        for p in psutil.process_iter(["status", "num_threads"]):
            total += 1
            statuses[p.info.get("status")] += 1
            threads += p.info.get("num_threads") or 0
        m["proc.total"] = total
        m["proc.threads"] = threads
        for s in PROC_STATUSES:
            m[f"proc.{s.replace('-', '_')}"] = statuses.get(s, 0)

        # --- System / sensors ----------------------------------------------
        m["sys.uptime_s"] = round(now - psutil.boot_time())
        m["sys.users"] = len(_safe(lambda: psutil.users(), []))
        b = _safe(lambda: psutil.sensors_battery())
        m["sys.battery_percent"] = b.percent if b else None
        m["sys.battery_plugged"] = (1 if b.power_plugged else 0) if b else None
        temps = _safe(lambda: psutil.sensors_temperatures(), {}) or {}
        vals = [e.current for es in temps.values() for e in es if e.current is not None]
        m["sys.temp_mean_c"] = sum(vals) / len(vals) if vals else None
        m["sys.temp_max_c"] = max(vals) if vals else None
        for k, v in helper_readings().items():   # CPU temperature from the admin helper, when psutil has none
            if m.get(k) is None:
                m[k] = v
        m.update(gpu_readings())

        # round floats to keep storage small
        return {k: (round(v, 4) if isinstance(v, float) else v) for k, v in m.items()}


HELPER_FILE = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "ChronosOps", "sensors.json")
HELPER_MAX_AGE_S = 60


def helper_readings(path: str = HELPER_FILE, now: Optional[float] = None) -> Dict[str, Optional[float]]:
    """
    CPU temperature written by tools/sensor_helper (runs as SYSTEM; Windows only lets administrators
    read it). The file lives in a folder only administrators can write. {} when it is missing, stale or unreadable.
    """
    import json
    try:
        with open(path, "r", encoding="utf-8-sig") as f:
            d = json.load(f)
        if abs((now or time.time()) - float(d["t"])) > HELPER_MAX_AGE_S:
            return {}
    except (OSError, ValueError, KeyError, TypeError):
        return {}
    out: Dict[str, Optional[float]] = {}
    t = d.get("cpu_temp_c")
    if isinstance(t, (int, float)) and 0 < t < 125:
        out["sys.temp_max_c"] = float(t)
    return out


_SMI: Optional[str] = None   # path to nvidia-smi, "" once we know there is none


def _num(x: str) -> Optional[float]:
    try:
        return float(x.strip())
    except ValueError:
        return None   # "[N/A]", "[Not Supported]"


def gpu_readings(run=subprocess.run) -> Dict[str, Optional[float]]:
    """
    NVIDIA GPU temperature, load, power and memory from nvidia-smi, which needs no admin rights.
    On Windows psutil has no temperature sensor, so this is the one thermal reading available
    without extra software. Returns {} when there is no NVIDIA GPU or the driver tool fails.
    """
    global _SMI
    if _SMI is None:
        win = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "nvidia-smi.exe")
        _SMI = shutil.which("nvidia-smi") or (win if os.path.exists(win) else "")
    if not _SMI:
        return {}
    try:
        r = run([_SMI, "--query-gpu=temperature.gpu,utilization.gpu,power.draw,memory.used,memory.total",
                 "--format=csv,noheader,nounits"], capture_output=True, text=True, timeout=3,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        vals = [_num(x) for x in r.stdout.strip().splitlines()[0].split(",")]   # first GPU only
    except Exception:
        return {}
    t, u, p, used, total = (vals + [None] * 5)[:5]
    return {"gpu.temp_c": t, "gpu.util_pct": u, "gpu.power_w": p,
            "gpu.mem_used_pct": round(used / total * 100, 1) if used is not None and total else None}


def device_info() -> Dict[str, object]:
    """Static facts about this machine (sent to the server on each batch)."""
    import platform
    return {
        "hostname": platform.node(),
        "os": platform.system(),
        "os_release": platform.release(),
        "machine": platform.machine(),
        "cpu_count": psutil.cpu_count(logical=True),
        "ram_total": psutil.virtual_memory().total,
    }
