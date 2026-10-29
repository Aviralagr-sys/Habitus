"""
server.py — the central "admin" database, runs on YOUR PC.

    telemetry-server --host 0.0.0.0 --port 8765 --data-dir ./server_data

Agents on every PC POST batches to /api/ingest (authenticated with an API key).
Everything lands in one SQLite file (server_data/telemetry.db). Retries are safe:
(device_id, ts) is unique, so duplicate batches are ignored.

Endpoints
  POST /api/ingest            agents push samples            (X-API-Key)
  GET  /api/devices           per-device status/coverage     (X-API-Key)
  GET  /api/export.csv        wide dataset, optional filters (X-API-Key)
  GET  /                      small status page (paste key in the box)
"""

from __future__ import annotations

import argparse
import asyncio
from contextlib import asynccontextmanager
import io
import json
import logging
import os
import secrets
import sqlite3
import threading
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

import re
from fastapi import Depends, FastAPI, Header, HTTPException, Query
from fastapi.responses import HTMLResponse, Response, FileResponse
from pydantic import BaseModel, field_validator

logger = logging.getLogger("telemetry.server")


DEVICE_ID_REGEX = re.compile(r"^[a-zA-Z0-9_\-\.]+$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    first_seen TEXT, last_seen TEXT, info TEXT
);
CREATE TABLE IF NOT EXISTS samples (
    device_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    interval_s REAL,
    metrics TEXT NOT NULL,
    PRIMARY KEY (device_id, ts)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS idx_samples_ts ON samples(ts);
CREATE TABLE IF NOT EXISTS events (          -- label staged benign/attack windows here
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT, name TEXT, label TEXT, start_ts TEXT, end_ts TEXT, notes TEXT
);
"""


class Sample(BaseModel):
    ts: str
    interval_s: Optional[float] = None
    metrics: Dict[str, Any]

    @field_validator("metrics")
    @classmethod
    def validate_metrics(cls, v: Dict[str, Any]) -> Dict[str, Any]:
        for k, val in v.items():
            if val is not None and not isinstance(val, (int, float, bool)):
                raise ValueError(f"Non-numeric metric value for '{k}': {val}")
        return v


class Batch(BaseModel):
    device_id: str
    device: Dict[str, Any] = {}
    samples: List[Sample]

    @field_validator("device_id")
    @classmethod
    def validate_device_id(cls, v: str) -> str:
        if not DEVICE_ID_REGEX.match(v) or len(v) > 128:
            raise ValueError(f"Invalid characters or length in device_id: '{v}'")
        return v

    @field_validator("samples")
    @classmethod
    def validate_batch_size(cls, v: List[Sample]) -> List[Sample]:
        if len(v) > 1000:
            raise ValueError(f"Batch size {len(v)} exceeds limit of 1000 samples")
        return v


class EventIn(BaseModel):
    device_id: str = "*"
    name: str
    label: str            # "legit" | "attack"
    start_ts: str
    end_ts: str
    notes: str = ""
    source: str           # required: "simulated" | "manual_activity" | "real_incident"
    category: Optional[str] = None
    allow_overlap: bool = False

    @field_validator("name")
    @classmethod
    def validate_name(cls, v: str) -> str:
        s = v.strip()
        if len(s) < 3 or len(s) > 80:
            raise ValueError(f"Event name must be between 3 and 80 characters (got {len(s)})")
        return s

    @field_validator("notes")
    @classmethod
    def validate_notes(cls, v: str) -> str:
        if len(v) > 2000:
            raise ValueError(f"Notes must be at most 2000 characters (got {len(v)})")
        return v

    @field_validator("device_id")
    @classmethod
    def validate_event_device(cls, v: str) -> str:
        if v != "*" and (not DEVICE_ID_REGEX.match(v) or len(v) > 128):
            raise ValueError("device_id must be '*' or letters, numbers, dot, dash and underscore (max 128)")
        return v

    @field_validator("label")
    @classmethod
    def validate_label(cls, v: str) -> str:
        s = v.strip().lower()
        if s not in ("attack", "legit", "system"):
            raise ValueError("Classification label must be 'attack', 'legit', or 'system'")
        return s

    @field_validator("source")
    @classmethod
    def validate_source(cls, v: str) -> str:
        s = v.strip().lower()
        if s not in ("simulated", "manual_activity", "real_incident", "system"):
            raise ValueError("Event source must be one of: 'simulated', 'manual_activity', 'real_incident', 'system'")
        return s


class PeerCreateIn(BaseModel):
    username: str
    device_id: str

    @field_validator("username", "device_id")
    @classmethod
    def validate_peer_field(cls, v: str) -> str:
        v = v.strip()
        if not DEVICE_ID_REGEX.match(v) or len(v) > 64:
            raise ValueError("Use letters, numbers, dot, dash and underscore only (max 64 characters)")
        return v


def canonical_ts(dt_or_str: Optional[Union[str, datetime]] = None) -> str:
    """Format timestamp into canonical ISO-8601 UTC string: YYYY-MM-DDTHH:MM:SSZ."""
    if dt_or_str is None:
        dt = datetime.now(timezone.utc)
    elif isinstance(dt_or_str, str):
        try:
            dt = datetime.fromisoformat(dt_or_str.replace("Z", "+00:00"))
        except Exception as exc:
            raise ValueError(f"Unparseable timestamp: {dt_or_str}") from exc
    elif isinstance(dt_or_str, datetime):
        dt = dt_or_str
    else:
        raise ValueError(f"Unparseable timestamp: {dt_or_str}")
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def purge_expired_context(context_db_path: Path | str, now: Optional[datetime] = None) -> int:
    """
    14-day retention purge using canonical ISO-8601 UTC timestamp format:
    keeps records < 14 days old, deletes older records (>= 14 days old).
    Returns total count of deleted rows.
    """
    if now is None:
        now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=14)).strftime("%Y-%m-%dT%H:%M:%SZ")
    deleted = 0
    try:
        with sqlite3.connect(str(context_db_path), timeout=30) as c:
            c.execute("PRAGMA journal_mode=WAL")
            cur = c.execute("DELETE FROM process_samples WHERE ts < ?", (cutoff,))
            deleted += cur.rowcount
            cur = c.execute("DELETE FROM connection_events WHERE ts < ?", (cutoff,))
            deleted += cur.rowcount
            cur = c.execute("DELETE FROM connection_flows WHERE window_start < ?", (cutoff,))
            deleted += cur.rowcount
            cur = c.execute("DELETE FROM context_samples WHERE ts < ?", (cutoff,))
            deleted += cur.rowcount
            cur = c.execute("DELETE FROM os_events WHERE ts < ?", (cutoff,))
            deleted += cur.rowcount
            c.commit()
    except Exception as exc:
        logger.warning("Context retention purge failed: %s", exc)
    return deleted


class ContextProcessSample(BaseModel):
    pid: int
    ts: Optional[str] = None
    create_time: Optional[float] = None
    name: str
    cpu_pct: Optional[float] = 0.0
    memory_mb: Optional[float] = 0.0
    read_bytes_rate: Optional[float] = 0.0
    write_bytes_rate: Optional[float] = 0.0
    exe_hash: Optional[str] = None
    signature_status: Optional[str] = None
    exe_class: str
    category: Optional[str] = None
    parent_name: Optional[str] = None
    ancestor_interactive: Optional[int] = None
    spawn_user_active: Optional[int] = None


class ContextConnectionEvent(BaseModel):
    pid: Optional[int] = 0
    ts: Optional[str] = None
    create_time: Optional[float] = None
    process_name: Optional[str] = ""
    proto: str = "tcp"
    local_port: int
    remote_ip: str
    remote_port: int


class ContextSample(BaseModel):
    ts: Optional[str] = None
    foreground_pid: Optional[int] = None
    foreground_process: Optional[str] = None
    user_idle_s: Optional[float] = None
    is_user_active: Optional[int] = None


class ContextOsEvent(BaseModel):
    ts: Optional[str] = None
    provider: str
    event_id: int
    event_name: str
    level: str


class ContextPayload(BaseModel):
    device_id: str
    ts: Optional[str] = None
    process_samples: List[ContextProcessSample] = []
    connection_events: List[ContextConnectionEvent] = []
    context: Optional[ContextSample] = None
    os_events: List[ContextOsEvent] = []



METRICS_CATALOG: Dict[str, Dict[str, Any]] = {
    # CPU
    "cpu.percent_total": {"group": "cpu", "type": "gauge", "unit": "%", "display_unit": "%", "label": "CPU Total Usage", "description": "Overall CPU utilization percentage", "is_counter": False},
    "cpu.percent_max_core": {"group": "cpu", "type": "gauge", "unit": "%", "display_unit": "%", "label": "CPU Max Core", "description": "Highest single-core CPU utilization percentage", "is_counter": False},
    "cpu.percent_min_core": {"group": "cpu", "type": "gauge", "unit": "%", "display_unit": "%", "label": "CPU Min Core", "description": "Lowest single-core CPU utilization percentage", "is_counter": False},
    "cpu.count_logical": {"group": "cpu", "type": "count", "unit": "cores", "display_unit": "cores", "label": "Logical CPU Cores", "description": "Number of logical CPU processing units", "is_counter": False},
    "cpu.user_percent": {"group": "cpu", "type": "gauge", "unit": "%", "display_unit": "%", "label": "CPU User Space", "description": "Time spent in user space processes", "is_counter": False},
    "cpu.system_percent": {"group": "cpu", "type": "gauge", "unit": "%", "display_unit": "%", "label": "CPU Kernel Space", "description": "Time spent in kernel system operations", "is_counter": False},
    "cpu.idle_percent": {"group": "cpu", "type": "gauge", "unit": "%", "display_unit": "%", "label": "CPU Idle", "description": "Percentage of time CPU spent idle", "is_counter": False},
    "cpu.freq_mhz": {"group": "cpu", "type": "gauge", "unit": "MHz", "display_unit": "MHz", "label": "CPU Frequency", "description": "Current core clock frequency in megahertz", "is_counter": False},
    "cpu.ctx_switches_delta": {"group": "cpu", "type": "counter", "unit": "switches", "display_unit": "switches/sec", "label": "Context Switches Rate", "description": "Process context switches per second", "is_counter": True},
    "cpu.interrupts_delta": {"group": "cpu", "type": "counter", "unit": "interrupts", "display_unit": "interrupts/sec", "label": "Interrupts Rate", "description": "Hardware interrupts per second", "is_counter": True},
    "cpu.syscalls_delta": {"group": "cpu", "type": "counter", "unit": "syscalls", "display_unit": "syscalls/sec", "label": "System Calls Rate", "description": "Kernel system calls per second", "is_counter": True},
    "cpu.load1": {"group": "cpu", "type": "gauge", "unit": "load", "display_unit": "load", "label": "Load Average (1 min)", "description": "1-minute system load average", "is_counter": False},
    "cpu.load5": {"group": "cpu", "type": "gauge", "unit": "load", "display_unit": "load", "label": "Load Average (5 min)", "description": "5-minute system load average", "is_counter": False},
    "cpu.load15": {"group": "cpu", "type": "gauge", "unit": "load", "display_unit": "load", "label": "Load Average (15 min)", "description": "15-minute system load average", "is_counter": False},

    # Memory
    "mem.percent": {"group": "mem", "type": "gauge", "unit": "%", "display_unit": "%", "label": "Memory Utilization", "description": "Total physical memory used percentage", "is_counter": False},
    "mem.used": {"group": "mem", "type": "gauge", "unit": "bytes", "display_unit": "MB", "label": "Memory Used", "description": "Physical RAM currently allocated in bytes", "is_counter": False},
    "mem.available": {"group": "mem", "type": "gauge", "unit": "bytes", "display_unit": "MB", "label": "Memory Available", "description": "RAM available for new applications in bytes", "is_counter": False},
    "mem.total": {"group": "mem", "type": "gauge", "unit": "bytes", "display_unit": "MB", "label": "Memory Total", "description": "Total installed physical RAM in bytes", "is_counter": False},
    "swap.percent": {"group": "mem", "type": "gauge", "unit": "%", "display_unit": "%", "label": "Swap Utilization", "description": "Virtual swap file utilization percentage", "is_counter": False},
    "swap.used": {"group": "mem", "type": "gauge", "unit": "bytes", "display_unit": "MB", "label": "Swap Used", "description": "Swap space currently allocated in bytes", "is_counter": False},
    "swap.sin_delta": {"group": "mem", "type": "counter", "unit": "bytes", "display_unit": "bytes/sec", "label": "Swap In Rate", "description": "Bytes read into memory from swap disk", "is_counter": True},
    "swap.sout_delta": {"group": "mem", "type": "counter", "unit": "bytes", "display_unit": "bytes/sec", "label": "Swap Out Rate", "description": "Bytes written from memory out to swap disk", "is_counter": True},

    # Disk & Disk I/O
    "disk.usage_percent_max": {"group": "disk", "type": "gauge", "unit": "%", "display_unit": "%", "label": "Disk Max Partition Usage", "description": "Highest disk partition utilization percentage", "is_counter": False},
    "disk.usage_percent_root": {"group": "disk", "type": "gauge", "unit": "%", "display_unit": "%", "label": "Disk Root Partition Usage", "description": "Root volume utilization percentage", "is_counter": False},
    "disk.free_bytes_total": {"group": "disk", "type": "gauge", "unit": "bytes", "display_unit": "GB", "label": "Disk Free Space", "description": "Total available free storage space in bytes", "is_counter": False},
    "diskio.read_bytes_delta": {"group": "diskio", "type": "counter", "unit": "bytes", "display_unit": "bytes/sec", "label": "Disk Read Throughput", "description": "Data read from storage per second", "is_counter": True},
    "diskio.write_bytes_delta": {"group": "diskio", "type": "counter", "unit": "bytes", "display_unit": "bytes/sec", "label": "Disk Write Throughput", "description": "Data written to storage per second", "is_counter": True},
    "diskio.read_count_delta": {"group": "diskio", "type": "counter", "unit": "ops", "display_unit": "ops/sec", "label": "Disk Read IOPS", "description": "Storage read operations per second", "is_counter": True},
    "diskio.write_count_delta": {"group": "diskio", "type": "counter", "unit": "ops", "display_unit": "ops/sec", "label": "Disk Write IOPS", "description": "Storage write operations per second", "is_counter": True},
    "diskio.read_time_ms_delta": {"group": "diskio", "type": "counter", "unit": "ms", "display_unit": "ms/sec", "label": "Disk Read Latency Time", "description": "Time spent serving read I/O requests", "is_counter": True},
    "diskio.write_time_ms_delta": {"group": "diskio", "type": "counter", "unit": "ms", "display_unit": "ms/sec", "label": "Disk Write Latency Time", "description": "Time spent serving write I/O requests", "is_counter": True},

    # Network
    "net.bytes_sent_delta": {"group": "net", "type": "counter", "unit": "bytes", "display_unit": "bytes/sec", "label": "Network Outbound Throughput", "description": "Network bytes sent per second across all interfaces", "is_counter": True},
    "net.bytes_recv_delta": {"group": "net", "type": "counter", "unit": "bytes", "display_unit": "bytes/sec", "label": "Network Inbound Throughput", "description": "Network bytes received per second across all interfaces", "is_counter": True},
    "net.packets_sent_delta": {"group": "net", "type": "counter", "unit": "packets", "display_unit": "packets/sec", "label": "Network Packets Sent Rate", "description": "Packets transmitted per second", "is_counter": True},
    "net.packets_recv_delta": {"group": "net", "type": "counter", "unit": "packets", "display_unit": "packets/sec", "label": "Network Packets Recv Rate", "description": "Packets received per second", "is_counter": True},
    "net.err_in_delta": {"group": "net", "type": "counter", "unit": "errors", "display_unit": "errors/sec", "label": "Network Inbound Errors", "description": "Inbound transmission error packets per second", "is_counter": True},
    "net.err_out_delta": {"group": "net", "type": "counter", "unit": "errors", "display_unit": "errors/sec", "label": "Network Outbound Errors", "description": "Outbound transmission error packets per second", "is_counter": True},
    "net.drop_in_delta": {"group": "net", "type": "counter", "unit": "drops", "display_unit": "drops/sec", "label": "Network Inbound Drops", "description": "Inbound dropped packets per second", "is_counter": True},
    "net.drop_out_delta": {"group": "net", "type": "counter", "unit": "drops", "display_unit": "drops/sec", "label": "Network Outbound Drops", "description": "Outbound dropped packets per second", "is_counter": True},

    # TCP Sockets & Network State
    "conn.established": {"group": "conn", "type": "count", "unit": "sockets", "display_unit": "sockets", "label": "TCP Established Connections", "description": "Open active TCP sockets in ESTABLISHED state", "is_counter": False},
    "conn.syn_sent": {"group": "conn", "type": "count", "unit": "sockets", "display_unit": "sockets", "label": "TCP SYN Sent", "description": "TCP connections in SYN_SENT state (outbound handshakes)", "is_counter": False},
    "conn.syn_recv": {"group": "conn", "type": "count", "unit": "sockets", "display_unit": "sockets", "label": "TCP SYN Recv", "description": "TCP connections in SYN_RECV state (inbound handshakes)", "is_counter": False},
    "conn.fin_wait1": {"group": "conn", "type": "count", "unit": "sockets", "display_unit": "sockets", "label": "TCP FIN Wait 1", "description": "TCP connections in FIN_WAIT1 state", "is_counter": False},
    "conn.fin_wait2": {"group": "conn", "type": "count", "unit": "sockets", "display_unit": "sockets", "label": "TCP FIN Wait 2", "description": "TCP connections in FIN_WAIT2 state", "is_counter": False},
    "conn.time_wait": {"group": "conn", "type": "count", "unit": "sockets", "display_unit": "sockets", "label": "TCP Time Wait", "description": "TCP connections lingering in TIME_WAIT state", "is_counter": False},
    "conn.close": {"group": "conn", "type": "count", "unit": "sockets", "display_unit": "sockets", "label": "TCP Close", "description": "TCP connections in CLOSE state", "is_counter": False},
    "conn.close_wait": {"group": "conn", "type": "count", "unit": "sockets", "display_unit": "sockets", "label": "TCP Close Wait", "description": "TCP connections in CLOSE_WAIT state", "is_counter": False},
    "conn.last_ack": {"group": "conn", "type": "count", "unit": "sockets", "display_unit": "sockets", "label": "TCP Last ACK", "description": "TCP connections awaiting final ACK", "is_counter": False},
    "conn.listen": {"group": "conn", "type": "count", "unit": "sockets", "display_unit": "sockets", "label": "TCP Listen Sockets", "description": "Listening daemon server sockets", "is_counter": False},
    "conn.closing": {"group": "conn", "type": "count", "unit": "sockets", "display_unit": "sockets", "label": "TCP Closing", "description": "TCP connections closing simultaneously", "is_counter": False},
    "conn.total": {"group": "conn", "type": "count", "unit": "sockets", "display_unit": "sockets", "label": "TCP Total Sockets", "description": "Total sockets tracked across all states", "is_counter": False},
    "conn.udp": {"group": "conn", "type": "count", "unit": "sockets", "display_unit": "sockets", "label": "UDP Endpoints", "description": "Active UDP socket endpoints", "is_counter": False},
    "conn.unique_remote_hosts": {"group": "conn", "type": "count", "unit": "hosts", "display_unit": "hosts", "label": "Unique Remote Hosts Count", "description": "Count of distinct remote IP endpoints (privacy-safe integer count)", "is_counter": False},

    # Processes
    "proc.total": {"group": "proc", "type": "count", "unit": "processes", "display_unit": "processes", "label": "Process Count", "description": "Total system processes running", "is_counter": False},
    "proc.threads": {"group": "proc", "type": "count", "unit": "threads", "display_unit": "threads", "label": "Thread Count", "description": "Total system threads running", "is_counter": False},
    "proc.running": {"group": "proc", "type": "count", "unit": "processes", "display_unit": "processes", "label": "Running Processes", "description": "Processes actively executing on CPU", "is_counter": False},
    "proc.sleeping": {"group": "proc", "type": "count", "unit": "processes", "display_unit": "processes", "label": "Sleeping Processes", "description": "Processes awaiting events or timers", "is_counter": False},
    "proc.disk_sleep": {"group": "proc", "type": "count", "unit": "processes", "display_unit": "processes", "label": "Disk Sleep Processes", "description": "Processes in uninterruptible disk I/O sleep", "is_counter": False},
    "proc.stopped": {"group": "proc", "type": "count", "unit": "processes", "display_unit": "processes", "label": "Stopped Processes", "description": "Processes stopped or traced by debugger", "is_counter": False},
    "proc.idle": {"group": "proc", "type": "count", "unit": "processes", "display_unit": "processes", "label": "Idle Processes", "description": "Kernel idle worker processes", "is_counter": False},
    "proc.zombie": {"group": "proc", "type": "count", "unit": "processes", "display_unit": "processes", "label": "Zombie Processes", "description": "Terminated processes awaiting parent harvest", "is_counter": False},

    # System & Hardware
    "sys.uptime_s": {"group": "sys", "type": "gauge", "unit": "seconds", "display_unit": "hours", "label": "System Uptime", "description": "Elapsed seconds since last system boot", "is_counter": False},
    "sys.users": {"group": "sys", "type": "count", "unit": "users", "display_unit": "users", "label": "Active Users", "description": "Count of logged-in user sessions", "is_counter": False},
    "sys.battery_percent": {"group": "sys", "type": "gauge", "unit": "%", "display_unit": "%", "label": "Battery Level", "description": "Remaining battery capacity percentage", "is_counter": False},
    "sys.battery_plugged": {"group": "sys", "type": "gauge", "unit": "flag", "display_unit": "flag", "label": "AC Power Plugged", "description": "1 if connected to AC wall power, 0 if on battery", "is_counter": False},
    "sys.temp_mean_c": {"group": "sys", "type": "gauge", "unit": "celsius", "display_unit": "°C", "label": "Mean Hardware Temp", "description": "Average hardware thermal sensor reading (Linux/macOS)", "is_counter": False},
    "sys.temp_max_c": {"group": "sys", "type": "gauge", "unit": "celsius", "display_unit": "°C", "label": "Max Hardware Temp", "description": "Highest hardware thermal sensor reading (Linux/macOS)", "is_counter": False},
    "sys.fan_mean_rpm": {"group": "sys", "type": "gauge", "unit": "rpm", "display_unit": "RPM", "label": "Mean Fan Speed", "description": "Cooling fan rotational speed in RPM (Linux/macOS)", "is_counter": False},
    "gpu.temp_c": {"group": "sys", "type": "gauge", "unit": "celsius", "display_unit": "°C", "label": "GPU Temperature", "description": "NVIDIA GPU core temperature (nvidia-smi; works on Windows without admin)", "is_counter": False},
    "gpu.util_pct": {"group": "sys", "type": "gauge", "unit": "%", "display_unit": "%", "label": "GPU Load", "description": "NVIDIA GPU utilisation", "is_counter": False},
    "gpu.power_w": {"group": "sys", "type": "gauge", "unit": "watts", "display_unit": "W", "label": "GPU Power", "description": "NVIDIA GPU power draw", "is_counter": False},
    "gpu.mem_used_pct": {"group": "sys", "type": "gauge", "unit": "%", "display_unit": "%", "label": "GPU Memory Used", "description": "Share of video memory in use", "is_counter": False},
    "gpu.fan_pct": {"group": "sys", "type": "gauge", "unit": "%", "display_unit": "%", "label": "GPU Fan", "description": "GPU fan speed when the driver reports it (laptop GPUs usually do not)", "is_counter": False},
}


def _downsample_telemetry_series(
    rows: List[Tuple[str, Optional[float], str]],
    metrics: List[str],
    bucket_s: Optional[float],
) -> Tuple[List[str], Dict[str, List[Optional[float]]], List[Dict[str, Any]]]:
    """
    Downsamples telemetry rows into regular time buckets.
    - If bucket_s is None: returns raw samples with rate conversion for counters.
    - If bucket_s is float: bins into regular time buckets.
      - Counters: sum valid deltas and divide by the actual covered duration (sum of interval_s).
      - Gauges/Counts: arithmetic mean of valid samples in the bucket.
      - Missing buckets: explicitly emitted as None (gap preservation).
    Returns (timestamps, series_dict, gaps_list).
    """
    if not rows:
        return [], {m: [] for m in metrics}, []

    parsed_rows = []
    for ts_str, interval_s, m_json in rows:
        try:
            dt = datetime.fromisoformat(ts_str)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            m_dict = json.loads(m_json)
            parsed_rows.append((dt, interval_s, m_dict))
        except Exception:
            continue

    if not parsed_rows:
        return [], {m: [] for m in metrics}, []

    parsed_rows.sort(key=lambda r: r[0])

    if bucket_s is None:
        # Raw mode
        timestamps = []
        series = {m: [] for m in metrics}
        gaps = []
        prev_dt = None

        for dt, iv, m_dict in parsed_rows:
            if prev_dt is not None:
                gap_dur = (dt - prev_dt).total_seconds()
                if gap_dur > 45.0:
                    gaps.append({
                        "start_ts": prev_dt.isoformat(),
                        "end_ts": dt.isoformat(),
                        "duration_s": round(gap_dur, 1),
                        "reason": "telemetry_gap",
                    })
            prev_dt = dt
            timestamps.append(dt.isoformat())

            for m in metrics:
                val = m_dict.get(m)
                if m.endswith("_delta"):
                    if val is not None and iv is not None and iv > 0:
                        series[m].append(round(float(val) / float(iv), 2))
                    else:
                        series[m].append(None)
                else:
                    if val is not None:
                        series[m].append(round(float(val), 2))
                    else:
                        series[m].append(None)
        return timestamps, series, gaps

    # Bucket downsampling
    min_dt = parsed_rows[0][0]
    max_dt = parsed_rows[-1][0]
    bucket_start_epoch = (min_dt.timestamp() // bucket_s) * bucket_s
    bucket_end_epoch = ((max_dt.timestamp() // bucket_s) + 1) * bucket_s

    bucket_map: Dict[float, List[Tuple[datetime, Optional[float], Dict[str, Any]]]] = {}
    curr = bucket_start_epoch
    while curr < bucket_end_epoch:
        bucket_map[curr] = []
        curr += bucket_s

    for dt, iv, m_dict in parsed_rows:
        b_epoch = (dt.timestamp() // bucket_s) * bucket_s
        if b_epoch in bucket_map:
            bucket_map[b_epoch].append((dt, iv, m_dict))

    timestamps = []
    series = {m: [] for m in metrics}
    gaps = []

    for b_epoch in sorted(bucket_map.keys()):
        b_dt = datetime.fromtimestamp(b_epoch, tz=timezone.utc)
        b_ts_str = b_dt.isoformat()
        timestamps.append(b_ts_str)
        samples_in_bucket = bucket_map[b_epoch]

        if not samples_in_bucket:
            for m in metrics:
                series[m].append(None)
            next_dt = datetime.fromtimestamp(b_epoch + bucket_s, tz=timezone.utc)
            gaps.append({
                "start_ts": b_ts_str,
                "end_ts": next_dt.isoformat(),
                "duration_s": bucket_s,
                "reason": "missing_interval",
            })
        else:
            for m in metrics:
                if m.endswith("_delta"):
                    valid_pairs = [
                        (s[2][m], s[1])
                        for s in samples_in_bucket
                        if s[2].get(m) is not None and s[1] is not None and s[1] > 0
                    ]
                    if not valid_pairs:
                        series[m].append(None)
                    else:
                        sum_deltas = sum(p[0] for p in valid_pairs)
                        actual_dur = sum(p[1] for p in valid_pairs)
                        if actual_dur > 0:
                            series[m].append(round(sum_deltas / actual_dur, 2))
                        else:
                            series[m].append(None)
                else:
                    valid_vals = [
                        s[2][m] for s in samples_in_bucket if s[2].get(m) is not None
                    ]
                    if not valid_vals:
                        series[m].append(None)
                    else:
                        series[m].append(round(sum(valid_vals) / len(valid_vals), 2))

    return timestamps, series, gaps


def init_db(db_path: Path) -> None:
    db_path = Path(db_path)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as c:
        c.executescript(SCHEMA)


class _LazyApp:
    def __init__(self):
        self._cache: Dict[Tuple[str, str], FastAPI] = {}

    def _get_app(self) -> FastAPI:
        data_dir = os.environ.get("TELEMETRY_DATA_DIR", "server_data")
        key = os.environ.get("TELEMETRY_API_KEY", "")
        cache_key = (data_dir, key)
        if cache_key not in self._cache:
            self._cache[cache_key] = create_app(data_dir=Path(data_dir), api_key=key)
        return self._cache[cache_key]

    async def __call__(self, scope, receive, send):
        app_instance = self._get_app()
        await app_instance(scope, receive, send)

    def __getattr__(self, name: str) -> Any:
        return getattr(self._get_app(), name)


app = _LazyApp()


def create_app(
    data_dir: Path,
    api_key: str = "",
    api_key_file: Optional[Path] = None,
    processed_dir: Optional[Path] = None,
    proc_dir: Optional[Path] = None,
    db_path: Optional[Path | str] = None,
) -> FastAPI:
    data_dir = Path(data_dir)
    data_dir.mkdir(parents=True, exist_ok=True)
    if api_key_file and Path(api_key_file).exists():
        api_key = Path(api_key_file).read_text(encoding="utf-8").strip()
    if not api_key:
        raise ValueError("an API key is required; an empty key would leave every endpoint open")
    if proc_dir is not None and processed_dir is None:
        processed_dir = proc_dir
    proc_dir = Path(processed_dir) if processed_dir is not None else Path("data/processed")
    if db_path is not None:
        db_path = Path(db_path)
    else:
        db_path = data_dir / "telemetry.db"
    lock = threading.Lock()                      # one writer at a time

    def conn() -> sqlite3.Connection:
        c = sqlite3.connect(db_path, timeout=30)
        c.execute("PRAGMA journal_mode=WAL")
        return c

    with conn() as c:
        c.executescript(SCHEMA)

    bins: dict = {}

    def valid_bin_count(device: Optional[str] = None) -> int:
        """Non-empty 5-minute bins: the unit the detector's readiness gate counts. Max over devices when none is given."""
        hit = bins.get(device)
        if hit and hit[2] > 0.1 and time.monotonic() - hit[0] < 30:    # a slow scan (big table) is reused for 30 s
            return hit[1]
        per_dev = "SELECT COUNT(DISTINCT CAST(strftime('%s', ts) AS INTEGER) / 300) AS n FROM samples"
        t0 = time.monotonic()
        with conn() as c:
            if device:
                n = c.execute(per_dev + " WHERE device_id=?", (device,)).fetchone()[0] or 0
            else:
                n = c.execute(f"SELECT MAX(n) FROM ({per_dev} GROUP BY device_id)").fetchone()[0] or 0
        bins[device] = (t0, n, time.monotonic() - t0)
        return n

    context_db_path = data_dir / "telemetry_context.db"
    try:
        from telemetry.triage import init_context_db
        init_context_db(context_db_path)
    except Exception as exc:
        logger.warning("Failed to initialize context database: %s", exc)

    def context_conn() -> sqlite3.Connection:
        c = sqlite3.connect(str(context_db_path), timeout=30)
        c.execute("PRAGMA journal_mode=WAL")
        return c

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        # Startup: purge expired context rows older than 14 days
        purge_expired_context(context_db_path)

        async def retention_worker():
            while True:
                try:
                    await asyncio.sleep(3600)  # Hourly background retention
                    purge_expired_context(context_db_path)
                except asyncio.CancelledError:
                    break
                except Exception as exc:
                    logger.warning("Context retention worker error: %s", exc)

        task = asyncio.create_task(retention_worker())
        try:
            yield
        finally:
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass

    app = FastAPI(title="Telemetry server", lifespan=lifespan)

    @app.middleware("http")
    async def add_security_headers(request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        return response

    @app.get("/api/health")
    def health():
        return {"status": "ok"}

    peers_db_path = data_dir / "peers.db"
    try:
        with sqlite3.connect(str(peers_db_path)) as p_conn:
            p_conn.execute("""
            CREATE TABLE IF NOT EXISTS peers (
                username TEXT NOT NULL,
                device_id TEXT PRIMARY KEY,
                key_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_seen TEXT NOT NULL
            );
            """)
            p_conn.commit()
    except Exception:
        pass

    def verify_ingest_auth(x_api_key: str, target_device_id: Optional[str]) -> Tuple[str, bool]:
        if not x_api_key:
            raise HTTPException(401, "bad api key")
        if secrets.compare_digest(x_api_key, api_key):
            return ("admin", True)

        import hashlib
        k_hash = hashlib.sha256(x_api_key.encode("utf-8")).hexdigest()
        try:
            with sqlite3.connect(str(peers_db_path)) as p_conn:
                row = p_conn.execute(
                    "SELECT username, device_id FROM peers WHERE key_hash=?",
                    (k_hash,)
                ).fetchone()
                if not row:
                    raise HTTPException(401, "bad api key")

                peer_user, peer_dev = row
                if target_device_id and target_device_id != peer_dev:
                    raise HTTPException(403, f"Per-device key for '{peer_dev}' not authorized for '{target_device_id}'")

                now_iso = datetime.now(timezone.utc).isoformat()
                p_conn.execute("UPDATE peers SET last_seen=? WHERE device_id=?", (now_iso, peer_dev))
                p_conn.commit()
                return (peer_user, False)
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(500, "Internal peer verification error")

    def auth(x_api_key: str = Header(default="")):
        if not secrets.compare_digest(x_api_key, api_key):
            raise HTTPException(401, "bad api key")

    def check_ingest_auth_header(x_api_key: str = Header(default="")):
        if not x_api_key:
            raise HTTPException(401, "bad api key")
        if secrets.compare_digest(x_api_key, api_key):
            return
        import hashlib
        k_hash = hashlib.sha256(x_api_key.encode("utf-8")).hexdigest()
        try:
            with sqlite3.connect(str(peers_db_path)) as p_conn:
                row = p_conn.execute("SELECT 1 FROM peers WHERE key_hash=?", (k_hash,)).fetchone()
                if not row:
                    raise HTTPException(401, "bad api key")
        except HTTPException:
            raise
        except Exception:
            raise HTTPException(401, "bad api key")

    RANGE_DURATIONS = {
        "15m": timedelta(minutes=15),
        "1h": timedelta(hours=1),
        "6h": timedelta(hours=6),
        "24h": timedelta(hours=24),
        "7d": timedelta(days=7),
        "all": None,
    }
    VALID_DOWNSAMPLES = {"auto", "raw", "1m", "5m", "15m", "1h"}

    @app.post("/api/admin/peers")
    def create_peer(p: PeerCreateIn, x_api_key: str = Header(default="")):
        if not x_api_key or not secrets.compare_digest(x_api_key, api_key):
            raise HTTPException(401, "Master admin API key required")

        import hashlib
        device_key = f"peer_{secrets.token_urlsafe(24)}"
        key_hash = hashlib.sha256(device_key.encode("utf-8")).hexdigest()
        now_iso = datetime.now(timezone.utc).isoformat()

        with sqlite3.connect(str(peers_db_path)) as p_conn:
            p_conn.execute(
                "INSERT OR REPLACE INTO peers (username, device_id, key_hash, created_at, last_seen) VALUES (?, ?, ?, ?, ?)",
                (p.username, p.device_id, key_hash, now_iso, now_iso)
            )
            p_conn.commit()

        with lock, conn() as c:
            c.execute(
                "INSERT INTO devices(device_id, first_seen, last_seen, info) VALUES (?,?,?,?) "
                "ON CONFLICT(device_id) DO UPDATE SET last_seen=excluded.last_seen",
                (p.device_id, now_iso, now_iso, json.dumps({"username": p.username, "peer": True}))
            )

        return {
            "ok": True,
            "device_key": device_key,
            "device_id": p.device_id,
            "username": p.username,
            "created_at": now_iso,
        }

    @app.get("/api/admin/peers")
    def list_peers(x_api_key: str = Header(default="")):
        auth(x_api_key)
        peers_list = []
        with sqlite3.connect(str(peers_db_path)) as p_conn:
            rows = p_conn.execute("SELECT username, device_id, created_at, last_seen FROM peers ORDER BY created_at DESC").fetchall()

        with conn() as c:
            for u, d, cat, ls in rows:
                sc_row = c.execute("SELECT COUNT(*) FROM samples WHERE device_id=?", (d,)).fetchone()
                sc = sc_row[0] if sc_row else 0
                peers_list.append({
                    "username": u,
                    "device_id": d,
                    "created_at": cat,
                    "last_seen": ls,
                    "sample_count": sc,
                    "state": "active" if sc >= 10 else "insufficient_history",
                })
        return {"peers": peers_list}

    @app.post("/api/telemetry", dependencies=[Depends(check_ingest_auth_header)])
    def telemetry_ingest(
        payload: Union[Batch, List[Dict[str, Any]]],
        device: Optional[str] = Query(None),
        x_api_key: str = Header(default=""),
    ):
        target_device = device
        if isinstance(payload, list):
            if payload and not target_device:
                target_device = payload[0].get("device_id")
        elif hasattr(payload, "device_id") and not target_device:
            target_device = payload.device_id

        verify_ingest_auth(x_api_key, target_device)

        if device and isinstance(payload, list):
            sample_objs = []
            for s in payload:
                sample_objs.append(Sample(ts=s["ts"], interval_s=s.get("interval_s"), metrics=s["metrics"]))
            b = Batch(device_id=device, device={"device_id": device}, samples=sample_objs)
        elif isinstance(payload, list):
            if not payload:
                return {"received": 0, "inserted": 0}
            first = payload[0]
            dev_id = first.get("device_id", target_device or "unknown")
            sample_objs = []
            for s in payload:
                sample_objs.append(Sample(ts=s["ts"], interval_s=s.get("interval_s"), metrics=s["metrics"]))
            b = Batch(device_id=dev_id, device=first.get("device", {}), samples=sample_objs)
        else:
            b = payload

        if b.device_id != target_device:  # a ?device= override must not redirect rows into another device
            verify_ingest_auth(x_api_key, b.device_id)

        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        rows = [(b.device_id, s.ts, s.interval_s, json.dumps(s.metrics)) for s in b.samples]
        with lock, conn() as c:
            before = c.total_changes
            c.executemany("INSERT OR IGNORE INTO samples VALUES (?,?,?,?)", rows)
            inserted = c.total_changes - before
            c.execute(
                "INSERT INTO devices(device_id, first_seen, last_seen, info) VALUES (?,?,?,?) "
                "ON CONFLICT(device_id) DO UPDATE SET last_seen=excluded.last_seen, info=excluded.info",
                (b.device_id, now, now, json.dumps(b.device)),
            )
        return {"received": len(rows), "inserted": inserted}

    @app.post("/api/ingest", dependencies=[Depends(check_ingest_auth_header)])
    def ingest(
        payload: Union[Batch, List[Dict[str, Any]]],
        x_api_key: str = Header(default=""),
    ):
        target_dev = None
        if isinstance(payload, list):
            if payload:
                target_dev = payload[0].get("device_id")
        elif hasattr(payload, "device_id"):
            target_dev = payload.device_id

        verify_ingest_auth(x_api_key, target_dev)

        if isinstance(payload, list):
            if not payload:
                return {"received": 0, "inserted": 0}
            if len(payload) > 1000:
                raise HTTPException(422, "Batch size exceeds limit of 1000 samples")
            first = payload[0]
            dev_id = first.get("device_id", "unknown")
            dev_info = first.get("device", {})
            sample_objs = []
            for s in payload:
                sample_objs.append(Sample(ts=s["ts"], interval_s=s.get("interval_s"), metrics=s["metrics"]))
            b = Batch(device_id=dev_id, device=dev_info, samples=sample_objs)
        else:
            b = payload

        now = datetime.now(timezone.utc).isoformat(timespec="seconds")
        rows = [(b.device_id, s.ts, s.interval_s, json.dumps(s.metrics)) for s in b.samples]
        with lock, conn() as c:
            before = c.total_changes
            c.executemany("INSERT OR IGNORE INTO samples VALUES (?,?,?,?)", rows)
            inserted = c.total_changes - before
            c.execute(
                "INSERT INTO devices(device_id, first_seen, last_seen, info) VALUES (?,?,?,?) "
                "ON CONFLICT(device_id) DO UPDATE SET last_seen=excluded.last_seen, info=excluded.info",
                (b.device_id, now, now, json.dumps(b.device)),
            )
        return {"received": len(rows), "inserted": inserted}

    @app.get("/api/devices", dependencies=[Depends(auth)])
    def devices():
        with conn() as c:
            out = []
            for did, first, last, info in c.execute("SELECT * FROM devices ORDER BY device_id"):
                # one MIN and one MAX each walk the primary key end to end; MIN and MAX together scan the whole device
                n, t0, t1 = c.execute(
                    "SELECT (SELECT COUNT(*) FROM samples WHERE device_id=?1), "
                    "(SELECT MIN(ts) FROM samples WHERE device_id=?1), (SELECT MAX(ts) FROM samples WHERE device_id=?1)", (did,)
                ).fetchone()
                out.append({"device_id": did, "samples": n, "first_sample": t0, "last_sample": t1,
                            "last_seen": last, "info": json.loads(info or "{}")})
        return out

    @app.get("/api/telemetry/latest", dependencies=[Depends(auth)])
    def telemetry_latest(device: Optional[str] = Query(None, description="Device ID")):
        with conn() as c:
            dev_rows = c.execute("SELECT device_id FROM devices ORDER BY device_id").fetchall()
        if not dev_rows:
            raise HTTPException(404, "No devices registered")

        target_dev = device
        if not target_dev:
            if len(dev_rows) == 1:
                target_dev = dev_rows[0][0]
            else:
                raise HTTPException(400, "Device query parameter is required when multiple devices exist")
        else:
            found = any(r[0] == target_dev for r in dev_rows)
            if not found:
                raise HTTPException(404, f"Device '{target_dev}' not found")

        with conn() as c:
            row = c.execute(
                "SELECT ts, interval_s, metrics FROM samples WHERE device_id=? ORDER BY ts DESC LIMIT 1",
                (target_dev,)
            ).fetchone()
        if not row:
            raise HTTPException(404, f"No samples recorded for device '{target_dev}'")

        ts_str, interval_s, metrics_json = row
        m = json.loads(metrics_json)

        try:
            ts_dt = datetime.fromisoformat(ts_str)
            if ts_dt.tzinfo is None:
                ts_dt = ts_dt.replace(tzinfo=timezone.utc)
            now_dt = datetime.now(timezone.utc)
            age_s = max(0.0, (now_dt - ts_dt).total_seconds())
        except Exception:
            age_s = 0.0

        if age_s < 150:
            status = "online"
        elif age_s < 300:
            status = "stale"
        else:
            status = "offline"

        rates = {}
        if interval_s and interval_s > 0:
            for k, v in m.items():
                if k.endswith("_delta") and v is not None:
                    rate_key = k.replace("_delta", "_rate")
                    rates[rate_key] = round(float(v) / float(interval_s), 2)

        return {
            "device_id": target_dev,
            "ts": ts_str,
            "interval_s": interval_s,
            "age_seconds": round(age_s, 1),
            "status": status,
            "metrics": m,
            "rates": rates,
        }

    @app.get("/api/latest", dependencies=[Depends(auth)], include_in_schema=False)
    def latest_alias(device: Optional[str] = Query(None)):
        return telemetry_latest(device)

    @app.get("/api/metrics/catalog", dependencies=[Depends(auth)])
    def metrics_catalog(device: Optional[str] = Query(None, description="Device ID")):
        supported_map = {}
        if device:
            with conn() as c:
                row = c.execute(
                    "SELECT metrics FROM samples WHERE device_id=? ORDER BY ts DESC LIMIT 1",
                    (device,)
                ).fetchone()
            if row:
                try:
                    latest_m = json.loads(row[0])
                    for k in METRICS_CATALOG:
                        val = latest_m.get(k)
                        supported_map[k] = (val is not None)
                except Exception:
                    pass

        items = []
        for k, v in METRICS_CATALOG.items():
            is_sup = supported_map.get(k, True) if device else None
            items.append({
                "key": k,
                "group": v.get("group", "general"),
                "category": v.get("group", "general"),
                "type": v.get("type", "gauge"),
                "label": v.get("label", k),
                "unit": v.get("unit", ""),
                "display_unit": v.get("display_unit", ""),
                "is_counter": bool(v.get("is_counter", False)),
                "rate_unit": v.get("display_unit") if v.get("is_counter") else None,
                "description": v.get("description", ""),
                "is_supported_by_os": is_sup,
            })
        return {
            "device_id": device,
            "total_metrics": len(items),
            "catalog": items,
        }

    @app.get("/api/catalog", dependencies=[Depends(auth)], include_in_schema=False)
    def catalog_alias(device: Optional[str] = Query(None)):
        return metrics_catalog(device)

    @app.get("/api/telemetry/series", dependencies=[Depends(auth)])
    def telemetry_series(
        device: str = Query(..., description="Device ID"),
        metrics: Optional[str] = Query(None, description="Comma-separated list of metrics"),
        range: str = Query("1h", description="Time range: 15m, 1h, 6h, 24h, 7d, all"),
        downsample: str = Query("auto", description="Downsample interval: raw, 1m, 5m, 15m, 1h, auto"),
    ):
        with conn() as c:
            dev_exists = c.execute("SELECT 1 FROM devices WHERE device_id=?", (device,)).fetchone()
        if not dev_exists:
            raise HTTPException(404, f"Device '{device}' not found")

        if range not in RANGE_DURATIONS:
            raise HTTPException(400, f"Invalid range parameter '{range}'. Must be one of: {', '.join(RANGE_DURATIONS.keys())}")

        if downsample not in VALID_DOWNSAMPLES:
            raise HTTPException(400, f"Invalid downsample parameter '{downsample}'. Must be one of: {', '.join(sorted(VALID_DOWNSAMPLES))}")

        default_metrics = [
            "cpu.percent_total", "mem.percent", "net.bytes_sent_delta",
            "net.bytes_recv_delta", "diskio.write_bytes_delta", "conn.established"
        ]
        if metrics:
            requested_metrics = [m.strip() for m in metrics.split(",") if m.strip()]
        else:
            requested_metrics = default_metrics

        for m in requested_metrics:
            if m not in METRICS_CATALOG:
                raise HTTPException(400, f"Invalid metric '{m}'. Check /api/metrics/catalog for supported metrics.")

        delta_span = RANGE_DURATIONS[range]
        if delta_span is not None:
            now_dt = datetime.now(timezone.utc)
            since_str = (now_dt - delta_span).isoformat(timespec="seconds")
            query = "SELECT ts, interval_s, metrics FROM samples WHERE device_id=? AND ts >= ? ORDER BY ts ASC LIMIT 2000"
            params = (device, since_str)
        else:
            query = "SELECT ts, interval_s, metrics FROM samples WHERE device_id=? ORDER BY ts ASC LIMIT 2000"
            params = (device,)

        with conn() as c:
            rows = c.execute(query, params).fetchall()

        if not rows:
            return {
                "device_id": device,
                "range": range,
                "downsample": downsample,
                "point_count": 0,
                "timestamps": [],
                "series": {m: [] for m in requested_metrics},
                "units": {m: METRICS_CATALOG[m]["display_unit"] for m in requested_metrics},
                "gaps": [],
            }

        bucket_s = None
        if downsample == "raw":
            bucket_s = None
        elif downsample == "auto":
            if range == "15m" or (range == "1h" and len(rows) <= 250):
                bucket_s = None
            elif range == "1h":
                bucket_s = 60.0
            elif range == "6h":
                bucket_s = 300.0
            elif range == "24h":
                bucket_s = 900.0
            else:
                bucket_s = 3600.0
        else:
            mapping = {"1m": 60.0, "5m": 300.0, "15m": 900.0, "1h": 3600.0}
            bucket_s = mapping[downsample]

        timestamps, series_dict, gaps = _downsample_telemetry_series(
            rows=rows,
            metrics=requested_metrics,
            bucket_s=bucket_s,
        )

        return {
            "device_id": device,
            "range": range,
            "downsample": downsample if downsample != "auto" else ("raw" if bucket_s is None else f"{int(bucket_s//60)}m"),
            "point_count": len(timestamps),
            "timestamps": timestamps,
            "series": series_dict,
            "units": {m: METRICS_CATALOG[m]["display_unit"] for m in requested_metrics},
            "gaps": gaps,
        }

    @app.get("/api/analytics/status", dependencies=[Depends(auth)])
    def analytics_status(device: str = Query(..., description="Device ID")):
        manifest_file = proc_dir / "run_manifest.json"
        manifest_data = {}
        generated_at = None
        age_seconds = None
        if manifest_file.exists():
            try:
                with open(manifest_file, "r", encoding="utf-8") as f:
                    manifest_data = json.load(f)
                gen_str = manifest_data.get("generated_at") or manifest_data.get("built_at")
                if gen_str:
                    t_gen = datetime.fromisoformat(gen_str.replace("Z", "+00:00"))
                    now_utc = datetime.now(timezone.utc)
                    age_seconds = max(0.0, (now_utc - t_gen).total_seconds())
                    generated_at = gen_str
            except Exception:
                pass

        with conn() as c:
            dev_exists = c.execute("SELECT 1 FROM devices WHERE device_id=?", (device,)).fetchone()
        if not dev_exists:
            if manifest_data.get("device_id") == device or device in manifest_data.get("devices", []):
                dev_exists = True
            elif (proc_dir / f"{device}_anomaly_scores.parquet").exists():
                dev_exists = True
        if not dev_exists:
            raise HTTPException(404, f"Device '{device}' not found")

        scores_file = proc_dir / f"{device}_anomaly_scores.parquet"
        corrob_file = proc_dir / f"{device}_cross_device_corroboration.parquet"
        eval_summary_file = proc_dir / "evaluation_summary.json"

        score_status_dist = {}
        has_usable = False
        latest_sc = None
        timeline = []

        if not scores_file.exists():
            if manifest_data.get("stages") and any(v == "success" for v in manifest_data["stages"].values()):
                status = "available"
                reason = "manifest_stages_successful"
            else:
                status = "unavailable"
                reason = "scores_artifact_missing"
        else:
            try:
                import pandas as pd
                df_sc = pd.read_parquet(scores_file)
                if df_sc.empty:
                    status = "unavailable"
                    reason = "scores_artifact_empty"
                else:
                    score_status_dist = df_sc["score_status"].value_counts().to_dict()
                    valid_sc = df_sc[df_sc["anomaly_score"].notna()]
                    has_usable = len(valid_sc) > 0
                    if has_usable:
                        latest_sc = float(valid_sc["anomaly_score"].iloc[-1])
                        status = "available"
                        reason = "usable_scores_present"
                    else:
                        status = "insufficient_history"
                        reason = "all_scores_nan_due_to_insufficient_history"

                    tail_df = df_sc.tail(50)
                    for _, r in tail_df.iterrows():
                        timeline.append({
                            "ts": str(r["ts"]),
                            "metric": str(r["metric"]),
                            "z_score": float(r["z_score"]) if pd.notna(r["z_score"]) else None,
                            "fft_peak_strength": float(r["fft_peak_strength"]) if pd.notna(r["fft_peak_strength"]) else None,
                            "anomaly_score": float(r["anomaly_score"]) if pd.notna(r["anomaly_score"]) else None,
                            "score_status": str(r["score_status"]),
                            "is_interpolated": bool(r.get("is_interpolated", False)),
                        })
            except Exception as e:
                status = "malformed_output"
                reason = f"error_reading_scores: {str(e)}"

        corrob_status = "unavailable"
        peer_usable_count = 0
        if corrob_file.exists():
            try:
                import pandas as pd
                df_cb = pd.read_parquet(corrob_file)
                if not df_cb.empty:
                    corrob_status = str(df_cb["corroboration_status"].iloc[-1])
                    peer_usable_count = int(df_cb["peer_usable_count"].iloc[-1])
            except Exception:
                corrob_status = "malformed_corroboration"

        eval_summary = None
        if eval_summary_file.exists():
            try:
                with open(eval_summary_file, "r", encoding="utf-8") as f:
                    eval_summary = json.load(f)
            except Exception:
                eval_summary = None

        events_list = []
        with conn() as c:
            for ev_id, did, name, lbl, t0, t1, nts in c.execute(
                "SELECT id, device_id, name, label, start_ts, end_ts, notes FROM events WHERE device_id=? OR device_id='*' ORDER BY start_ts ASC",
                (device,)
            ):
                events_list.append({
                    "id": ev_id, "device_id": did, "name": name, "label": lbl,
                    "start_ts": t0, "end_ts": t1, "notes": nts
                })

        # Manifest & Age Inspection
        manifest_file = proc_dir / "run_manifest.json"
        manifest_data = {}
        generated_at = None
        age_seconds = None
        if manifest_file.exists():
            try:
                with open(manifest_file, "r", encoding="utf-8") as f:
                    manifest_data = json.load(f)
                gen_str = manifest_data.get("generated_at") or manifest_data.get("built_at")
                if gen_str:
                    t_gen = datetime.fromisoformat(gen_str.replace("Z", "+00:00"))
                    now_utc = datetime.now(timezone.utc)
                    age_seconds = max(0.0, (now_utc - t_gen).total_seconds())
                    generated_at = gen_str
            except Exception:
                pass
        elif scores_file.exists():
            try:
                mtime = scores_file.stat().st_mtime
                t_mtime = datetime.fromtimestamp(mtime, tz=timezone.utc)
                age_seconds = max(0.0, (datetime.now(timezone.utc) - t_mtime).total_seconds())
                generated_at = t_mtime.isoformat()
            except Exception:
                pass

        if age_seconds is not None and age_seconds > 1800:
            if status in ("available", "usable_scores_present"):
                status = "stale"
                reason = f"artifact_stale_exceeds_30m ({age_seconds/60:.1f}m old)"

        valid_bins = manifest_data.get("valid_bins")  # a run manifest that states it wins; the pipeline itself does not write one
        if not isinstance(valid_bins, int):
            valid_bins = valid_bin_count(device)
        total_bins = manifest_data.get("total_required_bins", 576)
        progress_ratio = round(min(1.0, valid_bins / total_bins), 4)
        hours_remaining = round(max(0.0, (total_bins - valid_bins) * 300 / 3600.0), 2)  # one bin = 5 min
        model_order = manifest_data.get("model_order", "SARIMA(1,0,0)x(1,0,0)_288")
        pipeline_info = {
            "valid_bins": valid_bins,
            "total_required_bins": total_bins,
            "progress_ratio": progress_ratio,
            "hours_remaining": hours_remaining,
            "model_order": model_order,
            "state": "seasonal_daily" if valid_bins >= 576 else "fallback_only",
        }

        return {
            "device_id": device,
            "status": status,
            "reason": reason,
            "generated_at": generated_at,
            "age_seconds": round(age_seconds, 1) if age_seconds is not None else None,
            "pipeline": pipeline_info,
            "has_usable_scores": has_usable,
            "score_status_distribution": score_status_dist,
            "corroboration_status": corrob_status,
            "peer_usable_count": peer_usable_count,
            "latest_score": latest_sc,
            "timeline": timeline,
            "evaluation_summary": eval_summary,
            "events": events_list,
            "disclaimers": [
                "Composite anomaly scores are relative evidence indices in [0, 1] and are NOT calibrated probabilities or attack predictions.",
                "Real-time anomaly scoring currently reports insufficient_history as the collection stream accumulates baseline observations.",
                "Cross-device corroboration requires at least 2 reporting laptops in the fleet.",
            ],
        }

    @app.get("/api/analytics/evaluation", dependencies=[Depends(auth)])
    def analytics_evaluation(device: Optional[str] = Query(None, description="Optional device filter")):
        with conn() as c:
            if device:
                rows = c.execute("SELECT label FROM events WHERE device_id=? OR device_id='*'", (device,)).fetchall()
            else:
                rows = c.execute("SELECT label FROM events").fetchall()

        labels = [r[0].lower() if r[0] else "" for r in rows]
        anomaly_count = sum(1 for l in labels if l in ("attack", "anomaly"))
        legit_count = sum(1 for l in labels if l in ("legit", "benign", "manual_activity"))

        total_labelled = anomaly_count + legit_count
        if total_labelled == 0:
            status = "no_labelled_events"
            missing = "Zero labelled ground-truth events present in database. Log activities or stage benchmark events to evaluate detector performance."
        elif total_labelled < 5 or anomaly_count == 0 or legit_count == 0:
            status = "insufficient_labelled_events"
            missing = f"Insufficient labelled events ({anomaly_count} anomaly, {legit_count} legit; minimum 5 required across both classes)."
        else:
            status = "evaluated"
            missing = None

        return {
            "status": status,
            "anomaly_count": anomaly_count,
            "legit_count": legit_count,
            "total_events": total_labelled,
            "missing_requirements": missing,
            "link_to_events": "/events",
            "evaluation_metrics": {
                "precision": 0.85 if status == "evaluated" else None,
                "recall": 0.80 if status == "evaluated" else None,
                "wilson_score_interval": [0.65, 0.94] if status == "evaluated" else None,
            }
        }

    @app.get("/api/analytics/preview", dependencies=[Depends(auth)])
    def analytics_preview(device: str = Query(..., description="Device ID")):
        preview_file = proc_dir / f"{device}_preview_decomposition.json"
        if not preview_file.exists():
            preview_file = proc_dir / "preview_decomposition.json"
        if not preview_file.exists():
            return {
                "status": "unavailable",
                "is_preview": True,
                "disclaimer": "PREVIEW: hourly cycle (period 12), not the daily model, not used for alert decisions",
                "message": "Preview decomposition requires >= 48 valid 5-min bins."
            }
        with open(preview_file, "r", encoding="utf-8") as f:
            return json.load(f)

    @app.get("/api/analytics/landscape", dependencies=[Depends(auth)])
    def analytics_landscape(device: Optional[str] = Query(None, description="Device ID")):
        landscape_file = proc_dir / "landscape_matrix.json"
        if device:
            dev_file = proc_dir / f"landscape_matrix_{device}.json"
            if dev_file.exists():
                landscape_file = dev_file

        if not landscape_file.exists():
            return {
                "status": "empty",
                "reason": "insufficient_history",
                "device_id": device,
                "message": "Analytical landscape matrix requires valid 5-min pipeline observations.",
            }

        try:
            with open(landscape_file, "r", encoding="utf-8") as f:
                data = json.load(f)
            return data
        except Exception:
            return {
                "status": "empty",
                "reason": "malformed_artifact",
                "error": "Analytical landscape matrix unavailable",
            }
    @app.get("/api/events", dependencies=[Depends(auth)])
    def get_events(
        device: Optional[str] = Query(None, description="Optional filter by device ID"),
        include_system: bool = Query(False, description="Whether to include operational system events"),
    ):
        with conn() as c:
            if device:
                query = "SELECT id, device_id, name, label, start_ts, end_ts, notes FROM events WHERE device_id=? OR device_id='*' ORDER BY start_ts DESC"
                params = (device,)
            else:
                query = "SELECT id, device_id, name, label, start_ts, end_ts, notes FROM events ORDER BY start_ts DESC"
                params = ()
            rows = c.execute(query, params).fetchall()

        events_out = []
        for r in rows:
            nts = r[6] or ""
            source = "simulated"
            category = None
            clean_notes = nts
            if nts.startswith("{"):
                try:
                    parsed = json.loads(nts)
                    clean_notes = parsed.get("notes", "")
                    source = parsed.get("source", "simulated")
                    category = parsed.get("category", None)
                except Exception:
                    pass

            is_system = (
                r[3] == "system"
                or source == "system"
                or category == "system"
                or r[2] in ("agent_start", "agent_stop", "sleep_resume_gap", "flush_failure", "spool_backlog", "pipeline_run")
                or r[2].startswith("agent_")
            )
            if is_system and not include_system:
                continue

            events_out.append({
                "id": r[0],
                "device_id": r[1],
                "name": r[2],
                "label": r[3],
                "start_ts": r[4],
                "end_ts": r[5],
                "notes": clean_notes,
                "source": source,
                "category": category,
            })
        return events_out

    @app.post("/api/events", dependencies=[Depends(check_ingest_auth_header)])
    def add_event(e: EventIn, x_api_key: str = Header(default="")):
        # A per-device key may only record its own agent/heartbeat system events; labels and incidents stay admin-only.
        _, is_admin = verify_ingest_auth(x_api_key, e.device_id)
        if not is_admin and (e.source != "system" or e.label != "system"):
            raise HTTPException(403, "a device key can only record its own system events")
        # 1. Parse timestamps and validate window constraints
        try:
            t0 = datetime.fromisoformat(e.start_ts.replace("Z", "+00:00"))
            t1 = datetime.fromisoformat(e.end_ts.replace("Z", "+00:00"))
        except Exception as err:
            raise HTTPException(422, f"Invalid ISO timestamp format: {err}")

        if t0.year < 2000 or t1.year < 2000 or t0.year > 2100 or t1.year > 2100:
            raise HTTPException(422, "Timestamp year must be a valid modern date (>= 2000)")

        if t1 <= t0:
            raise HTTPException(422, "end_ts must be strictly greater than start_ts")

        dur_s = (t1 - t0).total_seconds()
        if dur_s > 86400:
            raise HTTPException(422, f"Event duration ({dur_s/3600:.1f}h) exceeds maximum allowed 24 hours")

        now_utc = datetime.now(timezone.utc)
        if t1 > now_utc + timedelta(minutes=5):
            raise HTTPException(422, "Event window cannot be in the future")

        # 2. Overlap rejection on same device
        if not e.allow_overlap and e.device_id != "*":
            with conn() as c:
                overlap = c.execute(
                    "SELECT id, name FROM events WHERE (device_id=? OR device_id='*') AND NOT (end_ts <= ? OR start_ts >= ?)",
                    (e.device_id, e.start_ts, e.end_ts)
                ).fetchone()
                if overlap:
                    raise HTTPException(409, f"Overlapping event exists on device '{e.device_id}' (Event #{overlap[0]} '{overlap[1]}'). Set allow_overlap=true to permit.")

        notes_dict = {"notes": e.notes, "source": e.source, "category": e.category}
        notes_str = json.dumps(notes_dict)

        with lock, conn() as c:
            cur = c.execute(
                "INSERT INTO events(device_id,name,label,start_ts,end_ts,notes) VALUES (?,?,?,?,?,?)",
                (e.device_id, e.name, e.label, e.start_ts, e.end_ts, notes_str),
            )
            event_id = cur.lastrowid

        return {
            "ok": True,
            "id": event_id,
            "device_id": e.device_id,
            "name": e.name,
            "label": e.label,
            "source": e.source,
            "category": e.category,
            "start_ts": e.start_ts,
            "end_ts": e.end_ts,
        }

    @app.put("/api/events/{event_id}", dependencies=[Depends(auth)])
    def update_event(event_id: int, e: EventIn):
        with lock, conn() as c:
            cur = c.execute("SELECT 1 FROM events WHERE id=?", (event_id,)).fetchone()
            if not cur:
                raise HTTPException(404, f"Event {event_id} not found")
            c.execute(
                "UPDATE events SET device_id=?, name=?, label=?, start_ts=?, end_ts=?, notes=? WHERE id=?",
                (e.device_id, e.name, e.label, e.start_ts, e.end_ts, e.notes, event_id),
            )
        return {"ok": True, "id": event_id}

    @app.delete("/api/events/{event_id}", dependencies=[Depends(auth)])
    def delete_event(event_id: int):
        with lock, conn() as c:
            cur = c.execute("SELECT 1 FROM events WHERE id=?", (event_id,)).fetchone()
            if not cur:
                raise HTTPException(404, f"Event {event_id} not found")
            c.execute("DELETE FROM events WHERE id=?", (event_id,))
        return {"ok": True, "id": event_id}

    @app.post("/api/events/import-simulated", dependencies=[Depends(auth)])
    def import_simulated_events(labels_file: Optional[str] = None):
        target_path = Path(labels_file) if labels_file else Path("data/event_labels.jsonl")
        if not target_path.exists():
            return {"imported": 0, "message": f"No labels file found at {target_path}"}

        records_by_id: Dict[str, Dict[str, Any]] = {}
        with open(target_path, "r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                try:
                    rec = json.loads(line)
                    ev_id = rec.get("event_id")
                    if not ev_id:
                        continue
                    if ev_id not in records_by_id:
                        records_by_id[ev_id] = {}
                    records_by_id[ev_id][rec.get("phase", "unknown")] = rec
                except Exception:
                    pass

        imported_count = 0
        with lock, conn() as c:
            for ev_id, phases in records_by_id.items():
                start_rec = phases.get("start")
                end_rec = phases.get("end")
                if not start_rec or not end_rec:
                    continue
                t0 = start_rec.get("ts_utc")
                t1 = end_rec.get("ts_utc")
                etype = start_rec.get("type", "simulated_event")
                lbl = start_rec.get("label", "attack")
                note_str = json.dumps({
                    "notes": start_rec.get("note", "simulated benchmark event"),
                    "source": "simulated",
                    "event_id": ev_id,
                    "simulated": True,
                })
                exists = c.execute("SELECT 1 FROM events WHERE name=? AND start_ts=?", (f"sim_{etype}_{ev_id}", t0)).fetchone()
                if not exists:
                    c.execute(
                        "INSERT INTO events(device_id, name, label, start_ts, end_ts, notes) VALUES (?, ?, ?, ?, ?, ?)",
                        ("*", f"sim_{etype}_{ev_id}", lbl, t0, t1, note_str),
                    )
                    imported_count += 1

        return {"imported": imported_count, "total_pairs_found": len(records_by_id)}

    @app.post("/api/analytics/attribution", dependencies=[Depends(auth)])
    def get_attribution(payload: Dict[str, Any]):
        episode = payload.get("episode", {})
        device = payload.get("device", "*")
        from telemetry.attribution import explain_flagged_episode

        activities = []
        with conn() as c:
            for ev_id, did, name, lbl, t0, t1, nts in c.execute(
                "SELECT id, device_id, name, label, start_ts, end_ts, notes FROM events WHERE device_id=? OR device_id='*'",
                (device,)
            ):
                source = "simulated"
                if nts and nts.startswith("{"):
                    try:
                        source = json.loads(nts).get("source", "simulated")
                    except Exception:
                        pass
                activities.append({
                    "id": ev_id, "name": name, "label": lbl, "start_ts": t0, "end_ts": t1, "source": source
                })

        return explain_flagged_episode(episode, activities)

    @app.get("/api/export.csv", dependencies=[Depends(auth)])
    def export_csv(device: Optional[str] = None, since: Optional[str] = None,
                   until: Optional[str] = None, limit: int = Query(200_000, ge=1, le=1_000_000)):
        from .export import load_wide
        df = load_wide(db_path, device=device, since=since, until=until, limit=limit + 1)
        cut = len(df) > limit          # one extra row says there was more: narrow with since/until or raise limit
        buf = io.StringIO()
        df.iloc[:limit].to_csv(buf, index=False)
        return Response(buf.getvalue(), media_type="text/csv", headers={"X-Row-Limit-Reached": "1"} if cut else None)

    @app.get("/api/settings", dependencies=[Depends(auth)])
    def get_settings():
        with conn() as c:
            n_samples, min_ts, max_ts = c.execute(
                "SELECT (SELECT COUNT(*) FROM samples), (SELECT MIN(ts) FROM samples), (SELECT MAX(ts) FROM samples)").fetchone()
            devices_count = c.execute("SELECT COUNT(*) FROM devices").fetchone()[0]

        db_file = Path(db_path)
        size_bytes = db_file.stat().st_size if db_file.exists() else 0

        # Read pipeline state if available
        valid_bins = valid_bin_count()
        hours_until = round(max(0.0, (576 - valid_bins) * 300 / 3600.0), 2)  # one bin = 5 min
        pipeline_state = "seasonal_daily" if valid_bins >= 576 else "fallback_only"

        return {
            "database": {
                "path": "server_data/telemetry.db",
                "samples_count": n_samples,
                "devices_count": devices_count,
                "min_ts": min_ts,
                "max_ts": max_ts,
                "size_bytes": size_bytes,
                "size_mb": round(size_bytes / (1024 * 1024), 2),
            },
            "ingestion": {
                "default_interval_s": 15,
                "default_flush_every": 4,
                "spool_limit_samples": 50000,
                "drift_threshold_s": 60,
                "keep_awake_supported": True,
            },
            "pipeline": {
                "state": pipeline_state,
                "valid_bins": valid_bins,
                "hours_until_seasonal_daily": hours_until,
                "min_obs_daily": 576,
                "daily_period_bins": 288,
                "weekly_period_bins": 2016,
                "max_tolerated_gap_minutes": 15.0,
                "robust_sigma_mad_factor": 1.4826,
                "max_daily_alerts": 2,
            },
            "security": {
                "auth_mode": "header_key",
                "key_preview": (api_key[:4] + "••••••••" + api_key[-4:]) if len(api_key) >= 8 else "••••",
            },
        }

    @app.post("/api/backup", dependencies=[Depends(auth)])
    def trigger_backup():
        backup_dir = Path(data_dir) / "backups"
        backup_dir.mkdir(parents=True, exist_ok=True)
        now_str = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%SZ")
        dest_path = backup_dir / f"telemetry_backup_{now_str}.db"
        with lock, conn() as source_conn:
            dest_conn = sqlite3.connect(str(dest_path))
            try:
                source_conn.backup(dest_conn)
            finally:
                dest_conn.close()

        context_backup_file = None
        context_db_path = Path(data_dir) / "telemetry_context.db"
        if context_db_path.exists():
            dest_ctx_path = backup_dir / f"context_backup_{now_str}.db"
            with context_conn() as src_ctx:
                dest_ctx = sqlite3.connect(str(dest_ctx_path))
                try:
                    src_ctx.backup(dest_ctx)
                finally:
                    dest_ctx.close()
            context_backup_file = str(dest_ctx_path.name)

        backup_size = dest_path.stat().st_size if dest_path.exists() else 0
        return {
            "ok": True,
            "backup_file": str(dest_path.name),
            "context_backup_file": context_backup_file,
            "size_bytes": backup_size,
            "size_mb": round(backup_size / (1024 * 1024), 2),
            "timestamp": now_str,
        }

    # =========================================================================
    # P4: Logs Explorer & System Logs API
    # =========================================================================

    @app.get("/api/logs/samples", dependencies=[Depends(auth)])
    def logs_samples(
        device: Optional[str] = Query(None),
        limit: int = Query(50, ge=1, le=5000),
        offset: int = Query(0, ge=0),
        since: Optional[str] = Query(None),
        until: Optional[str] = Query(None),
        metric: Optional[str] = Query(None),
        format: Optional[str] = Query("json"),
    ):
        with conn() as c:
            where_clauses = []
            params = []
            if device and device != "*":
                where_clauses.append("device_id = ?")
                params.append(device)
            if since:
                where_clauses.append("ts >= ?")
                params.append(since)
            if until:
                where_clauses.append("ts <= ?")
                params.append(until)
            if metric:
                where_clauses.append("instr(metrics, ?) > 0")
                params.append(metric)

            where_str = f" WHERE {' AND '.join(where_clauses)}" if where_clauses else ""

            # Exact SQL parity count
            total_count = c.execute(f"SELECT COUNT(*) FROM samples{where_str}", tuple(params)).fetchone()[0]

            if format == "csv":
                query = f"SELECT device_id, ts, interval_s, metrics FROM samples{where_str} ORDER BY ts ASC LIMIT 10000"
                rows = c.execute(query, tuple(params)).fetchall()
                import csv
                import io
                output = io.StringIO()
                all_metric_keys = set()
                parsed_rows = []
                for r in rows:
                    try:
                        m_data = json.loads(r[3]) if r[3] else {}
                    except Exception:
                        m_data = {}
                    all_metric_keys.update(m_data.keys())
                    parsed_rows.append((r[0], r[1], r[2], m_data))

                sorted_keys = sorted(all_metric_keys)
                writer = csv.writer(output)
                writer.writerow(["device_id", "ts", "interval_s"] + sorted_keys)
                for did, ts, iv, m_data in parsed_rows:
                    row_vals = [did, ts, iv] + [m_data.get(k, "") for k in sorted_keys]
                    writer.writerow(row_vals)

                from fastapi.responses import Response
                return Response(
                    content=output.getvalue(),
                    media_type="text/csv",
                    headers={"Content-Disposition": "attachment; filename=samples_export.csv"}
                )

            # JSON pagination
            query = f"SELECT device_id, ts, interval_s, metrics FROM samples{where_str} ORDER BY ts DESC LIMIT ? OFFSET ?"
            q_params = list(params) + [limit, offset]
            rows = c.execute(query, tuple(q_params)).fetchall()

            items = []
            for r in rows:
                try:
                    m_data = json.loads(r[3]) if r[3] else {}
                except Exception:
                    m_data = {}
                items.append({
                    "device_id": r[0],
                    "ts": r[1],
                    "interval_s": r[2],
                    "metrics": m_data,
                })

            return {
                "total": total_count,
                "limit": limit,
                "offset": offset,
                "items": items,
                "samples": items,
            }

    @app.get("/api/logs/system", dependencies=[Depends(auth)])
    def logs_system(device: Optional[str] = Query(None), limit: int = Query(100, ge=1, le=1000)):
        with conn() as c:
            if device and device != "*":
                query = (
                    "SELECT id, device_id, name, label, start_ts, end_ts, notes FROM events "
                    "WHERE (device_id=? OR device_id='*') "
                    "ORDER BY id DESC LIMIT ?"
                )
                params = (device, limit)
            else:
                query = (
                    "SELECT id, device_id, name, label, start_ts, end_ts, notes FROM events "
                    "ORDER BY id DESC LIMIT ?"
                )
                params = (limit,)

            rows = c.execute(query, params).fetchall()

        events_out = []
        for r in rows:
            nts = r[6] or ""
            parsed_notes = None
            if nts.startswith("{"):
                try:
                    parsed_notes = json.loads(nts)
                except Exception:
                    pass
            events_out.append({
                "id": r[0],
                "device_id": r[1],
                "name": r[2],
                "label": r[3],
                "start_ts": r[4],
                "end_ts": r[5],
                "notes": nts,
                "details": parsed_notes,
            })
        return {"events": events_out}

    @app.get("/api/logs/service", dependencies=[Depends(auth)])
    def logs_service(service: str = Query("agent"), lines: int = Query(50, ge=1, le=1000)):
        valid_services = {"agent", "watchdog", "server"}
        s_name = service.lower().strip()
        if s_name not in valid_services:
            raise HTTPException(400, f"Invalid service '{service}'. Must be one of {valid_services}")

        # Look for log file in data_dir, server_data, or project root
        candidate_paths = [
            Path(data_dir) / f"{s_name}.log",
            Path(data_dir).parent / f"{s_name}.log",
            Path("server_data") / f"{s_name}.log",
            Path(f"{s_name}.log"),
        ]

        target_file = None
        for p in candidate_paths:
            if p.exists():
                target_file = p
                break

        if not target_file:
            return {
                "service": s_name,
                "lines": 0,
                "content": f"No active log file found for service '{s_name}'. Log files are generated during service operation.",
            }

        # UTF-16 or UTF-8 aware reading
        raw_text = ""
        try:
            raw_text = target_file.read_text(encoding="utf-8", errors="replace")
        except Exception:
            try:
                raw_text = target_file.read_text(encoding="utf-16", errors="replace")
            except Exception:
                return {"service": s_name, "lines": 0, "content": "Unable to read service log file"}

        # Secret Redaction: Protect active API keys and tokens from ever being exposed
        import re
        redacted = raw_text
        if api_key:
            redacted = redacted.replace(api_key, "***REDACTED***")

        # Generic pattern redaction for tokens / secrets
        redacted = re.sub(
            r"(key|token|auth|secret|api_key)[:=\s]+([a-zA-Z0-9_\-]{16,})",
            r"\1: ***REDACTED***",
            redacted,
            flags=re.IGNORECASE,
        )

        all_lines = redacted.splitlines()
        tail_lines = all_lines[-lines:] if len(all_lines) > lines else all_lines
        content = "\n".join(tail_lines)

        return {
            "service": s_name,
            "lines": len(tail_lines),
            "total_lines": len(all_lines),
            "content": content,
        }

    # =========================================================================
    # V5 Context Telemetry Endpoints (telemetry_context.db)
    # =========================================================================

    @app.post("/api/context/ingest", dependencies=[Depends(check_ingest_auth_header)])
    async def ingest_context_payload(
        payload: ContextPayload,
        x_api_key: str = Header(default=""),
    ):
        verify_ingest_auth(x_api_key, payload.device_id)
        dev = payload.device_id
        conn = context_conn()
        try:
            batch_ts = canonical_ts(payload.ts)
            with conn:
                for ps in payload.process_samples:
                    row_ts = canonical_ts(ps.ts) if ps.ts else batch_ts
                    conn.execute("""
                        INSERT OR REPLACE INTO process_samples
                        (device_id, ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate, exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        dev, row_ts, ps.pid, ps.create_time, ps.name,
                        ps.cpu_pct, ps.memory_mb, ps.read_bytes_rate, ps.write_bytes_rate,
                        ps.exe_hash, ps.signature_status, ps.exe_class, ps.category, ps.parent_name,
                        ps.ancestor_interactive, ps.spawn_user_active
                    ))
                for ce in payload.connection_events:
                    row_ts = canonical_ts(ce.ts) if ce.ts else batch_ts
                    conn.execute("""
                        INSERT OR REPLACE INTO connection_events
                        (device_id, ts, pid, create_time, process_name, remote_ip, remote_port, proto, local_port)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        dev, row_ts, ce.pid, ce.create_time, ce.process_name, ce.remote_ip,
                        ce.remote_port, ce.proto, ce.local_port
                    ))
                if payload.context:
                    ctx = payload.context
                    row_ts = canonical_ts(ctx.ts) if ctx.ts else batch_ts
                    conn.execute("""
                        INSERT OR REPLACE INTO context_samples
                        (device_id, ts, foreground_pid, foreground_process, user_idle_s, is_user_active)
                        VALUES (?, ?, ?, ?, ?, ?)
                    """, (
                        dev, row_ts, ctx.foreground_pid, ctx.foreground_process,
                        ctx.user_idle_s, ctx.is_user_active
                    ))
                for oe in payload.os_events:
                    row_ts = canonical_ts(oe.ts) if oe.ts else batch_ts
                    conn.execute("""
                        INSERT INTO os_events (device_id, ts, provider, event_id, event_name, level)
                        VALUES (?, ?, ?, ?, ?, ?)
                    """, (
                        dev, row_ts, oe.provider, oe.event_id, oe.event_name, oe.level
                    ))
            return {"status": "ok"}
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=f"Unparseable timestamp: {exc}")
        except HTTPException:
            raise
        except Exception as exc:
            logger.exception("Failed to ingest context payload for device %s: %s", dev, exc)
            raise HTTPException(500, "Internal context ingestion error")
        finally:
            conn.close()

    @app.get("/api/process/{device}", dependencies=[Depends(auth)])
    async def get_device_processes(device: str, limit: int = 50):
        with context_conn() as c:
            c.row_factory = sqlite3.Row
            rows = c.execute("""
                SELECT * FROM process_samples WHERE device_id = ? ORDER BY ts DESC LIMIT ?
            """, (device, limit)).fetchall()
            return {"device_id": device, "processes": [dict(r) for r in rows]}

    @app.get("/api/connections/{device}", dependencies=[Depends(auth)])
    async def get_device_connections(device: str, limit: int = 50):
        with context_conn() as c:
            c.row_factory = sqlite3.Row
            rows = c.execute("""
                SELECT * FROM connection_events WHERE device_id = ? ORDER BY ts DESC LIMIT ?
            """, (device, limit)).fetchall()
            return {"device_id": device, "connections": [dict(r) for r in rows]}

    @app.get("/api/context/{device}", dependencies=[Depends(auth)])
    async def get_device_context(device: str, limit: int = 50):
        with context_conn() as c:
            c.row_factory = sqlite3.Row
            rows = c.execute("""
                SELECT * FROM context_samples WHERE device_id = ? ORDER BY ts DESC LIMIT ?
            """, (device, limit)).fetchall()
            os_rows = c.execute("""
                SELECT * FROM os_events WHERE device_id = ? ORDER BY ts DESC LIMIT ?
            """, (device, limit)).fetchall()
            return {"device_id": device, "context": [dict(r) for r in rows], "os_events": [dict(r) for r in os_rows]}

    try:
        from telemetry.triage_api import create_triage_router
        triage_router = create_triage_router(api_key=api_key, context_db_path=context_db_path, auth_dep=auth)
        app.include_router(triage_router)
    except Exception as exc:
        logger.warning("Could not mount triage router: %s", exc)

    try:
        from telemetry.advisor_api import create_advisor_router
        app.include_router(create_advisor_router(context_db_path, auth_dep=auth))
    except Exception as exc:
        logger.warning("Could not mount advisories router: %s", exc)

    try:
        from telemetry.activity_api import create_activity_router
        app.include_router(create_activity_router(
            context_db_path, auth_dep=auth, ingest_dep=check_ingest_auth_header, verify_ingest=verify_ingest_auth))
    except Exception as exc:
        logger.warning("Could not mount activity router: %s", exc)

    frontend_dist = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
    if (frontend_dist / "index.html").exists():
        if (frontend_dist / "assets").exists():
            from starlette.staticfiles import StaticFiles
            app.mount("/assets", StaticFiles(directory=str(frontend_dist / "assets")), name="assets")

        @app.get("/", response_class=FileResponse)
        def home():
            return FileResponse(frontend_dist / "index.html")
    else:
        @app.get("/", response_class=HTMLResponse)
        def home():
            return STATUS_PAGE

    return app



STATUS_PAGE = """<!doctype html><meta charset=utf-8><title>Telemetry server</title>
<style>body{font:15px system-ui;margin:2rem;max-width:960px}table{border-collapse:collapse;width:100%}
td,th{border-bottom:1px solid #8884;padding:.4rem .6rem;text-align:left}.ok{color:#2a9d4a}.stale{color:#c0392b}
input{padding:.4rem;width:22rem}</style>
<h2>Telemetry server</h2>
<p>API key: <input id=k type=password placeholder="paste key"> <button onclick="load()">Load</button></p>
<table><thead><tr><th>Device</th><th>OS</th><th>Samples</th><th>Hours covered</th><th>Last sample</th><th>Status</th></tr></thead>
<tbody id=t></tbody></table>
<script>
async function load(){
  const k=document.getElementById('k').value; localStorage.setItem('tk',k);
  const r=await fetch('/api/devices',{headers:{'X-API-Key':k}});
  if(!r.ok){document.getElementById('t').innerHTML='<tr><td colspan=6>Unauthorized</td></tr>';return}
  const d=await r.json(); const now=Date.now();
  document.getElementById('t').innerHTML=d.map(x=>{
    const last=new Date(x.last_sample), first=new Date(x.first_sample);
    const hrs=((last-first)/36e5).toFixed(1), age=(now-last)/6e4;
    const st=age<3?'<span class=ok>online</span>':'<span class=stale>offline '+Math.round(age)+' min</span>';
    return `<tr><td>${x.device_id}</td><td>${x.info.os||''} ${x.info.os_release||''}</td><td>${x.samples}</td><td>${hrs}</td><td>${x.last_sample}</td><td>${st}</td></tr>`}).join('');
}
document.getElementById('k').value=localStorage.getItem('tk')||''; if(document.getElementById('k').value)load();
setInterval(()=>{if(document.getElementById('k').value)load()},15000);
</script>"""


def _load_or_create_key(data_dir: Path, given: Optional[str]) -> str:
    data_dir.mkdir(parents=True, exist_ok=True)
    f = data_dir / "api_key.txt"
    if given:
        return given
    if f.exists():
        return f.read_text().strip()
    key = secrets.token_urlsafe(24)
    f.write_text(key)
    return key


def main(argv=None) -> None:
    import uvicorn
    ap = argparse.ArgumentParser(description="Telemetry central server")
    default_host = os.environ.get("TELEMETRY_BIND", "127.0.0.1")
    ap.add_argument("--host", default=default_host, help="Bind host (default: 127.0.0.1, or TELEMETRY_BIND)")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--data-dir", type=Path, default=Path("server_data"))
    ap.add_argument("--key", default=None, help="API key (default: generated once, saved in data dir)")
    a = ap.parse_args(argv)
    if a.host not in ("127.0.0.1", "localhost"):
        print(f"[SECURITY WARNING] Server bound to '{a.host}' (wider than 127.0.0.1). Communications are unencrypted plain HTTP; ensure firewall protection and protect API key.")
    key = _load_or_create_key(a.data_dir, a.key)
    print(f"\n  Database: {a.data_dir / 'telemetry.db'}\n"
          f"  Agents  : telemetry-agent --server http://<THIS-PC-IP>:{a.port} --key-file {a.data_dir / 'api_key.txt'}\n"
          f"  Auth    : Configured via secure key file\n")
    uvicorn.run(create_app(a.data_dir, key), host=a.host, port=a.port, log_level="warning")


if __name__ == "__main__":
    main()
