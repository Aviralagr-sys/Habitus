"""
src/telemetry/triage.py — V5 Automatic Spike Triage Subsystem Engine, Side-scan, and Schemas.
"""

from __future__ import annotations

import concurrent.futures
from datetime import datetime, timezone, timedelta
import fnmatch
import hashlib
import json
import logging
import os
from pathlib import Path
import sqlite3
import statistics
import threading
from typing import Dict, Any, List, Optional, Tuple, Set
import yaml

logger = logging.getLogger(__name__)

from telemetry.catalog import (
    load_catalog,
    get_known_os_processes,
    get_allowed_paths_for_process,
    get_suspicious_ports,
    get_never_explain_apps,
)


def init_context_db(db_path: Path | str) -> None:
    """Initialize telemetry_context.db with V5 privacy-preserving schemas."""
    p = Path(db_path)
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(p)
    c = conn.cursor()

    # Drop legacy tables if they contain forbidden or obsolete columns
    c.execute("PRAGMA table_info(process_samples)")
    cols = {row[1] for row in c.fetchall()}
    if cols and ("cmdline" in cols or "exe_path" in cols or "category" not in cols or "create_time" not in cols):
        c.execute("DROP TABLE process_samples")

    c.execute("PRAGMA table_info(connection_flows)")
    cols_cf = {row[1] for row in c.fetchall()}
    if cols_cf and ("total_inbound_bytes" in cols_cf or "total_outbound_bytes" in cols_cf):
        c.execute("DROP TABLE connection_flows")

    c.execute("PRAGMA table_info(connection_events)")
    cols_ce = {row[1] for row in c.fetchall()}
    if cols_ce and ("create_time" not in cols_ce):
        c.execute("DROP TABLE connection_events")

    c.execute("PRAGMA table_info(context_samples)")
    cols_ctx = {row[1] for row in c.fetchall()}
    if cols_ctx and ("user_idle_ms" in cols_ctx or "user_idle_s" not in cols_ctx):
        c.execute("DROP TABLE context_samples")

    c.execute("PRAGMA table_info(os_events)")
    cols_os = {row[1] for row in c.fetchall()}
    if cols_os and ("message" in cols_os or "payload_json" in cols_os or "details" in cols_os or "task" in cols_os or "channel" in cols_os):
        c.execute("DROP TABLE os_events")

    # Hard Privacy Rule: Never store cmdline, window title, full exe_path, or parent_pid.
    # Store only: process name, exe_class, signature_status, resource numbers, parent name.
    c.execute("""
        CREATE TABLE IF NOT EXISTS process_samples (
            device_id TEXT NOT NULL,
            ts TEXT NOT NULL,
            pid INTEGER NOT NULL,
            create_time REAL,
            name TEXT NOT NULL,
            cpu_pct REAL,
            memory_mb REAL,
            read_bytes_rate REAL,
            write_bytes_rate REAL,
            exe_hash TEXT,
            signature_status TEXT,
            exe_class TEXT NOT NULL,
            category TEXT,
            parent_name TEXT,
            ancestor_interactive INTEGER,
            spawn_user_active INTEGER,
            PRIMARY KEY (device_id, ts, pid)
        )
    """)

    # N1: connection_events key includes local_port; capped at 50/process/tick
    c.execute("""
        CREATE TABLE IF NOT EXISTS connection_events (
            device_id TEXT NOT NULL,
            ts TEXT NOT NULL,
            pid INTEGER NOT NULL,
            create_time REAL,
            process_name TEXT,
            remote_ip TEXT NOT NULL,
            remote_port INTEGER NOT NULL,
            proto TEXT NOT NULL,
            local_port INTEGER NOT NULL,
            PRIMARY KEY (device_id, ts, pid, remote_ip, remote_port, proto, local_port)
        )
    """)

    # N1: connection_flows drops local_port.
    # Per-flow bytes deleted (network bytes are machine-wide per window, not per-flow).
    c.execute("""
        CREATE TABLE IF NOT EXISTS connection_flows (
            device_id TEXT NOT NULL,
            window_start TEXT NOT NULL,
            window_end TEXT NOT NULL,
            pid INTEGER NOT NULL,
            process_name TEXT,
            remote_ip TEXT NOT NULL,
            remote_port INTEGER NOT NULL,
            proto TEXT NOT NULL,
            socket_count INTEGER NOT NULL,
            PRIMARY KEY (device_id, window_start, pid, remote_ip, remote_port, proto)
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS context_samples (
            device_id TEXT NOT NULL,
            ts TEXT NOT NULL,
            foreground_pid INTEGER,
            foreground_process TEXT,
            user_idle_s REAL,
            is_user_active INTEGER,
            PRIMARY KEY (device_id, ts)
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS os_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT NOT NULL,
            ts TEXT NOT NULL,
            provider TEXT NOT NULL,
            event_id INTEGER NOT NULL,
            event_name TEXT NOT NULL,
            level TEXT NOT NULL
        )
    """)

    c.execute("""
        CREATE TABLE IF NOT EXISTS triage_results (
            device_id TEXT NOT NULL,
            window_start TEXT NOT NULL,
            window_end TEXT NOT NULL,
            verdict TEXT NOT NULL,
            tier TEXT NOT NULL,
            suspicious_identity TEXT,
            suspicious_endpoint TEXT,
            persistence_k INTEGER DEFAULT 0,
            secondary_finding TEXT,
            evidence_json TEXT,
            PRIMARY KEY (device_id, window_start)
        )
    """)
    c.execute("CREATE INDEX IF NOT EXISTS idx_triage_res_dev_end ON triage_results(device_id, window_end)")
    try:
        c.execute("ALTER TABLE triage_results ADD COLUMN secondary_finding TEXT")
    except Exception:
        pass

    conn.commit()
    conn.close()


def filter_connection_events_cap(
    sockets: List[Dict[str, Any]],
    cap: int = 50
) -> Tuple[List[Dict[str, Any]], int]:
    """
    N1: Deduplicates socket events by (remote_ip, remote_port) endpoint first,
    ensuring multiple sockets to the same endpoint do not crowd out distinct endpoints,
    then caps at cap items. Returns (capped_sockets, overflow_count).
    """
    if not sockets:
        return [], 0

    seen_endpoints = set()
    deduped_sockets = []
    duplicate_overflow = 0

    for s in sockets:
        endpoint = (s.get("remote_ip"), s.get("remote_port"))
        if endpoint not in seen_endpoints:
            seen_endpoints.add(endpoint)
            deduped_sockets.append(s)
        else:
            duplicate_overflow += 1

    if len(deduped_sockets) <= cap:
        return deduped_sockets, duplicate_overflow

    return deduped_sockets[:cap], duplicate_overflow + (len(deduped_sockets) - cap)


def aggregate_connection_flows(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    N1: Aggregates connection sockets across ephemeral local ports into flows.
    Drops local_port from flow records. Network bytes are not stored per flow.
    """
    grouped: Dict[Tuple[str, str, str, int, str, str, int, str], Dict[str, Any]] = {}
    for ev in events:
        key = (
            ev.get("device_id", ""),
            ev.get("window_start", ""),
            ev.get("window_end", ""),
            ev.get("pid", 0),
            ev.get("process_name", ""),
            ev.get("remote_ip", ""),
            ev.get("remote_port", 0),
            ev.get("proto", "tcp")
        )
        if key not in grouped:
            grouped[key] = {
                "device_id": key[0],
                "window_start": key[1],
                "window_end": key[2],
                "pid": key[3],
                "process_name": key[4],
                "remote_ip": key[5],
                "remote_port": key[6],
                "proto": key[7],
                "socket_count": 0,
            }
        grouped[key]["socket_count"] += 1

    return list(grouped.values())


def is_self_process(
    pid: int,
    create_time: float,
    name: str,
    self_registry: Dict[str, Tuple[int, float]]
) -> bool:
    """
    N2: Identify agent/server by PID plus create_time (agent own PID; server pidfile),
    not by process name. Remove python.exe from the self list.
    """
    for daemon_name, (reg_pid, reg_create_time) in self_registry.items():
        if pid == reg_pid:
            # Check create_time within 2.0s tolerance for clock jitter/float repr
            if abs(create_time - reg_create_time) < 2.0:
                return True
    return False


class LazyExeHasher:
    """
    N6: Lazy background executable hashing.
    Keyed by (path, mtime, size).
    Returns None (NULL in DB) on failure or while pending. No sentinel strings.
    Hashes the first 50MB of oversize files.
    """
    def __init__(self, max_file_size_mb: int = 50):
        self.max_bytes = max_file_size_mb * 1024 * 1024
        self._cache: Dict[Tuple[str, float, int], Optional[str]] = {}
        self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="LazyExeHasher")
        self._pending: Set[Tuple[str, float, int]] = set()
        self._lock = threading.Lock()

    def is_oversize(self, size_bytes: int) -> bool:
        return size_bytes > self.max_bytes

    def get_file_stat(self, file_path: str) -> Optional[Tuple[str, float, int]]:
        try:
            st = os.stat(file_path)
            return (file_path, st.st_mtime, st.st_size)
        except (OSError, ValueError):
            return None

    def get_hash_async(self, file_path: str) -> Optional[str]:
        if not file_path:
            return None

        stat_info = self.get_file_stat(file_path)
        if stat_info is None:
            return None

        with self._lock:
            if stat_info in self._cache:
                return self._cache[stat_info]

            if stat_info not in self._pending:
                self._pending.add(stat_info)
                self._executor.submit(self._compute_hash, stat_info)

        # Return None immediately on first tick — non-blocking
        return None

    def shutdown(self, wait: bool = True) -> None:
        self._executor.shutdown(wait=wait)

    def _compute_hash(self, stat_info: Tuple[str, float, int]) -> None:
        file_path, mtime, size = stat_info
        digest = None
        try:
            h = hashlib.sha256()
            bytes_read = 0
            with open(file_path, "rb") as f:
                while bytes_read < self.max_bytes:
                    to_read = min(65536, self.max_bytes - bytes_read)
                    chunk = f.read(to_read)
                    if not chunk:
                        break
                    h.update(chunk)
                    bytes_read += len(chunk)
            digest = h.hexdigest()
        except Exception:
            digest = None
        finally:
            with self._lock:
                self._cache[stat_info] = digest
                self._pending.discard(stat_info)


def evaluate_process_traits(
    proc_info: Dict[str, Any],
    approved_dev_roots: Optional[List[str]] = None
) -> Dict[str, List[str]]:
    """
    Evaluates strong and weak traits using privacy-preserving exe_class.

    G1 exe_class rules:
      - 'temp'      + unsigned => strong 'temp_execution'
      - 'downloads' + unsigned => strong 'unsigned_downloads' (regardless of roots)
      - 'dev_root'  + unsigned + non-empty approved_dev_roots
                   + ancestor_interactive==1 + spawn_user_active==1 => trait lifted (no weak)
      - 'dev_root'  + unsigned + any other combination => weak 'unsigned_binary'
      - any other class + unsigned => weak 'unsigned_binary'

    Invariants:
      - N4: Provenance never lifts strong traits.
      - N5: Approved dev roots only lift traits for exe_class == 'dev_root'.
      - N5: known_os_processes outside system path (exe_class != 'system') -> masquerade strong trait.
    """
    strong: List[str] = []
    weak: List[str] = []

    name = proc_info.get("name", "").lower()
    exe_class = proc_info.get("exe_class", "")

    known_os = get_known_os_processes()
    if name in known_os:
        # Check masquerade: known OS binary must have exe_class == 'system'
        if exe_class != "system":
            strong.append("masquerade")

    # Determine signature status — signed / unsigned / unknown (NULL)
    # Recognized signed vendor status includes 'microsoft'.
    if "signature_status" in proc_info:
        sig_status = proc_info.get("signature_status") or "unknown"
    elif "signed" in proc_info:
        if proc_info["signed"] is True:
            sig_status = "signed"
        elif proc_info["signed"] is False:
            sig_status = "unsigned"
        else:
            sig_status = "unknown"
    else:
        sig_status = "unknown"

    if sig_status in ("signed", "microsoft"):
        # Fully signed: no unsigned traits, no unverified trait
        pass
    elif sig_status == "unsigned":
        # Only 'unsigned' triggers unsigned traits and temp_execution
        if exe_class == "temp":
            strong.append("temp_execution")
        elif exe_class == "downloads":
            strong.append("unsigned_downloads")
        else:
            ancestor_interactive = proc_info.get("ancestor_interactive") == 1
            spawn_user_active = proc_info.get("spawn_user_active") == 1
            has_roots = bool(approved_dev_roots)
            dev_root_lifted = (
                exe_class == "dev_root"
                and has_roots
                and ancestor_interactive
                and spawn_user_active
            )
            if not dev_root_lifted:
                weak.append("unsigned_binary")
            if exe_class == "user_profile" and not dev_root_lifted:
                if "unsigned_user_profile" not in weak:
                    weak.append("unsigned_user_profile")
    else:
        # unknown (or NULL) gives weak trait "unverified"
        weak.append("unverified")

    # Weak trait: unusual working directory or execution class
    traits_list = proc_info.get("traits", [])
    if "weak_unusual_directory" in traits_list or (exe_class == "other" and "masquerade" not in strong):
        weak.append("weak_unusual_directory")

    return {"strong_traits": strong, "weak_traits": weak}


def run_side_scan(window_data: Dict[str, Any]) -> List[str]:
    """
    N3: Side-scan runs on EVERY flagged window including explained ones.
    Checks beaconing, suspicious ports, and strong traits.
    """
    findings: List[str] = []
    suspicious_ports = set(get_suspicious_ports())

    # Check connection ports
    for conn in window_data.get("connections", []):
        rport = conn.get("remote_port", 0)
        if rport in suspicious_ports:
            findings.append(f"suspicious_port:{rport}")
        if conn.get("beaconing", False):
            findings.append(f"beaconing:{conn.get('remote_ip')}")

    # Check process traits
    for proc in window_data.get("processes", []):
        traits = evaluate_process_traits(proc)
        for st in traits["strong_traits"]:
            findings.append(f"strong_trait:{proc.get('name')}:{st}")

    return findings


def resolve_process_provenance(proc_info: Dict[str, Any]) -> Dict[str, Any]:
    """Resolves ancestor interactive and spawn active provenance."""
    return {
        "ancestor_interactive": proc_info.get("ancestor_interactive"),
        "spawn_user_active": proc_info.get("spawn_user_active")
    }


class TriageConfig:
    def __init__(self, raw: Dict[str, Any]):
        self.raw = raw
        self.approved_dev_roots: Dict[str, List[str]] = raw.get("approved_dev_roots", {})
        self.thresholds: Dict[str, Any] = raw.get("thresholds", {})
        self.os_events: Dict[str, Any] = raw.get("os_events", {})
        self.mad_floors: Dict[str, Any] = self.thresholds.get("mad_floors") or raw.get("mad_floors", {})

    @classmethod
    def load_default(cls) -> "TriageConfig":
        p = Path(__file__).parent / "triage_config.yaml"
        if not p.exists():
            p = Path("triage_config.yaml")
        if p.exists():
            with open(p, "r", encoding="utf-8") as f:
                return cls(yaml.safe_load(f) or {})
        return cls({})


class TriageEngine:
    def __init__(self, config: Optional[TriageConfig] = None):
        self.config = config or TriageConfig.load_default()
        self._persistence: Dict[Tuple[str, str], int] = {}

    def update_persistence_counter(self, device_id: str, endpoint: str, is_suspicious: bool) -> int:
        """
        N7: k = consecutive windows with a suspicious finding on the same identity/endpoint.
        Resets to 0 upon clean window.
        """
        key = (device_id, endpoint)
        if is_suspicious:
            self._persistence[key] = self._persistence.get(key, 0) + 1
        else:
            self._persistence[key] = 0
        return self._persistence[key]

    def evaluate_candidate_explanation(
        self,
        proc_info: Dict[str, Any],
        approved_dev_roots: Optional[List[str]] = None
    ) -> Dict[str, Any]:
        """
        Evaluates if candidate process can explain a spike.
        Interpreters in never_explain_app require interactive provenance.
        """
        name = proc_info.get("name", "").lower()
        never_explain = get_never_explain_apps()

        if name in never_explain:
            # N4: Interpreters can only explain if ancestor_interactive == 1 and spawn_user_active == 1
            if proc_info.get("ancestor_interactive") != 1 or proc_info.get("spawn_user_active") != 1:
                return {"can_explain": False, "reason": "interpreter_lacks_interactive_provenance"}

        traits = evaluate_process_traits(proc_info, approved_dev_roots=approved_dev_roots)
        if traits["strong_traits"]:
            return {"can_explain": False, "reason": f"strong_traits_present:{','.join(traits['strong_traits'])}"}

        return {"can_explain": True, "reason": "ok"}

    def triage_window(self, window_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        Executes triage cascade:
          1. Run mandatory side-scan on every window.
          2. Check candidate explanations (OS maintenance, user activity).
          3. Enforce M2 inbound rules and rare-destination blocks.
          4. Side-scan elevation: any finding elevates tier to investigate and attaches secondary_finding.
          5. Weak traits with clean network -> unexplained_no_network.
        """
        side_findings = run_side_scan(window_data)

        # M2 Inbound rule & rare destination blocking check
        new_conns = window_data.get("new_connections", [])
        has_rare_dest_unexplained = False
        blocked_reason = ""
        for conn in new_conns:
            if conn.get("rare_destination", False):
                # Check if process is unexplained
                pid = conn.get("pid")
                proc = next((p for p in window_data.get("processes", []) if p.get("pid") == pid), None)
                if not proc or not proc.get("signed", False):
                    has_rare_dest_unexplained = True
                    blocked_reason = f"blocked_by_rare_destination:{conn.get('process_name')}:{conn.get('remote_ip')}"
                    break

        candidate = window_data.get("candidate_explanation")
        user_active = window_data.get("user_active", False)

        # If user candidate
        if not candidate and user_active and window_data.get("machine_bytes_inbound_dominant", False):
            candidate = "explained_user"

        if has_rare_dest_unexplained:
            candidate = None  # Block explanation!

        # Check weak traits with clean network
        procs = window_data.get("processes", [])
        has_weak = False
        for p in procs:
            traits = evaluate_process_traits(p)
            if traits["weak_traits"]:
                has_weak = True

        conns = window_data.get("connections", [])
        clean_network = len(conns) == 0 and len(new_conns) == 0

        # Side-scan elevation:
        if side_findings:
            return {
                "tier": "investigate",
                "candidate_explanation": candidate,
                "secondary_finding": "; ".join(side_findings),
                "reason": f"Elevated by side-scan: {'; '.join(side_findings)}"
            }

        if has_rare_dest_unexplained:
            return {
                "tier": "investigate",
                "candidate_explanation": None,
                "reason": blocked_reason,
                "secondary_finding": blocked_reason
            }

        if candidate:
            return {
                "tier": candidate,
                "candidate_explanation": candidate,
                "reason": "Attributed successfully"
            }

        if has_weak and clean_network:
            return {
                "tier": "unexplained_no_network",
                "candidate_explanation": None,
                "reason": "Process has weak traits with clean network activity"
            }

        return {
            "tier": "investigate",
            "candidate_explanation": None,
            "reason": "Unexplained window"
        }


def floor_to_tick_bucket(ts_str: str, interval_s: int | float = 15) -> int:
    """Floors ISO timestamp string to tick interval bucket in epoch seconds using nearest tick centering."""
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        inv = float(interval_s) if float(interval_s) > 0 else 15.0
        return int(round(dt.timestamp() / inv)) * int(round(inv))
    except Exception:
        return 0


def triage(
    device_id: str,
    window_start: str,
    window_end: str,
    fired_metrics: List[str],
    context_db_path: Path | str,
    config: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    B1: Real triage engine.
    Reads telemetry_context.db (process_samples, context_samples, connection_events, os_events)
    and computes tick coverage, process traits, user activity, new-connection ownership,
    provenance for interpreters, median/MAD clean baseline, OS maintenance, side-scan,
    and persistence k from triage_results table.
    """
    if config is None:
        cfg_file = Path(__file__).parent / "triage_config.yaml"
        if cfg_file.exists():
            with open(cfg_file, "r", encoding="utf-8") as f:
                config = yaml.safe_load(f) or {}
        else:
            config = {}

    thresholds = config.get("thresholds", {})
    min_tick_coverage_ratio = thresholds.get("min_tick_coverage_ratio", 0.80)
    min_attribution_share = thresholds.get("attribution_share_min", 0.70)
    min_connection_share = thresholds.get("min_connection_share", 0.70)
    idle_threshold_s = thresholds.get("user_idle_s_max", 60.0)
    zscore_mad_threshold = thresholds.get("zscore_mad_threshold", 3.0)
    min_historical_samples = thresholds.get("min_historical_samples", 10)

    # J3: Per-metric MAD floors (cpu 1.0; mem max(1.0, 1% med); io max(1024, 1% med))
    mad_floors = thresholds.get("mad_floors") or config.get("mad_floors", {})
    cpu_mad_floor = float(mad_floors.get("cpu_pct", mad_floors.get("cpu", 1.0)))
    mem_min_mb = float(mad_floors.get("memory_min_mb", mad_floors.get("memory_min", 1.0)))
    mem_pct_med = float(mad_floors.get("memory_pct_median", mad_floors.get("memory_pct", 0.01)))
    io_min_bytes = float(mad_floors.get("io_min_bytes", mad_floors.get("io_min", 1024.0)))
    io_pct_med = float(mad_floors.get("io_pct_median", mad_floors.get("io_pct", 0.01)))

    approved_dev_roots = config.get("approved_dev_roots", {}).get(device_id, [])
    self_registry = config.get("self_registry", {})
    missing_sources = set(config.get("missing_sources", []))

    db_path = Path(context_db_path)
    if not db_path.exists():
        init_context_db(db_path)

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    c = conn.cursor()

    # Tick interval and expected_ticks come from config (default 15 s, window length / interval)
    tick_interval_s = float(thresholds.get("tick_interval_s", config.get("tick_interval_s", 15.0)))
    if tick_interval_s <= 0:
        tick_interval_s = 15.0

    # Expand query window slightly (+-10s) so jittered ticks around boundary are fetched
    try:
        w_start_dt = datetime.fromisoformat(window_start.replace("Z", "+00:00"))
        w_end_dt = datetime.fromisoformat(window_end.replace("Z", "+00:00"))
        duration_s = max(0.0, (w_end_dt - w_start_dt).total_seconds())
        query_start = (w_start_dt - timedelta(seconds=10)).isoformat().replace("+00:00", "Z")
        query_end = (w_end_dt + timedelta(seconds=10)).isoformat().replace("+00:00", "Z")
    except Exception:
        duration_s = 300.0
        query_start = window_start
        query_end = window_end

    if "expected_ticks" in thresholds:
        expected_ticks = int(thresholds["expected_ticks"])
    elif "expected_ticks" in config:
        expected_ticks = int(config["expected_ticks"])
    else:
        expected_ticks = max(1, int(round(duration_s / tick_interval_s)))

    # Step 0: Context Completeness & Coverage Gate
    c.execute("""
        SELECT ts, foreground_pid, foreground_process, user_idle_s, is_user_active
        FROM context_samples
        WHERE device_id = ? AND ts >= ? AND ts <= ?
        ORDER BY ts ASC
    """, (device_id, query_start, query_end))
    ctx_rows = [dict(r) for r in c.fetchall()]

    c.execute("""
        SELECT ts, pid, create_time, name, cpu_pct, memory_mb, read_bytes_rate, write_bytes_rate,
               exe_hash, signature_status, exe_class, category, parent_name, ancestor_interactive, spawn_user_active
        FROM process_samples
        WHERE device_id = ? AND ts >= ? AND ts <= ?
        ORDER BY ts ASC
    """, (device_id, query_start, query_end))
    proc_rows = [dict(r) for r in c.fetchall()]

    c.execute("""
        SELECT ts, pid, create_time, process_name, remote_ip, remote_port, proto, local_port
        FROM connection_events
        WHERE device_id = ? AND ts >= ? AND ts <= ?
        ORDER BY ts ASC
    """, (device_id, query_start, query_end))
    conn_rows = [dict(r) for r in c.fetchall()]

    c.execute("""
        SELECT ts, provider, event_id, event_name, level
        FROM os_events
        WHERE device_id = ? AND ts >= ? AND ts <= ?
        ORDER BY ts ASC
    """, (device_id, query_start, query_end))
    os_rows = [dict(r) for r in c.fetchall()]

    # Half-open window: [min_bucket, max_bucket)
    min_bucket = floor_to_tick_bucket(window_start, tick_interval_s)
    max_bucket = floor_to_tick_bucket(window_end, tick_interval_s)

    ctx_rows = [r for r in ctx_rows if min_bucket <= floor_to_tick_bucket(r["ts"], tick_interval_s) < max_bucket]
    proc_rows = [r for r in proc_rows if min_bucket <= floor_to_tick_bucket(r["ts"], tick_interval_s) < max_bucket]
    conn_rows = [r for r in conn_rows if min_bucket <= floor_to_tick_bucket(r["ts"], tick_interval_s) < max_bucket]
    os_rows = [r for r in os_rows if min_bucket <= floor_to_tick_bucket(r["ts"], tick_interval_s) < max_bucket]

    ctx_buckets = {floor_to_tick_bucket(r["ts"], tick_interval_s) for r in ctx_rows}
    proc_buckets = {floor_to_tick_bucket(r["ts"], tick_interval_s) for r in proc_rows}
    valid_ticks = ctx_buckets.intersection(proc_buckets)
    coverage_ratio = len(valid_ticks) / expected_ticks if expected_ticks > 0 else 0.0

    evidence: Dict[str, Any] = {
        "coverage": {
            "checked": True,
            "coverage_ratio": round(coverage_ratio, 3),
            "valid_ticks": len(valid_ticks),
            "expected_ticks": expected_ticks,
            "explained": coverage_ratio >= min_tick_coverage_ratio,
            "missing_sources": list(missing_sources),
        }
    }

    if coverage_ratio < min_tick_coverage_ratio:
        conn.close()
        return {
            "verdict": "insufficient_context",
            "tier": "unknown",
            "evidence": evidence,
            "persistence_k": 0,
            "secondary_finding": None,
        }

    # Step 0.5: Filter out self-processes & evaluate process traits
    filtered_procs = []
    for p in proc_rows:
        pid = p.get("pid", 0)
        ctime = p.get("create_time") or 0.0
        pname = p.get("name", "")
        if not is_self_process(pid, ctime, pname, self_registry):
            filtered_procs.append(p)

    proc_traits_map = {}
    has_strong_trait = False
    has_weak_trait = False
    suspicious_procs = []

    for p in filtered_procs:
        p_info = {
            "name": p.get("name"),
            "exe_class": p.get("exe_class"),
            "signature_status": p.get("signature_status"),
            "signed": p.get("signature_status") in ("signed", "microsoft") or p.get("signature_status") is True,
            "ancestor_interactive": p.get("ancestor_interactive"),
            "spawn_user_active": p.get("spawn_user_active"),
        }
        traits = evaluate_process_traits(p_info, approved_dev_roots=approved_dev_roots)
        proc_traits_map[p.get("pid")] = traits
        if traits["strong_traits"]:
            has_strong_trait = True
            suspicious_procs.append(p)
        if traits["weak_traits"]:
            has_weak_trait = True

    USER_CATEGORIES = {
        "browser", "media", "developer_tools", "ide", "office", "game", "build_tool", "terminal", "user"
    }

    # User activity check in window (floored to buckets)
    active_buckets = {
        floor_to_tick_bucket(r["ts"], tick_interval_s) for r in ctx_rows
        if (r.get("is_user_active") == 1) or
        (r.get("user_idle_s") is not None and r.get("user_idle_s") <= idle_threshold_s)
    }
    user_was_active = len(active_buckets) > 0

    candidate_verdict: Optional[str] = None
    attributing_procs = []
    user_evidence_flag = None

    # Step 1: User Activity & Network Inferred Attribution
    explained_metrics = set()
    for metric in fired_metrics:
        if metric in ("cpu_percent", "cpu_pct", "cpu.percent_total"):
            cpu_by_proc: Dict[str, float] = {}
            total_cpu = sum(p.get("cpu_pct") or 0.0 for p in filtered_procs)
            for p in filtered_procs:
                cpu_by_proc[p.get("name")] = cpu_by_proc.get(p.get("name"), 0.0) + (p.get("cpu_pct") or 0.0)

            for p in filtered_procs:
                pid = p.get("pid")
                traits = proc_traits_map.get(pid, {"strong_traits": [], "weak_traits": []})
                # E3: a process with any weak trait or strong trait cannot explain in Step 1
                if traits["strong_traits"] or traits["weak_traits"]:
                    continue

                # E3: category must be a user category from design
                if p.get("category") not in USER_CATEGORIES:
                    continue

                has_interactive_provenance = (
                    p.get("ancestor_interactive") == 1 and p.get("spawn_user_active") == 1
                )

                # E3: user-active must hold in the ticks where the process consumes the resource, not any single tick
                if not has_interactive_provenance:
                    proc_consuming = [
                        ps for ps in proc_rows
                        if ps.get("pid") == pid and ((ps.get("cpu_pct") or 0.0) > 0.0)
                    ]
                    if not proc_consuming or not all(floor_to_tick_bucket(ps["ts"], tick_interval_s) in active_buckets for ps in proc_consuming):
                        continue

                p_name_lower = p.get("name", "").lower()
                never_explain = get_never_explain_apps()
                if p_name_lower in never_explain and not has_interactive_provenance:
                    continue  # Interpreters require interactive provenance

                proc_share = (cpu_by_proc.get(p.get("name"), 0.0) / total_cpu) if total_cpu > 0 else 0.0
                if proc_share >= min_attribution_share:
                    explained_metrics.add(metric)
                    attributing_procs.append(p.get("name"))
                    break

        elif metric in ("net_bytes_recv", "net.bytes_recv_delta", "net_bytes_sent", "net.bytes_sent_delta"):
            total_conns = len(conn_rows)
            conns_by_proc: Dict[str, int] = {}
            for c_ev in conn_rows:
                pname = c_ev.get("process_name")
                conns_by_proc[pname] = conns_by_proc.get(pname, 0) + 1

            for p in filtered_procs:
                pid = p.get("pid")
                traits = proc_traits_map.get(pid, {"strong_traits": [], "weak_traits": []})
                # E3: weak traits disqualify from Step 1
                if traits["strong_traits"] or traits["weak_traits"]:
                    continue
                # E3: category must be a user category from design
                if p.get("category") not in USER_CATEGORIES:
                    continue

                pname = p.get("name")
                has_interactive_provenance = (
                    p.get("ancestor_interactive") == 1 and p.get("spawn_user_active") == 1
                )
                if not has_interactive_provenance:
                    proc_conns = [c_ev for c_ev in conn_rows if c_ev.get("process_name") == pname]
                    if not proc_conns or not all(floor_to_tick_bucket(c_ev["ts"], tick_interval_s) in active_buckets for c_ev in proc_conns):
                        continue

                p_conns = conns_by_proc.get(pname, 0)
                conn_share = (p_conns / total_conns) if total_conns > 0 else 0.0

                if conn_share >= min_connection_share:
                    suspicious_ports = get_suspicious_ports()
                    blocked_by_rare = False
                    for c_ev in conn_rows:
                        if c_ev.get("remote_port") in suspicious_ports:
                            blocked_by_rare = True
                            break
                    if not blocked_by_rare:
                        explained_metrics.add(metric)
                        attributing_procs.append(pname)
                        user_evidence_flag = "inferred: per-process bytes unavailable"
                        break

    if set(fired_metrics).issubset(explained_metrics) and explained_metrics:
        candidate_verdict = "explained_user"

    evidence["user_activity"] = {
        "checked": True,
        "user_active": user_was_active,
        "explained_metrics": list(explained_metrics),
        "attributing_processes": list(set(attributing_procs)),
        "evidence_flag": user_evidence_flag,
        "explained": candidate_verdict == "explained_user",
        "missing_sources": [],
    }

    # Step 2: App Behaviour Evaluation (Median / MAD)
    if candidate_verdict is None:
        CPU_METRICS = {"cpu", "cpu_percent", "cpu_pct", "cpu.percent_total"}
        MEM_METRICS = {"memory", "mem_mb", "memory_mb", "memory_percent", "memory_used_pct", "memory.percent", "mem.working_set_bytes"}
        IO_METRICS = {"disk_io", "read_bytes_rate", "write_bytes_rate", "disk.read_bytes_rate", "disk.write_bytes_rate"}
        supported_metrics = CPU_METRICS | MEM_METRICS | IO_METRICS

        # J1 / G3: Every fired metric must be checkable in Step 2; unknown, unsupported, or empty metric list cannot explain
        if not fired_metrics or not all(m in supported_metrics for m in fired_metrics):
            evidence["app_behaviour"] = {
                "checked": True,
                "explained": False,
                "reason": "Unsupported or uncheckable fired metric in Step 2",
                "missing_sources": [],
            }
        else:
            total_cpu = sum(p.get("cpu_pct", 0.0) or 0.0 for p in filtered_procs)
            total_mem = sum(p.get("memory_mb", 0.0) or 0.0 for p in filtered_procs)
            total_io = sum((p.get("read_bytes_rate", 0.0) or 0.0) + (p.get("write_bytes_rate", 0.0) or 0.0) for p in filtered_procs)
            cpu_by_proc = {}
            mem_by_proc = {}
            io_by_proc = {}
            for p in filtered_procs:
                pn = p.get("name")
                cpu_by_proc[pn] = cpu_by_proc.get(pn, 0.0) + (p.get("cpu_pct", 0.0) or 0.0)
                mem_by_proc[pn] = mem_by_proc.get(pn, 0.0) + (p.get("memory_mb", 0.0) or 0.0)
                io_by_proc[pn] = io_by_proc.get(pn, 0.0) + ((p.get("read_bytes_rate", 0.0) or 0.0) + (p.get("write_bytes_rate", 0.0) or 0.0))

            for p in filtered_procs:
                pname = p.get("name", "")
                if pname.lower() in get_never_explain_apps():
                    continue
                pid = p.get("pid")
                traits = proc_traits_map.get(pid, {"strong_traits": [], "weak_traits": []})
                # G3: Weak traits also disqualify from Step 2
                if traits["strong_traits"] or traits["weak_traits"]:
                    continue

                # E1 attribution: process whose own value is compared to baseline must hold >= min_attribution_share of fired metric
                has_metric_share = True
                for m in fired_metrics:
                    if m in CPU_METRICS:
                        p_share = (cpu_by_proc.get(pname, 0.0) / total_cpu) if total_cpu > 0 else 0.0
                        if p_share < min_attribution_share:
                            has_metric_share = False
                            break
                    elif m in MEM_METRICS:
                        p_share = (mem_by_proc.get(pname, 0.0) / total_mem) if total_mem > 0 else 0.0
                        if p_share < min_attribution_share:
                            has_metric_share = False
                            break
                    elif m in IO_METRICS:
                        p_share = (io_by_proc.get(pname, 0.0) / total_io) if total_io > 0 else 0.0
                        if p_share < min_attribution_share:
                            has_metric_share = False
                            break

                if not has_metric_share:
                    continue

                # G3: Baseline uses the same metric that fired; check all fired metrics
                passes_all_baselines = True
                fired_categories = set()
                for m in fired_metrics:
                    if m in CPU_METRICS:
                        fired_categories.add("cpu")
                    elif m in MEM_METRICS:
                        fired_categories.add("mem")
                    elif m in IO_METRICS:
                        fired_categories.add("io")

                for cat in fired_categories:
                    if cat == "cpu":
                        col_expr = "ps.cpu_pct"
                        curr_val = p.get("cpu_pct", 0.0) or 0.0
                    elif cat == "mem":
                        col_expr = "ps.memory_mb"
                        curr_val = p.get("memory_mb", 0.0) or 0.0
                    else:
                        col_expr = "(COALESCE(ps.read_bytes_rate, 0) + COALESCE(ps.write_bytes_rate, 0))"
                        curr_val = (p.get("read_bytes_rate", 0.0) or 0.0) + (p.get("write_bytes_rate", 0.0) or 0.0)

                    c.execute(f"""
                        SELECT {col_expr}
                        FROM process_samples ps
                        WHERE ps.device_id = ? AND ps.name = ? AND ps.ts < ?
                          AND NOT EXISTS (
                              SELECT 1 FROM triage_results tr
                              WHERE tr.device_id = ps.device_id
                                AND (
                                    tr.verdict IN ('unexplained_threat', 'network_suspicious', 'unexplained_no_network')
                                    OR (tr.secondary_finding IS NOT NULL AND tr.secondary_finding != '')
                                    OR (tr.tier = 'investigate')
                                )
                                AND ps.ts >= tr.window_start AND ps.ts < tr.window_end
                          )
                        ORDER BY ps.ts DESC
                        LIMIT 100
                    """, (device_id, pname, window_start))
                    hist_vals = [r[0] for r in c.fetchall() if r[0] is not None]

                    if len(hist_vals) < min_historical_samples:
                        passes_all_baselines = False
                        break

                    med = statistics.median(hist_vals)
                    abs_devs = [abs(x - med) for x in hist_vals]
                    mad = statistics.median(abs_devs)

                    if cat == "cpu":
                        floor_val = cpu_mad_floor
                    elif cat == "mem":
                        floor_val = max(mem_min_mb, mem_pct_med * med)
                    else:
                        floor_val = max(io_min_bytes, io_pct_med * med)

                    effective_mad = max(mad, floor_val)
                    mod_z = (0.6745 * abs(curr_val - med) / effective_mad)
                    if mod_z > zscore_mad_threshold:
                        passes_all_baselines = False
                        break

                if passes_all_baselines:
                    candidate_verdict = "explained_app"
                    break

            evidence["app_behaviour"] = {
                "checked": True,
                "explained": candidate_verdict == "explained_app",
                "missing_sources": [],
            }
    else:
        evidence["app_behaviour"] = {"checked": False, "explained": False, "missing_sources": []}

    # Step 3: Windows / OS Maintenance Evaluation
    if candidate_verdict is None:
        CPU_METRICS = {"cpu", "cpu_percent", "cpu_pct", "cpu.percent_total"}
        MEM_METRICS = {"memory", "mem_mb", "memory_mb", "memory_percent", "memory_used_pct", "memory.percent", "mem.working_set_bytes"}
        IO_METRICS = {"disk_io", "read_bytes_rate", "write_bytes_rate", "disk.read_bytes_rate", "disk.write_bytes_rate"}
        supported_metrics_os = CPU_METRICS | MEM_METRICS | IO_METRICS

        DEFENDER_PROVIDER = "Microsoft-Windows-Windows Defender"
        routine_scan_ids = {1000, 1001, 1002, 2000}
        disallowed_threat_ids = {1116, 1117, 2001}
        has_routine_scan = False
        has_disallowed_threat = False

        for oe in os_rows:
            provider = oe.get("provider", "")
            eid = oe.get("event_id")
            if provider == DEFENDER_PROVIDER:
                if eid in disallowed_threat_ids:
                    has_disallowed_threat = True
                if eid in routine_scan_ids:
                    has_routine_scan = True

        maint_procs = [
            p for p in filtered_procs
            if p.get("name", "").lower() in ("msmpeng.exe", "mpcmdrun.exe", "tiworker.exe", "trustedinstaller.exe")
            and p.get("exe_class") == "system"
        ]
        has_maint_proc = len(maint_procs) > 0

        # J1: Every fired metric must be checkable in Step 3; empty fired_metrics fails closed
        if not fired_metrics or not all(m in supported_metrics_os for m in fired_metrics):
            has_maint_proc = False

        # E1 attribution: maintenance process must hold >= min_attribution_share of fired metric
        if has_maint_proc:
            total_cpu = sum(p.get("cpu_pct", 0.0) for p in filtered_procs)
            total_mem = sum(p.get("memory_mb", 0.0) for p in filtered_procs)
            total_io = sum(p.get("read_bytes_rate", 0.0) + p.get("write_bytes_rate", 0.0) for p in filtered_procs)

            maint_share_ok = True
            for m in fired_metrics:
                if m in ("cpu_percent", "cpu_pct", "cpu.percent_total"):
                    m_cpu = sum(p.get("cpu_pct", 0.0) for p in maint_procs)
                    if (m_cpu / total_cpu if total_cpu > 0 else 0.0) < min_attribution_share:
                        maint_share_ok = False
                        break
                elif m in ("memory_percent", "memory_used_pct", "memory.percent"):
                    m_mem = sum(p.get("memory_mb", 0.0) for p in maint_procs)
                    if (m_mem / total_mem if total_mem > 0 else 0.0) < min_attribution_share:
                        maint_share_ok = False
                        break
                elif m in ("disk_io", "read_bytes_rate", "write_bytes_rate"):
                    m_io = sum(p.get("read_bytes_rate", 0.0) + p.get("write_bytes_rate", 0.0) for p in maint_procs)
                    if (m_io / total_io if total_io > 0 else 0.0) < min_attribution_share:
                        maint_share_ok = False
                        break
            if not maint_share_ok:
                has_maint_proc = False

        if has_routine_scan and not has_disallowed_threat and has_maint_proc:
            candidate_verdict = "explained_os"

        evidence["os_maintenance"] = {
            "checked": True,
            "routine_scan_found": has_routine_scan,
            "threat_detection_found": has_disallowed_threat,
            "maintenance_proc_found": has_maint_proc,
            "explained": candidate_verdict == "explained_os",
            "missing_sources": ["os_events"] if ("os_events" in missing_sources) else [],
        }
    else:
        evidence["os_maintenance"] = {"checked": False, "explained": False, "missing_sources": []}

    # Step 4: Network Analysis & Side-Scan
    suspicious_network_findings = []
    suspicious_ports = get_suspicious_ports()
    suspicious_endpoint = None
    suspicious_identity = None

    for c_ev in conn_rows:
        r_port = c_ev.get("remote_port", 0)
        r_ip = c_ev.get("remote_ip", "")
        if r_port in suspicious_ports:
            finding = f"suspicious_port:{r_port} ({r_ip}:{r_port})"
            suspicious_network_findings.append(finding)
            suspicious_endpoint = f"{r_ip}:{r_port}"
            pname = c_ev.get("process_name", "unknown")
            suspicious_identity = f"{pname}:remote"

    for sp in suspicious_procs:
        pname = sp.get("name")
        eclass = sp.get("exe_class")
        if not suspicious_identity:
            suspicious_identity = f"{pname}:{eclass}"

    evidence["network_analysis"] = {
        "checked": True,
        "suspicious_network_findings": suspicious_network_findings,
        "missing_sources": ["connection_events"] if ("connection_events" in missing_sources) else [],
    }

    # Query previous triage result for persistence tracking
    def _parse_iso(ts_str: str) -> float:
        from datetime import datetime
        return datetime.fromisoformat(ts_str.replace("Z", "+00:00")).timestamp()

    c.execute("""
        SELECT verdict, tier, suspicious_identity, suspicious_endpoint, persistence_k, window_end
        FROM triage_results
        WHERE device_id = ? AND window_end <= ?
        ORDER BY window_start DESC
        LIMIT 1
    """, (device_id, window_start))
    prev_res = c.fetchone()

    prev_k = 0
    is_adjacent = False
    if prev_res:
        prev_end_str = prev_res[5]
        if prev_end_str:
            try:
                gap_s = abs(_parse_iso(window_start) - _parse_iso(prev_end_str))
                # E5: Tolerance one tick (15s; allow up to 30s)
                if gap_s <= 30.0:
                    is_adjacent = True
            except Exception:
                pass

    if prev_res and is_adjacent:
        prev_k = prev_res[4] or 0
        prev_ident = prev_res[2]
        prev_ep = prev_res[3]
        if (suspicious_identity and suspicious_identity == prev_ident) or (suspicious_endpoint and suspicious_endpoint == prev_ep):
            current_k = prev_k + 1
        else:
            current_k = 1 if (suspicious_identity or suspicious_endpoint) else 0
    else:
        current_k = 1 if (suspicious_identity or suspicious_endpoint) else 0

    # Step 5: Threat Escalation & Persistence k
    # G4: Source health lookback window (48 hours); remove "any row ever".
    source_lookback_hours = int(config.get("source_lookback_hours", 48)) if config else 48
    try:
        w_end_dt = datetime.fromisoformat(window_end.replace("Z", "+00:00"))
        source_lookback_start = (w_end_dt - timedelta(hours=source_lookback_hours)).isoformat().replace("+00:00", "Z")
    except Exception as e:
        logger.warning("Failed to parse window_end %s for lookback: %s", window_end, e)
        source_lookback_start = window_start

    c.execute("""
        SELECT COUNT(*) FROM os_events
        WHERE device_id = ? AND ts >= ? AND ts <= ?
    """, (device_id, source_lookback_start, window_end))
    total_device_os_rows = c.fetchone()[0]

    c.execute("""
        SELECT COUNT(*) FROM connection_events
        WHERE device_id = ? AND ts >= ? AND ts <= ?
    """, (device_id, source_lookback_start, window_end))
    total_device_conn_rows = c.fetchone()[0]

    has_os_collector = False
    has_conn_collector = False
    collectors_cfg = config.get("collectors_enabled") if config else None
    if collectors_cfg:
        if isinstance(collectors_cfg, (list, set)):
            has_os_collector = ("os_events" in collectors_cfg or "event_log" in collectors_cfg)
            has_conn_collector = ("connection_events" in collectors_cfg or "network" in collectors_cfg)
        elif isinstance(collectors_cfg, dict):
            has_os_collector = bool(collectors_cfg.get("os_events") or collectors_cfg.get("event_log"))
            has_conn_collector = bool(collectors_cfg.get("connection_events") or collectors_cfg.get("network"))

    source_avail = config.get("source_availability", {}) if config else {}
    if source_avail:
        if "os_events" in source_avail:
            has_os_collector = bool(source_avail["os_events"])
        if "connection_events" in source_avail:
            has_conn_collector = bool(source_avail["connection_events"])

    def _is_collector_enabled(cols_dict: dict, *keys: str) -> bool:
        for k in keys:
            if k in cols_dict:
                return bool(cols_dict[k])
        return False

    max_hb_gap_s = 2.0 * tick_interval_s
    w_end_epoch = _parse_iso(window_end)

    # M2: Per-tick collector heartbeat feeding triage source health (within 2 tick intervals of window_end)
    hb = config.get("collector_heartbeat") or config.get("heartbeat") if config else None
    if hb:
        hb_ts = hb.get("ts") or hb.get("timestamp") if isinstance(hb, dict) else None
        hb_fresh = True
        if hb_ts:
            try:
                hb_fresh = abs(w_end_epoch - _parse_iso(hb_ts)) <= max_hb_gap_s
            except Exception:
                hb_fresh = False
        if hb_fresh:
            hb_cols = hb.get("collectors", hb) if isinstance(hb, dict) else {}
            if isinstance(hb_cols, dict):
                if _is_collector_enabled(hb_cols, "os_events", "os", "event_log"):
                    has_os_collector = True
                if _is_collector_enabled(hb_cols, "connection_events", "connection", "network"):
                    has_conn_collector = True

    try:
        t_db_path = Path(context_db_path).parent / "telemetry.db"
        if t_db_path.exists():
            t_conn = sqlite3.connect(str(t_db_path))
            t_c = t_conn.cursor()
            t_c.execute("""
                SELECT start_ts, notes FROM events
                WHERE device_id = ? AND name IN ('collector_heartbeat', 'heartbeat') AND start_ts <= ? AND start_ts >= ?
                ORDER BY start_ts DESC LIMIT 1
            """, (device_id, window_end, source_lookback_start))
            hb_row = t_c.fetchone()
            if hb_row and hb_row[1]:
                hb_start_ts = hb_row[0]
                hb_fresh = True
                if hb_start_ts:
                    try:
                        hb_fresh = abs(w_end_epoch - _parse_iso(hb_start_ts)) <= max_hb_gap_s
                    except Exception:
                        hb_fresh = False
                if hb_fresh:
                    hb_payload = json.loads(hb_row[1])
                    hb_cols = hb_payload.get("collectors", hb_payload) if isinstance(hb_payload, dict) else {}
                    if isinstance(hb_cols, dict):
                        if _is_collector_enabled(hb_cols, "os_events", "os", "event_log"):
                            has_os_collector = True
                        if _is_collector_enabled(hb_cols, "connection_events", "connection", "network"):
                            has_conn_collector = True

            t_c.execute("""
                SELECT notes FROM events
                WHERE device_id = ? AND name = 'agent_start' AND start_ts <= ? AND start_ts >= ?
                ORDER BY start_ts DESC LIMIT 1
            """, (device_id, window_end, source_lookback_start))
            row = t_c.fetchone()
            if row and row[0]:
                payload = json.loads(row[0])
                c_en = payload.get("collectors_enabled", [])
                if isinstance(c_en, (list, set)):
                    if "os_events" in c_en or "event_log" in c_en:
                        has_os_collector = True
                    if "connection_events" in c_en or "network" in c_en:
                        has_conn_collector = True
                elif isinstance(c_en, dict):
                    if c_en.get("os_events") or c_en.get("event_log"):
                        has_os_collector = True
                    if c_en.get("connection_events") or c_en.get("network"):
                        has_conn_collector = True
            t_conn.close()
    except Exception as e:
        logger.warning("Error checking agent_start collectors for %s: %s; treating sources as missing", device_id, e)

    data_os_missing = (total_device_os_rows == 0 and not has_os_collector)
    data_conn_missing = (total_device_conn_rows == 0 and not has_conn_collector)

    cfg_missing = config.get("missing_sources", []) if config else []
    os_missing = ("os_events" in missing_sources) or ("os_events" in cfg_missing) or data_os_missing
    conn_missing = ("connection_events" in missing_sources) or ("connection_events" in cfg_missing) or data_conn_missing

    if data_os_missing and "os_events" not in evidence["os_maintenance"]["missing_sources"]:
        evidence["os_maintenance"]["missing_sources"].append("os_events")
    if data_conn_missing and "connection_events" not in evidence["network_analysis"]["missing_sources"]:
        evidence["network_analysis"]["missing_sources"].append("connection_events")

    # Mandatory Side-Scan on Explained Windows
    if candidate_verdict in ("explained_user", "explained_app", "explained_os"):
        side_scan_findings = list(suspicious_network_findings)
        if has_strong_trait:
            for p in suspicious_procs:
                pname = p.get("name", "unknown")
                traits = proc_traits_map.get(p.get("pid"), {})
                st = traits.get("strong_traits", [])
                st_desc = ", ".join(st) if st else "strong traits"
                side_scan_findings.append(f"strong trait process {pname} ({st_desc})")

        if side_scan_findings:
            sec_finding = "; ".join(side_scan_findings)
            evidence["side_scan"] = {"checked": True, "secondary_finding": sec_finding}

            # J4 (b): Secondary finding persisting k>=2 on same endpoint escalates to unexplained_threat
            # under the same data-availability gating.
            if current_k >= 2 and not os_missing and not conn_missing and suspicious_network_findings:
                final_verdict = "unexplained_threat"
                final_tier = "critical"
            else:
                final_verdict = candidate_verdict
                final_tier = "investigate"

            try:
                c.execute("""
                    INSERT OR REPLACE INTO triage_results
                    (device_id, window_start, window_end, verdict, tier, suspicious_identity, suspicious_endpoint, persistence_k, secondary_finding, evidence_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    device_id, window_start, window_end, final_verdict, final_tier,
                    suspicious_identity, suspicious_endpoint, current_k, sec_finding, json.dumps(evidence)
                ))
                conn.commit()
            except Exception as e:
                logger.error("Failed to persist triage_results: %s", e)
                conn.close()
                return {
                    "verdict": "insufficient_context",
                    "tier": "unknown",
                    "evidence": evidence,
                    "persistence_k": 0,
                    "secondary_finding": None,
                    "error": f"Failed to persist triage_results: {e}",
                }
            conn.close()
            return {
                "verdict": final_verdict,
                "tier": final_tier,
                "evidence": evidence,
                "persistence_k": current_k,
                "secondary_finding": sec_finding,
            }
        else:
            evidence["side_scan"] = {"checked": True, "secondary_finding": None}
            try:
                c.execute("""
                    INSERT OR REPLACE INTO triage_results
                    (device_id, window_start, window_end, verdict, tier, suspicious_identity, suspicious_endpoint, persistence_k, secondary_finding, evidence_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    device_id, window_start, window_end, candidate_verdict, "nominal",
                    None, None, 0, None, json.dumps(evidence)
                ))
                conn.commit()
            except Exception as e:
                logger.error("Failed to persist triage_results: %s", e)
                conn.close()
                return {
                    "verdict": "insufficient_context",
                    "tier": "unknown",
                    "evidence": evidence,
                    "persistence_k": 0,
                    "secondary_finding": None,
                    "error": f"Failed to persist triage_results: {e}",
                }
            conn.close()
            return {
                "verdict": candidate_verdict,
                "tier": "nominal",
                "evidence": evidence,
                "persistence_k": 0,
                "secondary_finding": None,
            }

    final_verdict: str
    final_tier: str

    if suspicious_network_findings:
        if current_k >= 2 and not os_missing and not conn_missing:
            final_verdict = "unexplained_threat"
            final_tier = "critical"
        else:
            final_verdict = "network_suspicious"
            final_tier = "investigate"
    elif has_strong_trait:
        # J4 (c): Strong trait with zero network evidence => unexplained_no_network at k=1
        if current_k >= 2 and not os_missing and not conn_missing:
            final_verdict = "unexplained_threat"
            final_tier = "critical"
        else:
            final_verdict = "unexplained_no_network"
            final_tier = "investigate"
    else:
        clean_network = len(conn_rows) == 0 or not suspicious_network_findings
        if clean_network and has_weak_trait:
            final_verdict = "unexplained_no_network"
            final_tier = "investigate"
        else:
            final_verdict = "network_suspicious" if suspicious_network_findings else "unexplained_no_network"
            final_tier = "investigate"

    try:
        c.execute("""
            INSERT OR REPLACE INTO triage_results
            (device_id, window_start, window_end, verdict, tier, suspicious_identity, suspicious_endpoint, persistence_k, secondary_finding, evidence_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            device_id, window_start, window_end, final_verdict, final_tier,
            suspicious_identity, suspicious_endpoint, current_k, None, json.dumps(evidence)
        ))
        conn.commit()
    except Exception as e:
        logger.error("Failed to persist triage_results: %s", e)
        conn.close()
        return {
            "verdict": "insufficient_context",
            "tier": "unknown",
            "evidence": evidence,
            "persistence_k": 0,
            "secondary_finding": None,
            "error": f"Failed to persist triage_results: {e}",
        }
    finally:
        conn.close()

    return {
        "verdict": final_verdict,
        "tier": final_tier,
        "evidence": evidence,
        "persistence_k": current_k,
        "secondary_finding": "; ".join(suspicious_network_findings) if suspicious_network_findings else None,
    }
