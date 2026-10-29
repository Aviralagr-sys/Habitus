"""
agent.py — runs on EVERY PC (including the admin PC). Samples metrics every N
seconds, stores each sample in a local spool (SQLite) first, then ships batches
to the central server. If the server/PC is unreachable the spool keeps filling
and is drained later — no data loss when laptops sleep or leave the network.

    telemetry-agent --server http://192.168.1.10:8765 --key <API_KEY> --device-id laptop-aviral
    telemetry-agent --local-only          # collect to local spool only
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import signal
import sqlite3
import sys
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Optional

import requests

from .collect import Sampler, device_info

DEFAULT_DIR = Path(os.environ.get("TELEMETRY_AGENT_DIR", Path.home() / ".telemetry-agent"))

ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001
AGENT_VERSION = "0.5.0"


def build_agent_start_event_payload(
    device_id: str,
    interval_s: int,
    flush_every: int,
    keep_awake: bool,
    collectors_enabled: Optional[List[str]] = None,
    pid: Optional[int] = None,
    self_test: Optional[Dict[str, Any]] = None,
    collector_errors: int = 0,
) -> Dict[str, Any]:
    """
    N8 & B2: agent_start gains agent_version, collectors_enabled, self_test, and collector_errors.
    """
    if collectors_enabled is None:
        collectors_enabled = ["system"]
    payload: Dict[str, Any] = {
        "pid": pid if pid is not None else os.getpid(),
        "device_id": device_id,
        "interval_s": interval_s,
        "flush_every": flush_every,
        "keep_awake": bool(keep_awake),
        "agent_version": AGENT_VERSION,
        "collectors_enabled": list(collectors_enabled),
    }
    if self_test is not None:
        payload["self_test"] = self_test
    if collector_errors:
        payload["collector_errors"] = collector_errors
    return payload


def set_keep_awake(enable: bool = True) -> bool:
    """
    Opt-in execution state toggle to prevent Windows Modern Standby / Sleep
    during continuous telemetry observation without modifying global power plans.
    """
    if platform.system() != "Windows" and not hasattr(sys, "getwindowsversion"):
        # Allow running in mock environment
        pass
    try:
        import ctypes
        if hasattr(ctypes, "windll") and hasattr(ctypes.windll, "kernel32"):
            flags = (ES_CONTINUOUS | ES_SYSTEM_REQUIRED) if enable else ES_CONTINUOUS
            ctypes.windll.kernel32.SetThreadExecutionState(flags)
            return True
    except Exception as e:
        print(f"[agent] Warning: SetThreadExecutionState failed: {e}")
    return False


def record_gap_marker(
    conn: sqlite3.Connection,
    duration_s: float,
    reason: str = "system_sleep_resume",
) -> None:
    """
    Records a structured gap marker in the local spool when monotonic clock
    detects a sleep/suspension slip > 60s, distinguishing laptop sleep from crash.
    """
    ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
    payload = json.dumps({"event_type": "gap_marker", "reason": reason, "duration_s": duration_s})
    conn.execute(
        "INSERT INTO spool(ts, interval_s, metrics) VALUES (?,?,?)",
        (ts, duration_s, payload),
    )
    conn.commit()


def emit_system_event(
    server: Optional[str],
    key: Optional[str],
    device_id: str,
    name: str,
    notes: Optional[dict] = None,
    max_retries: int = 3,
) -> None:
    """Safely emits operational system events to the server. Never raises or drops samples."""
    if not server or not key:
        return
    try:
        now_dt = datetime.now(timezone.utc)
        start_iso = now_dt.isoformat(timespec="seconds")
        end_iso = (now_dt + timedelta(seconds=1)).isoformat(timespec="seconds")
        payload = {
            "device_id": device_id,
            "name": name,
            "label": "system",
            "start_ts": start_iso,
            "end_ts": end_iso,
            "source": "system",
            "category": "system",
            "notes": json.dumps(notes or {}),
            "allow_overlap": True,
        }
        target_server = server.rstrip("/")
        if "localhost:" in target_server:
            target_server = target_server.replace("localhost:", "127.0.0.1:")
        elif target_server.endswith("localhost"):
            target_server = target_server.replace("localhost", "127.0.0.1")

        for attempt in range(max_retries):
            try:
                r = requests.post(
                    f"{target_server}/api/events",
                    json=payload,
                    headers={"X-API-Key": key},
                    timeout=5.0,
                )
                if r.status_code == 200:
                    print(f"[agent] System event '{name}' registered (id={r.json().get('id')})")
                    return
                else:
                    print(f"[agent] emit_system_event warning: HTTP {r.status_code}: {r.text[:100]}", file=sys.stderr)
            except Exception as e:
                if attempt == max_retries - 1:
                    print(f"[agent] emit_system_event failed after {max_retries} attempts: {e}", file=sys.stderr)
                time.sleep(0.5 * (attempt + 1))
    except Exception as e:
        print(f"[agent] emit_system_event unexpected error: {e}", file=sys.stderr)


class FlushResult(int):
    """
    Subclass of int returning the count of delivered rows for full backward
    compatibility, while attaching structured delivery status and error metadata.
    """

    def __new__(
        cls,
        sent: int,
        status: str = "ok",
        status_code: Optional[int] = None,
        error: Optional[str] = None,
    ):
        obj = super().__new__(cls, sent)
        obj.sent = sent
        obj.status = status  # 'ok' | 'network_error' | 'auth_error' | 'server_error'
        obj.status_code = status_code
        obj.error = error
        return obj


class DeliveryManager:
    """Manages retry backoff state across delivery flushes."""

    def __init__(
        self,
        base_backoff: float = 15.0,
        max_backoff: float = 300.0,
        max_auth_backoff: float = 300.0,
    ) -> None:
        self.base_backoff = base_backoff
        self.max_backoff = max_backoff
        self.max_auth_backoff = max_auth_backoff
        self.consecutive_errors = 0
        self.auth_errors = 0
        self.next_flush_time = 0.0

    def can_flush(self, now: float) -> bool:
        return now >= self.next_flush_time

    def record_result(self, res: FlushResult, now: float) -> float:
        if res.status == "ok":
            self.consecutive_errors = 0
            self.auth_errors = 0
            self.next_flush_time = 0.0
            return 0.0

        if res.status == "auth_error":
            self.auth_errors += 1
            # Throttled backoff for auth errors: 30s, 60s, 120s, up to max_auth_backoff (300s)
            delay = min(self.max_auth_backoff, max(30.0, 30.0 * (2 ** (self.auth_errors - 1))))
            self.next_flush_time = now + delay
            print(
                f"[agent] Auth retry throttled: next attempt in {int(delay)}s "
                f"(consecutive auth failures: {self.auth_errors})"
            )
            return delay

        # Network or server 5xx error: bounded exponential backoff
        self.consecutive_errors += 1
        delay = min(self.max_backoff, self.base_backoff * (2 ** (self.consecutive_errors - 1)))
        self.next_flush_time = now + delay
        print(
            f"[agent] Delivery retry throttled: next attempt in {int(delay)}s "
            f"(consecutive errors: {self.consecutive_errors})"
        )
        return delay


def _spool(path: Path) -> sqlite3.Connection:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS spool ("
        " id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT UNIQUE, interval_s REAL, metrics TEXT)"
    )
    conn.commit()
    return conn


def flush(
    conn: sqlite3.Connection,
    server: str,
    key: str,
    device_id: str,
    batch: int = 200,
    timeout: float = 10,
) -> FlushResult:
    """Send spooled rows to the server. Returns FlushResult (acts as int for delivered row count)."""
    sent = 0
    while True:
        rows = conn.execute(
            "SELECT id, ts, interval_s, metrics FROM spool ORDER BY id LIMIT ?", (batch,)
        ).fetchall()
        if not rows:
            return FlushResult(sent, status="ok")
        sample_list = []
        for _, ts, iv, mj in rows:
            data = json.loads(mj)
            if data.get("event_type") == "gap_marker":
                continue
            cleaned = {
                k: v for k, v in data.items()
                if v is None or isinstance(v, (int, float, bool))
            }
            sample_list.append({"ts": ts, "interval_s": iv, "metrics": cleaned})

        if not sample_list:
            conn.execute("DELETE FROM spool WHERE id <= ?", (rows[-1][0],))
            conn.commit()
            continue

        payload = {
            "device_id": device_id,
            "device": device_info(),
            "samples": sample_list,
        }
        try:
            r = requests.post(
                f"{server.rstrip('/')}/api/ingest",
                json=payload,
                headers={"X-API-Key": key},
                timeout=timeout,
            )
        except requests.RequestException as e:
            err_msg = f"{e.__class__.__name__}: {e}"
            print(f"[agent] server unreachable ({e.__class__.__name__}); {pending(conn)} samples spooled")
            return FlushResult(sent, status="network_error", error=err_msg)

        if r.status_code == 401:
            print(
                f"[agent] AUTHENTICATION ERROR (HTTP 401): Server rejected API key. "
                f"Preserving {pending(conn)} samples in local spool. Check API key configuration."
            )
            return FlushResult(sent, status="auth_error", status_code=401, error="Unauthorized: bad API key")

        if r.status_code != 200:
            print(f"[agent] server error {r.status_code}: {r.text[:200]}")
            return FlushResult(sent, status="server_error", status_code=r.status_code, error=r.text[:200])

        conn.execute("DELETE FROM spool WHERE id <= ?", (rows[-1][0],))
        conn.commit()
        sent += len(rows)


def pending(conn: sqlite3.Connection) -> int:
    return conn.execute("SELECT COUNT(*) FROM spool").fetchone()[0]


def _parse_device_id_from_cmdline(cmdline: list[str]) -> Optional[str]:
    """Parse device_id from command-line arguments, supporting both formats."""
    for i, arg in enumerate(cmdline):
        if arg == "--device-id" and i + 1 < len(cmdline):
            return cmdline[i + 1]
        if arg.startswith("--device-id="):
            return arg.split("=", 1)[1]
    return None


def check_duplicate_agent(device_id: str) -> Optional[int]:
    """
    Check if another Python process is actively running telemetry.agent for this device_id.
    Handles both '--device-id value' and '--device-id=value', as well as the default
    platform.node() when --device-id was omitted on startup.
    Avoids false positives from shell wrappers, test runners, or unrelated processes.
    """
    try:
        import psutil

        curr_pid = os.getpid()
        default_node = platform.node()

        for p in psutil.process_iter(["pid", "name"]):
            try:
                if p.pid == curr_pid:
                    continue

                # Restrict to Python processes to avoid matching PowerShell/cmd wrappers
                proc_name = (p.info.get("name") or "").lower()
                if not (proc_name.startswith("python") or proc_name.endswith("python.exe")):
                    continue

                cmdline = p.cmdline()
                if not cmdline:
                    continue

                # Ensure process is executing the telemetry agent module or script
                is_agent = False
                for i, arg in enumerate(cmdline):
                    if arg == "-m" and i + 1 < len(cmdline) and cmdline[i + 1] == "telemetry.agent":
                        is_agent = True
                        break
                    if "telemetry.agent" in arg or arg.endswith("agent.py"):
                        is_agent = True
                        break

                if not is_agent:
                    continue

                # Extract target device_id from command line
                proc_device = _parse_device_id_from_cmdline(cmdline)
                # If omitted on command line, agent defaults to platform.node()
                target_for_proc = proc_device if proc_device is not None else default_node

                if target_for_proc == device_id:
                    return p.pid

            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
                continue
    except Exception:
        pass
    return None


def _resolve_api_key(
    key: Optional[str],
    key_file: Optional[Path],
    data_dir: Optional[Path] = None,
) -> Optional[str]:
    """
    Securely resolve the API key without requiring raw credentials on the command line.
    Rules:
      1. Explicit --key argument or TELEMETRY_API_KEY environment variable.
      2. Explicit --key-file path or TELEMETRY_KEY_FILE environment variable.
         Fails fast if explicitly supplied path is missing, unreadable, or empty.
      3. Fallback candidates only if no explicit key or key-file was configured.
    """
    if key and key.strip():
        return key.strip()

    # Check for explicitly supplied key file (CLI arg or environment variable)
    explicit_file: Optional[Path] = Path(key_file) if key_file is not None else None
    source_label = "--key-file"
    if explicit_file is None:
        env_val = os.environ.get("TELEMETRY_KEY_FILE")
        if env_val:
            explicit_file = Path(env_val)
            source_label = "TELEMETRY_KEY_FILE"

    if explicit_file is not None:
        if not explicit_file.exists():
            raise FileNotFoundError(f"Configured {source_label} does not exist: {explicit_file}")
        if not explicit_file.is_file():
            raise ValueError(f"Configured {source_label} is not a regular file: {explicit_file}")
        try:
            content = explicit_file.read_text(encoding="utf-8").strip()
        except OSError as e:
            raise PermissionError(f"Cannot read configured {source_label} ({explicit_file}): {e}") from e
        if not content:
            raise ValueError(f"Configured {source_label} ({explicit_file}) is empty.")
        return content

    # Automatic fallback candidates ONLY when no explicit credential source is configured
    candidates = [
        Path("server_data/api_key.txt"),
        DEFAULT_DIR / "api_key.txt",
    ]
    if data_dir:
        candidates.insert(0, data_dir / "api_key.txt")

    for c in candidates:
        if c.is_file():
            try:
                content = c.read_text(encoding="utf-8").strip()
                if content:
                    return content
            except OSError:
                continue

    return None


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description="Telemetry agent")
    ap.add_argument(
        "--server",
        default=os.environ.get("TELEMETRY_SERVER"),
        help="Central server URL, e.g. http://192.168.1.10:8765",
    )
    ap.add_argument("--key", default=os.environ.get("TELEMETRY_API_KEY"), help="API key")
    ap.add_argument(
        "--key-file",
        type=Path,
        default=None,
        help="Path to file containing API key (avoids exposing key on command line)",
    )
    ap.add_argument(
        "--device-id",
        default=os.environ.get("TELEMETRY_DEVICE_ID", platform.node()),
        help="Unique name for this machine (default: hostname)",
    )
    ap.add_argument(
        "--interval",
        type=float,
        default=15,
        help="Seconds between samples (default 15)",
    )
    ap.add_argument(
        "--flush-every",
        type=int,
        default=4,
        help="Ship to server every N samples",
    )
    ap.add_argument("--local-only", action="store_true", help="Never contact a server")
    ap.add_argument(
        "--count",
        type=int,
        default=0,
        help="Stop after N samples (0 = run forever)",
    )
    ap.add_argument("--dir", type=Path, default=DEFAULT_DIR, help="Local spool directory")
    ap.add_argument(
        "--keep-awake",
        action="store_true",
        default=False,
        help="Opt-in: prevent Windows system sleep/standby during collection",
    )
    ap.add_argument(
        "--accept-process-telemetry",
        action="store_true",
        default=False,
        help="Opt-in: enable process, connection, and user context collectors",
    )
    a = ap.parse_args(argv)

    if a.keep_awake:
        if set_keep_awake(True):
            print("[agent] Opt-in keep-awake active (Windows Modern Standby / Sleep prevented).")
        else:
            print("[agent] Note: --keep-awake ignored (not supported on this OS platform).")

    try:
        resolved_key = _resolve_api_key(a.key, a.key_file)
    except (FileNotFoundError, PermissionError, ValueError) as e:
        sys.exit(f"[agent] Credential error: {e}")

    if not a.local_only and not (a.server and resolved_key):
        sys.exit("Need --server and --key (or --key-file, or TELEMETRY_API_KEY, or use --local-only).")

    # Guard against duplicate collectors
    existing_pid = check_duplicate_agent(a.device_id)
    if existing_pid:
        sys.exit(
            f"[agent] Telemetry agent already running for device '{a.device_id}' "
            f"(PID {existing_pid}). Aborting to prevent duplicate collection."
        )

    conn = _spool(a.dir / f"{a.device_id}.spool.db")
    sampler = Sampler()
    stop = {"flag": False}
    signal.signal(signal.SIGINT, lambda *_: stop.update(flag=True))
    signal.signal(signal.SIGTERM, lambda *_: stop.update(flag=True))

    delivery = DeliveryManager(base_backoff=a.interval, max_backoff=300.0)

    print(
        f"[agent] device_id={a.device_id} interval={a.interval}s "
        f"server={'(local only)' if a.local_only else a.server}"
    )
    # Until process/connection/context collectors exist and run in the sampling loop,
    # collectors_enabled reports strictly ["system"] even if the flag is provided.
    collectors = ["system"]

    emit_system_event(
        a.server if not a.local_only else None,
        resolved_key,
        a.device_id,
        "agent_start",
        build_agent_start_event_payload(
            device_id=a.device_id,
            interval_s=a.interval,
            flush_every=a.flush_every,
            keep_awake=bool(a.keep_awake),
            collectors_enabled=collectors,
            pid=os.getpid(),
        ),
    )
    n = 0
    next_t = time.monotonic()
    while not stop["flag"]:
        ts = datetime.now(timezone.utc).isoformat(timespec="seconds")
        metrics = sampler.sample()
        iv = metrics.pop("interval_s", None)
        if iv is not None:  # first sample has no deltas -> skip
            conn.execute(
                "INSERT OR IGNORE INTO spool(ts, interval_s, metrics) VALUES (?,?,?)",
                (ts, iv, json.dumps(metrics)),
            )
            conn.commit()
            n += 1

            now_t = time.monotonic()
            should_flush = (n % a.flush_every == 0) or (
                (delivery.consecutive_errors > 0 or delivery.auth_errors > 0)
                and delivery.can_flush(now_t)
                and pending(conn) > 0
            )

            if not a.local_only and should_flush:
                if delivery.can_flush(now_t):
                    res = flush(conn, a.server, resolved_key, a.device_id)
                    delivery.record_result(res, time.monotonic())
                    if res.status != "ok":
                        emit_system_event(
                            a.server,
                            resolved_key,
                            a.device_id,
                            "flush_failure",
                            {"status": res.status, "error": str(res.error), "pending": pending(conn)},
                        )
                else:
                    wait_rem = int(max(0, delivery.next_flush_time - now_t))
                    if n % a.flush_every == 0:
                        print(
                            f"[agent] Backoff active: {pending(conn)} samples queued locally, "
                            f"retry in {wait_rem}s"
                        )

            # High pending threshold warning (advisory only; no destructive deletion)
            p_count = pending(conn)
            if p_count >= 50000 and p_count % 1000 == 0:
                emit_system_event(
                    a.server if not a.local_only else None,
                    resolved_key,
                    a.device_id,
                    "spool_backlog",
                    {"backlog": p_count},
                )
                print(
                    f"[agent] WARNING: Local spool backlog is {p_count} samples (~{p_count * 2.2 / 1024:.1f} MB). "
                    f"Check central server reachability."
                )

            if n % 20 == 0:
                print(f"[agent] {n} samples, {pending(conn)} pending")

        if a.count and n >= a.count:
            break

        # Fixed cadence with drift compensation & sleep-resume clamp
        next_t += a.interval
        now = time.monotonic()
        if now > next_t:
            slip = now - next_t
            if slip > 60.0:
                # Monotonic jump indicates system sleep / suspension
                record_gap_marker(conn, duration_s=slip + a.interval, reason="system_sleep_resume")
                emit_system_event(
                    a.server if not a.local_only else None,
                    resolved_key,
                    a.device_id,
                    "sleep_resume_gap",
                    {"duration_s": slip + a.interval},
                )
                print(f"[agent] Resume from sleep/suspension detected ({slip:.1f}s slip). Gap marker logged.")
            # Reset next_t to resume at normal configured interval instead of spinning in catch-up loop.
            next_t = now + a.interval

        time.sleep(max(0.0, next_t - time.monotonic()))

    if a.keep_awake:
        set_keep_awake(False)

    if not a.local_only and resolved_key:
        flush(conn, a.server, resolved_key, a.device_id)  # final drain
    emit_system_event(
        a.server if not a.local_only else None,
        resolved_key,
        a.device_id,
        "agent_stop",
        {"samples": n, "pending": pending(conn)},
    )
    print(f"[agent] stopped. {n} samples taken, {pending(conn)} still pending.")



if __name__ == "__main__":
    main()
