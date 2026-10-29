"""
telemetry/pipeline_runner.py — Scheduled and Incremental Pipeline Orchestration with Exclusive Lock.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path
from typing import Any, Dict, Optional

logger = logging.getLogger(__name__)


class PipelineLockError(Exception):
    """Raised when pipeline lock cannot be acquired."""
    pass


class PipelineLock:
    def __init__(self, lock_file: Path | str):
        self.lock_path = Path(lock_file)
        self._acquired = False

    def acquire(self, timeout: float = 0.5) -> bool:
        start_time = time.monotonic()
        while True:
            try:
                # O_CREAT | O_EXCL ensures atomic creation
                fd = os.open(str(self.lock_path), os.O_CREAT | os.O_EXCL | os.O_RDWR)
                os.write(fd, f"{os.getpid()}:{datetime.now(timezone.utc).isoformat()}".encode("utf-8"))
                os.close(fd)
                self._acquired = True
                return True
            except FileExistsError:
                if self._is_stale():
                    try:
                        self.lock_path.unlink()
                    except OSError:
                        pass
                    continue
                if (time.monotonic() - start_time) >= timeout:
                    raise PipelineLockError(f"Pipeline lock is held by another process: {self.lock_path}")
                time.sleep(0.05)

    def _is_stale(self, max_age_s: float = 6 * 3600) -> bool:
        """A run killed mid-way (window closed, restart) leaves its lock behind: ignore a lock whose process is gone."""
        try:
            pid = int(self.lock_path.read_text(encoding="utf-8").split(":", 1)[0])
            age = time.time() - self.lock_path.stat().st_mtime
        except (OSError, ValueError):
            return False  # unreadable right now (being written) or malformed: leave it to the timeout
        import psutil

        return age > max_age_s or not psutil.pid_exists(pid)

    def release(self) -> None:
        if self._acquired and self.lock_path.exists():
            try:
                self.lock_path.unlink()
            except OSError:
                pass
            self._acquired = False

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.release()


def build_fleet_map(
    conn: sqlite3.Connection,
    peers_db_path: Optional[Path] = None,
    now_utc: Optional[datetime] = None,
) -> Dict[str, Dict[str, Any]]:
    """
    Builds the fleet map for fleet corroboration.
    Only devices that pass both criteria are admitted:
      1. Has data in the last 24 hours (now_utc - max_ts <= 86400s).
      2. Has passed the detector's state machine readiness test based on valid 5-minute bins
         (i.e. state is not 'insufficient_history', meaning valid_bins >= 30).
    """
    from analysis.baseline_sarima import get_pipeline_state_from_valid_bins

    if now_utc is None:
        now_utc = datetime.now(timezone.utc)

    fleet_map: Dict[str, Dict[str, Any]] = {}
    cur = conn.cursor()
    all_devs = [r[0] for r in cur.execute("SELECT device_id FROM devices").fetchall()]
    for did in all_devs:
        stat_row = cur.execute(
            "SELECT COUNT(*), MAX(ts) FROM samples WHERE device_id=?", (did,)
        ).fetchone()
        cnt = stat_row[0] if stat_row else 0
        max_ts = stat_row[1] if stat_row else None

        # Check 1: Must have data within the last 24 hours
        has_recent_data = False
        if max_ts:
            try:
                max_dt = datetime.fromisoformat(max_ts.replace("Z", "+00:00"))
                if (now_utc - max_dt).total_seconds() <= 86400:
                    has_recent_data = True
            except Exception:
                pass

        if not has_recent_data:
            continue

        # Check 2: Readiness test using detector's state machine (valid 5-min bins, not raw samples)
        ts_rows = cur.execute("SELECT ts FROM samples WHERE device_id=?", (did,)).fetchall()
        bin_set = set()
        for r in ts_rows:
            try:
                dt = datetime.fromisoformat(r[0].replace("Z", "+00:00"))
                bin_set.add(int(dt.timestamp()) // 300)
            except Exception:
                pass
        valid_bins = len(bin_set)

        state_info = get_pipeline_state_from_valid_bins(valid_bins)
        if state_info.get("state") == "insufficient_history":
            continue

        uname = "default"
        if peers_db_path and peers_db_path.exists():
            try:
                with sqlite3.connect(f"file:{peers_db_path.resolve().as_posix()}?mode=ro", uri=True) as p_conn:
                    p_row = p_conn.execute("SELECT username FROM peers WHERE device_id=?", (did,)).fetchone()
                    if p_row:
                        uname = p_row[0]
            except Exception:
                pass
        fleet_map[did] = {"valid_bins": valid_bins, "username": uname}

    return fleet_map


def run_pipeline_for_all_devices(
    db_path: str = "server_data/telemetry.db",
    proc_dir: str = "data/processed",
    live_db_for_events: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Executes the analytical pipeline for all devices with an exclusive lock.
    Logs run events (start, end, row count, errors) to the events table.
    Preserves all existing artifacts in proc_dir if an execution error occurs.
    """
    p_proc = Path(proc_dir)
    p_proc.mkdir(parents=True, exist_ok=True)
    events_db = live_db_for_events or db_path
    lock_file = p_proc / "pipeline.lock"
    lock = PipelineLock(lock_file)

    t_start = datetime.now(timezone.utc).isoformat()
    rows_processed = 0

    try:
        lock.acquire(timeout=1.0)
    except PipelineLockError as e:
        logger.warning(f"Pipeline run skipped: {e}")
        return {"success": False, "error": str(e), "locked": True}

    try:
        # Check database sample count
        p_db = Path(db_path)
        if not p_db.exists():
            raise FileNotFoundError(f"Database {db_path} does not exist.")

        with sqlite3.connect(f"file:{p_db.resolve().as_posix()}?mode=ro", uri=True) as conn:
            c = conn.cursor()
            c.execute("SELECT COUNT(*) FROM samples")
            rows_processed = c.fetchone()[0]

        # Execute master analytical pipeline
        from analysis.run_all import run_pipeline
        manifest = run_pipeline(db_path=p_db, out_dir=p_proc)
        
        # Multi-device fleet corroboration and Parquet partitioning
        try:
            from telemetry.fleet_corroboration import evaluate_fleet_corroboration
            peers_db_path = p_db.parent / "peers.db"
            with sqlite3.connect(f"file:{p_db.resolve().as_posix()}?mode=ro", uri=True) as conn:
                fleet_map = build_fleet_map(conn, peers_db_path=peers_db_path)

            devices_partition_dir = Path("data/devices")
            corrob_res = evaluate_fleet_corroboration(fleet_map, partition_base_dir=str(devices_partition_dir))
            manifest["fleet_corroboration"] = corrob_res
        except Exception as f_err:
            logger.warning(f"Fleet corroboration update skipped: {f_err}")

        # Ensure generated_at is present in manifest
        t_end = datetime.now(timezone.utc).isoformat()
        manifest["generated_at"] = t_end
        (p_proc / "run_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

        # Generate 3D/2D Anomaly Landscape matrix
        try:
            from telemetry.landscape import generate_landscape_matrix
            generate_landscape_matrix(proc_dir=p_proc, db_path=p_db)
        except Exception as l_err:
            logger.warning(f"Could not update landscape matrix: {l_err}")

        # Log success event to events table
        _log_pipeline_event(events_db, t_start, t_end, rows_processed, status="success", error=None)
        return {"success": True, "rows": rows_processed, "manifest": manifest}

    except Exception as exc:
        t_err = datetime.now(timezone.utc).isoformat()
        logger.error(f"Pipeline run failed: {exc}")
        # Log failure event without deleting artifacts
        _log_pipeline_event(events_db, t_start, t_err, rows_processed, status="error", error=str(exc))
        return {"success": False, "error": str(exc), "rows": rows_processed}
    finally:
        lock.release()


def _log_pipeline_event(db_path: str, start_ts: str, end_ts: str, rows: int, status: str, error: Optional[str]) -> None:
    try:
        p_db = Path(db_path)
        if not p_db.exists():
            return
        with sqlite3.connect(str(p_db), timeout=5.0) as conn:
            notes = json.dumps({"rows": rows, "status": status, "error": error})
            conn.execute(
                "INSERT INTO events(device_id, name, label, start_ts, end_ts, notes) VALUES (?, ?, ?, ?, ?, ?)",
                ("*", "pipeline_run", "pipeline_run", start_ts, end_ts, notes),
            )
            conn.commit()
    except Exception as log_err:
        logger.warning(f"Could not log pipeline event to {db_path}: {log_err}")


class ScheduledPipelineWorker:
    """Background daemon thread running incremental pipeline refreshes every N seconds."""
    def __init__(self, db_path: str, proc_dir: str, interval_seconds: int = 600):
        self.db_path = db_path
        self.proc_dir = proc_dir
        self.interval = interval_seconds
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._run_loop, daemon=True, name="PipelineRefreshWorker")
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=2.0)

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                run_pipeline_for_all_devices(self.db_path, self.proc_dir)
            except Exception as e:
                logger.error(f"Scheduled pipeline run encountered exception: {e}")
            self._stop_event.wait(timeout=self.interval)
