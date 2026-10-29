"""
src/telemetry/triage_runner.py — Detection source adapter and idempotent triage execution runner.

Coordinates anomaly detection windows, enforces idempotency against existing triage_results,
isolates triage errors per window, and routes outcomes to AlertStore without external network calls.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timezone
import logging
from pathlib import Path
import sqlite3
from typing import Any, Dict, List, Optional, Set, Tuple

from telemetry.alerts import AlertStore
from telemetry import triage
from telemetry.triage_metrics import CPU_METRICS, MEM_METRICS, IO_METRICS, SUPPORTED_TRIAGE_METRICS

logger = logging.getLogger(__name__)


class DetectionSource(ABC):
    """Abstract base class for reading anomaly detection windows."""

    @abstractmethod
    def list_windows(self) -> List[Dict[str, Any]]:
        """
        Returns a list of candidate detection windows:
        [
            {
                "device_id": str,
                "window_start": str,  # ISO-8601 UTC
                "window_end": str,    # ISO-8601 UTC
                "fired_metrics": List[str],
            }
        ]
        """
        pass


class FakeDetectionSource(DetectionSource):
    """In-memory detection source for testing and offline simulation."""

    def __init__(self, windows: Optional[List[Dict[str, Any]]] = None):
        self.windows: List[Dict[str, Any]] = list(windows or [])

    def add_window(
        self,
        device_id: str,
        window_start: str,
        window_end: str,
        fired_metrics: Optional[List[str]] = None,
    ) -> None:
        self.windows.append({
            "device_id": device_id,
            "window_start": window_start,
            "window_end": window_end,
            "fired_metrics": list(fired_metrics or []),
        })

    def list_windows(self) -> List[Dict[str, Any]]:
        return list(self.windows)


class ParquetDetectionSource(DetectionSource):
    """
    Adapter reading anomaly detection windows from `{device_id}_anomaly_scores.parquet`
    files produced by the analytical detector in `data/processed/`.
    Filters for severity_tier in ('alert', 'investigate') and formats detection windows.
    """

    PARQUET_METRIC_MAP: Dict[str, str] = {
        # CPU
        "cpu.percent_total": "cpu.percent_total",
        "cpu_percent": "cpu_percent",
        "cpu": "cpu",
        "cpu_pct": "cpu_pct",
        # Disk IO
        "diskio.write_bytes_delta": "disk.write_bytes_rate",
        "diskio.read_bytes_delta": "disk.read_bytes_rate",
        "write_bytes_rate": "write_bytes_rate",
        "read_bytes_rate": "read_bytes_rate",
        "disk.write_bytes_rate": "disk.write_bytes_rate",
        "disk.read_bytes_rate": "disk.read_bytes_rate",
        "disk_io": "disk_io",
        # Memory
        "memory": "memory",
        "mem_mb": "mem_mb",
        "memory_mb": "memory_mb",
        "memory_percent": "memory_percent",
        "memory_used_pct": "memory_used_pct",
        "memory.percent": "memory.percent",
        "mem.working_set_bytes": "mem.working_set_bytes",
    }

    def __init__(
        self,
        processed_dir: Path | str = "data/processed",
        min_tier: str = "investigate",
    ):
        self.processed_dir = Path(processed_dir)
        self.min_tier = min_tier
        self.passthrough_unsupported_metrics = 0

    def list_windows(self) -> List[Dict[str, Any]]:
        self.passthrough_unsupported_metrics = 0
        if not self.processed_dir.exists():
            return []

        try:
            import pandas as pd
        except ImportError:
            logger.warning("pandas not available for ParquetDetectionSource")
            return []

        windows: List[Dict[str, Any]] = []
        parquet_files = list(self.processed_dir.glob("*_anomaly_scores.parquet"))

        for p_file in parquet_files:
            try:
                df = pd.read_parquet(p_file)
                if df.empty or "ts" not in df.columns or "device_id" not in df.columns:
                    continue

                # Filter alerted rows
                if "severity_tier" in df.columns:
                    if self.min_tier == "alert":
                        mask = df["severity_tier"] == "alert"
                    else:
                        mask = df["severity_tier"].isin(["alert", "investigate"])
                    alert_df = df[mask]
                else:
                    alert_df = df[df.get("anomaly_score", 0.0) >= 0.60]

                if alert_df.empty:
                    continue

                for (dev_id, ts_val), group in alert_df.groupby(["device_id", "ts"]):
                    raw_metrics = group["metric"].dropna().unique().tolist()
                    mapped_metrics: List[str] = []
                    for m in raw_metrics:
                        if m in self.PARQUET_METRIC_MAP:
                            mapped_name = self.PARQUET_METRIC_MAP[m]
                        else:
                            mapped_name = m
                            self.passthrough_unsupported_metrics += 1
                        if mapped_name not in mapped_metrics:
                            mapped_metrics.append(mapped_name)

                    if not mapped_metrics:
                        continue

                    dt_str = str(ts_val)
                    try:
                        dt = pd.to_datetime(dt_str, utc=True)
                        w_end = dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                        w_start = (dt - pd.Timedelta(minutes=5)).strftime("%Y-%m-%dT%H:%M:%SZ")
                    except Exception:
                        continue

                    windows.append({
                        "device_id": str(dev_id),
                        "window_start": w_start,
                        "window_end": w_end,
                        "fired_metrics": mapped_metrics,
                    })
            except Exception as exc:
                logger.warning("Could not read detection parquet %s: %s", p_file, exc)
                continue

        return windows


def get_existing_triaged_windows(context_db_path: Path | str) -> Set[Tuple[str, str, str]]:
    """Retrieves all (device_id, window_start, window_end) tuples already recorded in triage_results."""
    p_db = Path(context_db_path)
    if not p_db.exists():
        return set()

    with sqlite3.connect(str(p_db)) as conn:
        try:
            cur = conn.cursor()
            rows = cur.execute("SELECT device_id, window_start, window_end FROM triage_results").fetchall()
            return {(r[0], r[1], r[2]) for r in rows}
        except sqlite3.OperationalError:
            # triage_results table may not exist yet
            return set()


def run_pending(
    source: DetectionSource,
    context_db_path: Path | str,
    store: AlertStore,
) -> Dict[str, Any]:
    """
    Executes triage for pending detection windows idempotently.
    Windows already present in triage_results are skipped.
    Errors on any single window are logged and counted without halting execution.
    Outcomes are passed to AlertStore. No external network calls are performed.
    """
    # Retry pending alert outbox rows first
    if store is not None and hasattr(store, "retry_outbox"):
        try:
            store.retry_outbox()
        except Exception as exc:
            logger.exception("Error retrying alert outbox: %s", exc)

    existing_windows = get_existing_triaged_windows(context_db_path)
    windows = source.list_windows()

    processed_count = 0
    skipped_count = 0
    error_count = 0
    alert_write_failed = []

    for w in windows:
        dev_id = w.get("device_id")
        w_start = w.get("window_start")
        w_end = w.get("window_end")
        fired = w.get("fired_metrics") or []

        if not dev_id or not w_start or not w_end:
            continue

        window_key = (dev_id, w_start, w_end)
        if window_key in existing_windows:
            skipped_count += 1
            continue

        try:
            triage_res = triage.triage(
                device_id=dev_id,
                window_start=w_start,
                window_end=w_end,
                fired_metrics=fired,
                context_db_path=context_db_path,
            )
        except Exception as exc:
            logger.exception("Triage error on window %s for device %s: %s", window_key, dev_id, exc)
            error_count += 1
            continue

        # Triage succeeded and persisted to triage_results
        existing_windows.add(window_key)

        try:
            # Route result to AlertStore
            store.record_alert(
                device_id=dev_id,
                triage_result=triage_res,
                ts=w_end,
            )
            processed_count += 1
        except Exception as exc:
            logger.exception("Alert write error on window %s for device %s: %s", window_key, dev_id, exc)
            alert_write_failed.append(w)
            try:
                if store is not None and hasattr(store, "write_outbox"):
                    store.write_outbox(
                        device_id=dev_id,
                        window_start=w_start,
                        window_end=w_end,
                        triage_result=triage_res,
                    )
            except Exception as outbox_exc:
                logger.exception("Outbox write error on window %s for device %s: %s", window_key, dev_id, outbox_exc)

    return {
        "processed": processed_count,
        "skipped_already_triaged": skipped_count,
        "errors": error_count,
        "alert_write_failed_count": len(alert_write_failed),
        "alert_write_failed": alert_write_failed,
    }
