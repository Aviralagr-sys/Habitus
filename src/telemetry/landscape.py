"""
telemetry/landscape.py — Generates Analytical 3D/2D Anomaly Landscape matrix.
"""
from __future__ import annotations

import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
import numpy as np
import pandas as pd
import sqlite3

logger = logging.getLogger(__name__)

METRIC_GROUP_MAPPINGS: Dict[str, List[str]] = {
    "cpu": ["cpu.percent_total", "cpu.percent_max_core"],
    "memory": ["mem.percent", "mem.used_bytes"],
    "swap": ["swap.percent", "swap.used_bytes"],
    "disk_read": ["disk.read_bytes_rate", "disk.read_iops"],
    "disk_write": ["disk.write_bytes_rate", "disk.write_iops"],
    "net_in": ["net.bytes_recv_rate", "net.packets_recv_rate"],
    "net_out": ["net.bytes_sent_rate", "net.packets_sent_rate"],
    "connections": ["net.connections_active", "net.connections_total", "net.tcp_established"],
    "processes": ["proc.count", "proc.threads_total"],
    "load": ["cpu.load1", "cpu.load5", "load.1m"],
}

ORDERED_GROUPS = [
    "cpu",
    "memory",
    "swap",
    "disk_read",
    "disk_write",
    "net_in",
    "net_out",
    "connections",
    "processes",
    "load",
]


def generate_landscape_matrix(
    proc_dir: Path | str = "data/processed",
    device: str = "laptop-aviral",
    db_path: Optional[Path | str] = "server_data/telemetry.db",
    alert_threshold: float = 3.5,
) -> Dict[str, Any]:
    """
    Builds the 3D anomaly landscape matrix (time bins x 10 metric groups)
    using robust z-scores (|x - median| / (IQR / 1.349 + eps)).
    """
    p_proc = Path(proc_dir)
    parquet_path = p_proc / f"{device}.parquet"
    if not parquet_path.exists():
        parquet_path = p_proc / "laptop-aviral.parquet"

    if not parquet_path.exists():
        return {
            "status": "empty",
            "reason": "insufficient_history",
            "device_id": device,
            "message": "No processed parquet observations available.",
        }

    try:
        df = pd.read_parquet(parquet_path)
    except Exception as e:
        return {
            "status": "empty",
            "reason": "error_reading_parquet",
            "error": str(e),
        }

    if df.empty or "ts" not in df.columns:
        return {
            "status": "empty",
            "reason": "insufficient_history",
            "device_id": device,
        }

    df = df.sort_values("ts").reset_index(drop=True)
    time_bins = [pd.to_datetime(t).isoformat() for t in df["ts"]]

    # Compute robust z-score for each group
    group_vectors = []
    for grp in ORDERED_GROUPS:
        candidate_cols = METRIC_GROUP_MAPPINGS.get(grp, [])
        col_found = None
        for c in candidate_cols:
            if c in df.columns:
                col_found = c
                break

        if col_found is None:
            # Fallback zero vector
            group_vectors.append(np.zeros(len(df), dtype=float))
            continue

        series = pd.to_numeric(df[col_found], errors="coerce").fillna(0.0).values
        med = np.median(series)
        q75, q25 = np.percentile(series, [75, 25])
        iqr = q75 - q25
        scale = (iqr / 1.349) if iqr > 1e-6 else (np.std(series) + 1e-6)
        robust_z = np.abs(series - med) / scale
        group_vectors.append(np.round(robust_z, 3))

    # Transpose to (time_bins x 10 groups)
    matrix = np.column_stack(group_vectors).tolist()

    # Query labelled windows from events table if available
    labelled_windows = []
    if db_path and Path(db_path).exists():
        try:
            with sqlite3.connect(f"file:{Path(db_path).resolve().as_posix()}?mode=ro", uri=True) as conn:
                for row in conn.execute(
                    "SELECT id, name, label, start_ts, end_ts, notes FROM events WHERE device_id=? OR device_id='*'",
                    (device,)
                ):
                    labelled_windows.append({
                        "id": row[0],
                        "name": row[1],
                        "label": row[2],
                        "start_ts": row[3],
                        "end_ts": row[4],
                        "notes": row[5] or "",
                    })
        except Exception:
            pass

    landscape_payload = {
        "status": "ready",
        "device_id": device,
        "time_bins": time_bins,
        "metric_groups": ORDERED_GROUPS,
        "matrix": matrix,
        "alert_threshold": alert_threshold,
        "labelled_windows": labelled_windows,
        "generated_at": datetime.utcnow().isoformat() + "Z",
    }

    out_file = p_proc / "landscape_matrix.json"
    with open(out_file, "w", encoding="utf-8") as f:
        json.dump(landscape_payload, f, indent=2)

    dev_out_file = p_proc / f"landscape_matrix_{device}.json"
    with open(dev_out_file, "w", encoding="utf-8") as f:
        json.dump(landscape_payload, f, indent=2)

    return landscape_payload
