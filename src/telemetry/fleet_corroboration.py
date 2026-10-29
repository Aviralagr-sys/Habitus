"""
telemetry/fleet_corroboration.py — Evaluates fleet corroboration and writes per-device Parquet partitions.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Dict, Optional
import pandas as pd


def evaluate_fleet_corroboration(
    fleet: Dict[str, Dict[str, Any]],
    partition_base_dir: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Evaluates fleet corroboration readiness across registered peers.
    - 0 or 1 device: corroboration is inactive ('single_device_only').
    - >= 2 devices: corroboration activates with participating device count.
    - Writes per-device partitions to partition_base_dir/<username>/<device_id>/ (Parquet).
    """
    device_count = len(fleet) if fleet else 0

    if partition_base_dir:
        base_path = Path(partition_base_dir)
        for dev_id, dev_info in (fleet or {}).items():
            username = dev_info.get("username", "default")
            dev_dir = base_path / username / dev_id
            dev_dir.mkdir(parents=True, exist_ok=True)

            # Export partitioned Parquet representation
            sample_records = dev_info.get("samples", [])
            if sample_records:
                df = pd.DataFrame(sample_records)
            else:
                # Minimal partition schema placeholder
                df = pd.DataFrame([{"device_id": dev_id, "valid_bins": dev_info.get("valid_bins", 0)}])
            try:
                parquet_path = dev_dir / "samples.parquet"
                df.to_parquet(parquet_path, index=False)
            except Exception:
                pass

    if device_count < 2:
        return {
            "corroboration_active": False,
            "reason": "single_device_only",
            "participating_devices_count": device_count,
            "status": "insufficient_history",
        }

    return {
        "corroboration_active": True,
        "reason": "fleet_corroboration_active",
        "participating_devices_count": device_count,
        "status": "corroborating",
    }
