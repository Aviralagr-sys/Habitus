"""
acceptance_v2/test_v6_real_data_report.py — Real-data alert rate reporting test.
Verifies V6: `python -m analysis.real_data_report` generates `data/processed/real_data_alert_rate.json`.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path


def test_v6_real_data_alert_report_exists_and_valid():
    """
    V6: python -m analysis.real_data_report writes data/processed/real_data_alert_rate.json.
    Reports: per device, per state, bins, |z| quantiles (50/90/99/99.9), fraction |z|>3,
    alerts/hour and alerts/device-day (with persistence rule), top metrics causing alerts, observation hours.
    """
    cmd = [sys.executable, "-m", "analysis.real_data_report"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, f"real_data_report command failed:\n{proc.stdout}\n{proc.stderr}"

    report_path = Path("data/processed/real_data_alert_rate.json")
    assert report_path.exists(), f"Output file missing: {report_path}"

    with open(report_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert "devices" in data, "Missing 'devices' key in alert report"
    assert len(data["devices"]) > 0, "No device reports found"

    for dev_id, dev_data in data["devices"].items():
        assert "pipeline_state" in dev_data, f"[{dev_id}] Missing pipeline_state"
        assert "observation_hours" in dev_data, f"[{dev_id}] Missing observation_hours"
        assert "bin_count" in dev_data, f"[{dev_id}] Missing bin_count"
        assert "z_quantiles" in dev_data, f"[{dev_id}] Missing z_quantiles"
        for q in ["50", "90", "99", "99.9"]:
            assert q in dev_data["z_quantiles"], f"[{dev_id}] Missing quantile {q}"
        assert "fraction_abs_z_gt_3" in dev_data, f"[{dev_id}] Missing fraction_abs_z_gt_3"
        assert "alerts_per_hour" in dev_data, f"[{dev_id}] Missing alerts_per_hour"
        assert "alerts_per_device_day" in dev_data, f"[{dev_id}] Missing alerts_per_device_day"
        assert "persistence_k" in dev_data, f"[{dev_id}] Missing persistence_k"
        assert "top_alerting_metrics" in dev_data, f"[{dev_id}] Missing top_alerting_metrics"
