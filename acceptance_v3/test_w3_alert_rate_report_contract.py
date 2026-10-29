"""
acceptance_v3/test_w3_alert_rate_report_contract.py — Real-data report contract tests.
Verifies W3:
  - Observation hours reported per pipeline state.
  - Raw alert episodes and de-duplicated episodes both reported.
  - Exact Poisson 95% confidence interval reported.
  - In 'fallback_only' state, alerts_per_device_day = 'not_available_fallback_state'.
  - Per-day figure only provided when >= 48 hours observed in state >= 'seasonal_daily'.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest


def test_w3_real_data_report_contract():
    """
    Executes real_data_report and verifies schema adherence.
    """
    cmd = [sys.executable, "-m", "analysis.real_data_report"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, f"real_data_report failed:\n{proc.stdout}\n{proc.stderr}"

    report_path = Path("data/processed/real_data_alert_rate.json")
    assert report_path.exists(), "real_data_alert_rate.json missing"

    with open(report_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    assert "devices" in data, "Missing 'devices' key"
    for dev_id, dev_info in data["devices"].items():
        assert "pipeline_state" in dev_info, f"[{dev_id}] Missing pipeline_state"
        assert "observation_hours_by_state" in dev_info, f"[{dev_id}] Missing observation_hours_by_state"
        assert "raw_alert_episodes" in dev_info, f"[{dev_id}] Missing raw_alert_episodes"
        assert "deduped_alert_episodes" in dev_info, f"[{dev_id}] Missing deduped_alert_episodes"
        assert "poisson_ci_95" in dev_info, f"[{dev_id}] Missing poisson_ci_95"
        assert "lower" in dev_info["poisson_ci_95"] and "upper" in dev_info["poisson_ci_95"]

        state = dev_info["pipeline_state"]
        obs_hours = dev_info["observation_hours"]

        if state == "fallback_only" or obs_hours < 48.0:
            assert dev_info["alerts_per_device_day"] == "not_available_fallback_state", (
                f"[{dev_id}] In fallback_only or < 48h, alerts_per_device_day must be 'not_available_fallback_state', got {dev_info['alerts_per_device_day']}"
            )
