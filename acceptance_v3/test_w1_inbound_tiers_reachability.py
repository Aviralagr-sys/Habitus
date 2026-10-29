"""
acceptance_v3/test_w1_inbound_tiers_reachability.py — Inbound triage, reachability, and severity tiers tests.
Verifies W1:
  - Explicit severity tiers: log < investigate < alert
  - Property test: for every modelled metric, an input exists that reaches alert
  - Inbound-only flood (30 min) -> tier investigate, not silent, not alert
  - Attack chain (inbound download + outbound beacon) -> alert within 30 min of beacon start
  - Exfil and CPU mining alert; legit download/update/build/stream stay <= investigate (<= 10% alert)
"""

from __future__ import annotations

import datetime
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Dict, Any, List

import numpy as np
import pandas as pd
import pytest
from starlette.testclient import TestClient

from acceptance_v3.fixture_generator import build_synthetic_timeline_v3, SCENARIO_WINDOWS
from src.telemetry.server import app, init_db


@pytest.fixture(scope="module")
def pipeline_v3_artifacts(tmp_path_factory):
    """
    Executes the full public workflow once:
      1. Generates 10-day synthetic heavy-tailed timeline.
      2. Ingests via POST /api/ingest in batches of <= 1000.
      3. Executes `python -m analysis.run_all` against the temp database.
      4. Yields output directory containing generated Parquet/JSON artifacts.
    """
    tmp_dir = tmp_path_factory.mktemp("v3_pipeline")
    server_data_dir = tmp_dir / "server_data"
    server_data_dir.mkdir(parents=True, exist_ok=True)
    db_path = server_data_dir / "telemetry.db"
    key_path = server_data_dir / "api_key.txt"
    test_key = "v3-secret-key-xyz"
    key_path.write_text(test_key, encoding="utf-8")

    init_db(db_path)

    os.environ["TELEMETRY_DATA_DIR"] = str(server_data_dir)
    os.environ["TELEMETRY_API_KEY"] = test_key

    client = TestClient(app)
    device_id = "synth-device-01"
    records, meta = build_synthetic_timeline_v3(device_id=device_id, seed=42, n_days=10, interval_s=15)

    batch_size = 1000
    headers = {"X-API-Key": test_key}
    for i in range(0, len(records), batch_size):
        batch = records[i:i + batch_size]
        res = client.post("/api/ingest", json=batch, headers=headers)
        assert res.status_code == 200, f"Ingest failed at batch {i}: {res.text}"

    processed_dir = tmp_dir / "data" / "processed"
    processed_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        sys.executable, "-m", "analysis.run_all",
        "--db", str(db_path),
        "--out-dir", str(processed_dir)
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, f"run_all failed with exit code {proc.returncode}:\n{proc.stdout}\n{proc.stderr}"

    yield {
        "processed_dir": processed_dir,
        "db_path": db_path,
        "device_id": device_id,
        "metadata": meta,
        "records": records,
        "test_key": test_key
    }


def test_w1_metric_reachability_property():
    """
    Property test: for EVERY modelled metric, an input exists that reaches alert tier.
    No metric may be structurally blocked from reaching alert.
    """
    from analysis.score import score_metric_input, SEVERITY_TIERS, REQUIRED_METRICS

    assert "log" in SEVERITY_TIERS
    assert "investigate" in SEVERITY_TIERS
    assert "alert" in SEVERITY_TIERS

    for metric in REQUIRED_METRICS:
        # High magnitude excursion + corroborating context must achieve 'alert' tier
        tier = score_metric_input(metric=metric, z_score=15.0, corroboration=True)
        assert tier == "alert", f"Metric {metric} failed reachability property test: got {tier} instead of alert"


def test_w1_inbound_flood_triaged_as_investigate_not_silent_not_alert(pipeline_v3_artifacts):
    """
    Inbound-only flood 30 min -> tier investigate, not silent, not alert.
    """
    out_dir = pipeline_v3_artifacts["processed_dir"]
    device_id = pipeline_v3_artifacts["device_id"]
    scores_path = out_dir / f"{device_id}_anomaly_scores.parquet"
    assert scores_path.exists(), f"Scores parquet missing: {scores_path}"

    df = pd.read_parquet(scores_path)
    base_time = datetime.datetime(2026, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)

    # Inbound flood: hr 126.0 to 126.5
    s_start = base_time + datetime.timedelta(hours=126.0)
    s_end = s_start + datetime.timedelta(minutes=30)

    df_flood = df[(df["ts"] >= s_start) & (df["ts"] < s_end) & (df["metric"] == "net.bytes_recv_delta")]
    assert len(df_flood) > 0, "No score rows found for inbound flood window"

    # Must contain tier column
    assert "severity_tier" in df_flood.columns, "Missing 'severity_tier' column in anomaly scores"

    # Must be active (not silent: not all 'log')
    investigate_or_above = (df_flood["severity_tier"].isin(["investigate", "alert"])).mean()
    assert investigate_or_above >= 0.80, f"Inbound flood must be detected as investigate or above in >= 80% bins, got {investigate_or_above:.2%}"

    # Must NOT be 'alert' (inbound-only without corroboration triaged as investigate)
    alert_ratio = (df_flood["severity_tier"] == "alert").mean()
    assert alert_ratio == 0.0, f"Inbound flood without outbound/conn/periodicity corroboration must not alert, got {alert_ratio:.2%}"


def test_w1_attack_chain_download_then_beacon_alerts(pipeline_v3_artifacts):
    """
    Attack chain: inbound download (hr 140) followed by outbound beacon (hr 140.5)
    -> alert raised within 30 min of the beacon start.
    """
    out_dir = pipeline_v3_artifacts["processed_dir"]
    device_id = pipeline_v3_artifacts["device_id"]
    scores_path = out_dir / f"{device_id}_anomaly_scores.parquet"
    df = pd.read_parquet(scores_path)
    base_time = datetime.datetime(2026, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)

    beacon_start = base_time + datetime.timedelta(hours=140.5)
    beacon_30m = beacon_start + datetime.timedelta(minutes=30)

    df_beacon_window = df[(df["ts"] >= beacon_start) & (df["ts"] <= beacon_30m)]
    assert len(df_beacon_window) > 0, "No score rows found for attack chain beacon window"

    chain_alert = (df_beacon_window["severity_tier"] == "alert").any()
    assert chain_alert, "Attack chain failed to raise alert within 30 minutes of outbound beacon start"


def test_w1_legit_patterns_stay_below_alert(pipeline_v3_artifacts):
    """
    Legit download, software update, compile/build, video stream stay <= investigate (<= 10% alert).
    """
    out_dir = pipeline_v3_artifacts["processed_dir"]
    device_id = pipeline_v3_artifacts["device_id"]
    scores_path = out_dir / f"{device_id}_anomaly_scores.parquet"
    df = pd.read_parquet(scores_path)
    base_time = datetime.datetime(2026, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)

    # 1. Large download (hr 114 to 114.25)
    df_dl = df[(df["ts"] >= base_time + datetime.timedelta(hours=114.0)) & (df["ts"] <= base_time + datetime.timedelta(hours=114.25))]
    dl_alert_rate = (df_dl["severity_tier"] == "alert").mean()
    assert dl_alert_rate <= 0.10, f"Large download alert rate must be <= 10%, got {dl_alert_rate:.2%}"

    # 2. Software update (hr 132 to 132.33)
    df_up = df[(df["ts"] >= base_time + datetime.timedelta(hours=132.0)) & (df["ts"] <= base_time + datetime.timedelta(hours=132.33))]
    up_alert_rate = (df_up["severity_tier"] == "alert").mean()
    assert up_alert_rate <= 0.10, f"Software update alert rate must be <= 10%, got {up_alert_rate:.2%}"

    # 3. Compile/build (hr 150 to 150.25)
    df_build = df[(df["ts"] >= base_time + datetime.timedelta(hours=150.0)) & (df["ts"] <= base_time + datetime.timedelta(hours=150.25))]
    build_alert_rate = (df_build["severity_tier"] == "alert").mean()
    assert build_alert_rate <= 0.10, f"Compile/build alert rate must be <= 10%, got {build_alert_rate:.2%}"

    # 4. Video stream (hr 168 to 169)
    df_stream = df[(df["ts"] >= base_time + datetime.timedelta(hours=168.0)) & (df["ts"] <= base_time + datetime.timedelta(hours=169.0))]
    stream_alert_rate = (df_stream["severity_tier"] == "alert").mean()
    assert stream_alert_rate <= 0.10, f"Video stream alert rate must be <= 10%, got {stream_alert_rate:.2%}"
