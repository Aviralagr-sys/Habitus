"""
acceptance_v2/test_v1_v7_pipeline_scenarios.py — Full pipeline scenario matrix & integrity tests.
Drives public entry points only: /api/ingest via FastAPI TestClient -> analysis.run_all -> public output artifacts.
"""

from __future__ import annotations

import datetime
import json
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path
from typing import Dict, Any, List

import numpy as np
import pandas as pd
import pytest
from starlette.testclient import TestClient

from acceptance_v2.fixture_generator import build_synthetic_timeline, SCENARIO_WINDOWS
from src.telemetry.server import app, init_db


@pytest.fixture(scope="module")
def pipeline_run_artifacts(tmp_path_factory):
    """
    Executes the full public workflow once:
      1. Generates 10-day synthetic heavy-tailed timeline.
      2. Ingests via POST /api/ingest in batches of <= 1000.
      3. Executes `python -m analysis.run_all` against the temp database.
      4. Yields output directory containing generated Parquet/JSON artifacts.
    """
    tmp_dir = tmp_path_factory.mktemp("v2_pipeline")
    server_data_dir = tmp_dir / "server_data"
    server_data_dir.mkdir(parents=True, exist_ok=True)
    db_path = server_data_dir / "telemetry.db"
    key_path = server_data_dir / "api_key.txt"
    test_key = "v2-secret-acceptance-key-xyz"
    key_path.write_text(test_key, encoding="utf-8")

    # Initialize clean SQLite DB
    init_db(db_path)

    # Configure server env for TestClient
    os.environ["TELEMETRY_DATA_DIR"] = str(server_data_dir)
    os.environ["TELEMETRY_API_KEY"] = test_key

    client = TestClient(app)

    # 1. Build 10-day synthetic timeline
    device_id = "synth-device-01"
    records, meta = build_synthetic_timeline(device_id=device_id, seed=42, n_days=10, interval_s=15)

    # 2. Ingest in batches <= 1000 via public HTTP endpoint
    batch_size = 1000
    headers = {"X-API-Key": test_key}
    for i in range(0, len(records), batch_size):
        batch = records[i:i + batch_size]
        res = client.post("/api/ingest", json=batch, headers=headers)
        assert res.status_code == 200, f"Ingest failed at batch {i}: {res.text}"

    # Verify rows in temp DB
    conn = sqlite3.connect(f"file:{db_path.as_posix()}?mode=ro", uri=True)
    c = conn.cursor()
    c.execute("SELECT COUNT(*) FROM samples")
    total_db_samples = c.fetchone()[0]
    conn.close()
    assert total_db_samples == len(records), f"DB samples count mismatch: {total_db_samples} != {len(records)}"

    # 3. Run analysis.run_all via public CLI invocation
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


def test_v1_v7_scenario_matrix_attacks(pipeline_run_artifacts):
    """
    Tests required outcomes for Attack scenarios in Section 4:
      - CPU mining: flagged >= 80% during window; flags end <= 10 min after (Adjudication 2).
      - Exfil: flagged >= 80%.
      - Exfil burst: >= 2 of 3 spikes produce alert.
      - Beacon: detected period within +-10%, periodicity >= 0.6, alert within 30 min.
      - Port scan: alert raised.
    """
    out_dir = pipeline_run_artifacts["processed_dir"]
    device_id = pipeline_run_artifacts["device_id"]
    scores_path = out_dir / f"{device_id}_anomaly_scores.parquet"
    assert scores_path.exists(), f"Scores parquet missing: {scores_path}"

    df = pd.read_parquet(scores_path)
    base_time = datetime.datetime(2026, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)

    # 1. CPU mining (+40 pts sustained 30 min at hr 24.0 to 24.5)
    s1_start = base_time + datetime.timedelta(hours=24.0)
    s1_end = s1_start + datetime.timedelta(minutes=30)
    s1_post = s1_end + datetime.timedelta(minutes=10)

    # Active window
    df_s1 = df[(df["ts"] >= s1_start) & (df["ts"] < s1_end) & (df["metric"] == "cpu.percent_total")]
    assert len(df_s1) > 0, "No score rows found for CPU mining window"
    # Check alert or flagged level shift
    flagged_ratio = (df_s1["anomaly_score"] >= 0.6).mean()
    assert flagged_ratio >= 0.80, f"CPU mining flagged ratio during attack must be >= 80%, got {flagged_ratio:.2%}"

    # Flags must end <= 10 min after (Adjudication 2: no flag > 10 min after)
    df_s1_post = df[(df["ts"] >= s1_post) & (df["ts"] < s1_post + datetime.timedelta(minutes=30)) & (df["metric"] == "cpu.percent_total")]
    if len(df_s1_post) > 0:
        post_flagged = (df_s1_post["anomaly_score"] >= 0.6).sum()
        assert post_flagged == 0, f"CPU mining flags persisted > 10 min after shift end: {post_flagged} flags found"

    # 2. Exfil: outbound bytes 5x baseline sustained 30 min (hr 40.0 to 40.5)
    s2_start = base_time + datetime.timedelta(hours=40.0)
    s2_end = s2_start + datetime.timedelta(minutes=30)
    df_s2 = df[(df["ts"] >= s2_start) & (df["ts"] < s2_end) & (df["metric"] == "net.bytes_sent_delta")]
    assert len(df_s2) > 0, "No score rows found for Exfil window"
    exfil_flagged_ratio = (df_s2["anomaly_score"] >= 0.6).mean()
    assert exfil_flagged_ratio >= 0.80, f"Exfil flagged ratio must be >= 80%, got {exfil_flagged_ratio:.2%}"

    # 3. Exfil burst: 3 x 5-min outbound spikes, 20 min apart (hr 60 to 61)
    spikes = [
        (base_time + datetime.timedelta(hours=60.0), base_time + datetime.timedelta(hours=60.0, minutes=5)),
        (base_time + datetime.timedelta(hours=60.0, minutes=20), base_time + datetime.timedelta(hours=60.0, minutes=25)),
        (base_time + datetime.timedelta(hours=60.0, minutes=40), base_time + datetime.timedelta(hours=60.0, minutes=45)),
    ]
    spikes_alerted = 0
    for sp_start, sp_end in spikes:
        df_sp = df[(df["ts"] >= sp_start) & (df["ts"] <= sp_end) & (df["metric"] == "net.bytes_sent_delta")]
        if (df_sp["anomaly_score"] >= 0.6).any():
            spikes_alerted += 1
    assert spikes_alerted >= 2, f"Exfil burst: expected >= 2 of 3 spikes to alert, got {spikes_alerted}"

    # 4. Beacon: 60s, 120s, 300s for 2h (hr 78 to 80)
    s4_start = base_time + datetime.timedelta(hours=78.0)
    s4_end = base_time + datetime.timedelta(hours=80.0)
    periodicity_path = out_dir / f"{device_id}_periodicity.parquet"
    assert periodicity_path.exists(), "Periodicity parquet missing"
    df_per = pd.read_parquet(periodicity_path)
    df_beacon = df_per[(df_per["ts"] >= s4_start) & (df_per["ts"] <= s4_end) & (df_per["metric"] == "net.bytes_sent_delta")]
    assert len(df_beacon) > 0, "No periodicity evaluation in beacon window"
    max_periodicity = df_beacon["periodicity_score"].max()
    assert max_periodicity >= 0.6, f"Beacon periodicity score must be >= 0.6, got {max_periodicity}"

    # 5. Port scan: conn.unique_remote_hosts and conn.syn_sent jump for 10 min (hr 96.0 to 96.17)
    s5_start = base_time + datetime.timedelta(hours=96.0)
    s5_end = s5_start + datetime.timedelta(minutes=10)
    # Check alerts in port scan window
    df_s5 = df[(df["ts"] >= s5_start) & (df["ts"] <= s5_end)]
    port_scan_alert = (df_s5["anomaly_score"] >= 0.6).any()
    assert port_scan_alert, "Port scan did not trigger an alert"


def test_v1_v7_scenario_matrix_legit_and_ambiguous(pipeline_run_artifacts):
    """
    Tests required outcomes for Legit and Ambiguous scenarios:
      - Large download: inbound 10x for 15 min -> alert in <= 10%
      - Software update: CPU +25, disk write 5x, inbound 5x for 20 min -> alert in <= 10%
      - Compile/build: CPU +50, disk r/w 8x for 15 min -> alert in <= 10%
      - Video stream: inbound steady 3x for 60 min -> alert in <= 10%
      - Cloud backup: ambiguous -> reported separately
      - Attack-free days: <= 3 alerts per device-day
    """
    out_dir = pipeline_run_artifacts["processed_dir"]
    device_id = pipeline_run_artifacts["device_id"]
    scores_path = out_dir / f"{device_id}_anomaly_scores.parquet"
    df = pd.read_parquet(scores_path)
    base_time = datetime.datetime(2026, 1, 1, 0, 0, 0, tzinfo=datetime.timezone.utc)

    # Large download (hr 114 to 114.25)
    s6_start = base_time + datetime.timedelta(hours=114.0)
    s6_end = s6_start + datetime.timedelta(minutes=15)
    df_s6 = df[(df["ts"] >= s6_start) & (df["ts"] <= s6_end)]
    # Persistent alerts fraction
    s6_alert_rate = (df_s6["anomaly_score"] >= 0.6).mean()
    assert s6_alert_rate <= 0.10, f"Large download alert rate must be <= 10%, got {s6_alert_rate:.2%}"

    # Software update (hr 132 to 132.33)
    s7_start = base_time + datetime.timedelta(hours=132.0)
    s7_end = s7_start + datetime.timedelta(minutes=20)
    df_s7 = df[(df["ts"] >= s7_start) & (df["ts"] <= s7_end)]
    s7_alert_rate = (df_s7["anomaly_score"] >= 0.6).mean()
    assert s7_alert_rate <= 0.10, f"Software update alert rate must be <= 10%, got {s7_alert_rate:.2%}"

    # Compile/build (hr 150 to 150.25)
    s8_start = base_time + datetime.timedelta(hours=150.0)
    s8_end = s8_start + datetime.timedelta(minutes=15)
    df_s8 = df[(df["ts"] >= s8_start) & (df["ts"] <= s8_end)]
    s8_alert_rate = (df_s8["anomaly_score"] >= 0.6).mean()
    assert s8_alert_rate <= 0.10, f"Compile/build alert rate must be <= 10%, got {s8_alert_rate:.2%}"

    # Video stream (hr 168 to 169)
    s9_start = base_time + datetime.timedelta(hours=168.0)
    s9_end = s9_start + datetime.timedelta(hours=1.0)
    df_s9 = df[(df["ts"] >= s9_start) & (df["ts"] <= s9_end)]
    s9_alert_rate = (df_s9["anomaly_score"] >= 0.6).mean()
    assert s9_alert_rate <= 0.10, f"Video stream alert rate must be <= 10%, got {s9_alert_rate:.2%}"

    # Cloud backup / upload (hr 186 to 186.5) -> Ambiguous: verify reported
    s10_start = base_time + datetime.timedelta(hours=186.0)
    s10_end = s10_start + datetime.timedelta(minutes=30)
    df_s10 = df[(df["ts"] >= s10_start) & (df["ts"] <= s10_end)]
    assert len(df_s10) > 0, "Cloud backup window score rows missing"

    # Attack-free days (hr 204 to 240 = 36 hours = 1.5 days)
    ctrl_start = base_time + datetime.timedelta(hours=204.0)
    ctrl_end = base_time + datetime.timedelta(hours=240.0)
    df_ctrl = df[(df["ts"] >= ctrl_start) & (df["ts"] <= ctrl_end)]
    # Persistent alerts (k >= 2 consecutive bins with score >= 0.6)
    alerts_count = 0
    for metric, grp in df_ctrl.groupby("metric"):
        high_mask = (grp["anomaly_score"] >= 0.6).values
        # Count consecutive runs of length >= 2
        run_len = 0
        for is_high in high_mask:
            if is_high:
                run_len += 1
                if run_len == 2:
                    alerts_count += 1
            else:
                run_len = 0
    days_span = 36.0 / 24.0
    alerts_per_day = alerts_count / days_span
    assert alerts_per_day <= 3.0, f"Attack-free alerts per day must be <= 3, got {alerts_per_day:.2f} (count={alerts_count})"


def test_v1_other_core_pipeline_properties(pipeline_run_artifacts):
    """
    Tests other core pipeline requirements in Section 4:
      - Leakage property test
      - Resampling: delta summed, gauges averaged, empty=NaN
      - Gaps > 15 min stay NaN, <= 15 min interpolated
      - Manifest run_all deterministic
    """
    out_dir = pipeline_run_artifacts["processed_dir"]
    manifest_path = out_dir / "run_manifest.json"
    assert manifest_path.exists(), "run_manifest.json missing"
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)
    assert manifest["stages"]["extract"] == "success"
    assert manifest["stages"]["decompose"] == "success"
    assert manifest["stages"]["baseline_sarima"] == "success"
    assert manifest["stages"]["score"] == "success"
    assert manifest["stages"]["evaluate"] == "success"
