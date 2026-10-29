"""
tests/test_dashboard_api.py — Unit and Integration Tests for Telemetry Monitoring Dashboard API.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone, timedelta
from pathlib import Path

import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient

from telemetry.server import create_app, METRICS_CATALOG


@pytest.fixture
def test_env(tmp_path: Path):
    data_dir = tmp_path / "server_data"
    proc_dir = tmp_path / "processed"
    data_dir.mkdir(parents=True, exist_ok=True)
    proc_dir.mkdir(parents=True, exist_ok=True)
    api_key = "test_secret_api_key_123"

    # Pre-populate database with a test device and sample telemetry
    db_path = data_dir / "telemetry.db"
    conn = sqlite3.connect(db_path)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            device_id TEXT PRIMARY KEY,
            first_seen TEXT, last_seen TEXT, info TEXT
        );
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS samples (
            device_id TEXT NOT NULL,
            ts TEXT NOT NULL,
            interval_s REAL,
            metrics TEXT NOT NULL,
            PRIMARY KEY (device_id, ts)
        ) WITHOUT ROWID;
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT, name TEXT, label TEXT, start_ts TEXT, end_ts TEXT, notes TEXT
        );
    """)

    now = datetime.now(timezone.utc)
    # Register dev-1
    conn.execute(
        "INSERT INTO devices VALUES (?, ?, ?, ?)",
        ("dev-1", (now - timedelta(hours=2)).isoformat(), now.isoformat(),
         json.dumps({"os": "Windows", "cpu_count": 8, "ram_total": 16000000000}))
    )

    # Sample at 45 minutes ago (creating an intentional multi-bucket gap between 45m and 10m)
    t_early = now - timedelta(minutes=45)
    conn.execute("INSERT INTO samples VALUES (?, ?, ?, ?)", (
        "dev-1", t_early.isoformat(), 15.0, json.dumps({
            "cpu.percent_total": 10.0, "mem.percent": 50.0,
            "net.bytes_sent_delta": 150000, "net.bytes_recv_delta": 300000,
            "diskio.write_bytes_delta": 30000, "conn.established": 20,
            "sys.temp_mean_c": None, "sys.battery_percent": 98,
        })
    ))

    # Sample 0, 1, 2 at 10m ago
    t0 = now - timedelta(minutes=10)
    for i in range(3):
        ts = (t0 + timedelta(seconds=i * 15)).isoformat()
        metrics = {
            "cpu.percent_total": 20.0 + i * 5,
            "mem.percent": 50.0,
            "net.bytes_sent_delta": 150000,   # 150,000 bytes over 15s -> 10,000 bytes/sec
            "net.bytes_recv_delta": 300000,   # 300,000 bytes over 15s -> 20,000 bytes/sec
            "diskio.write_bytes_delta": 45000,# 45,000 bytes over 15s -> 3,000 bytes/sec
            "conn.established": 25,
            "sys.temp_mean_c": None,          # unsupported sensor test
            "sys.battery_percent": 95,
        }
        conn.execute("INSERT INTO samples VALUES (?, ?, ?, ?)", ("dev-1", ts, 15.0, json.dumps(metrics)))

    # Sample 3, 4 at 2 minutes ago (creating an intentional gap between 10m ago and 2m ago)
    t1 = now - timedelta(minutes=2)
    for i in range(2):
        ts = (t1 + timedelta(seconds=i * 15)).isoformat()
        metrics = {
            "cpu.percent_total": 40.0 + i * 5,
            "mem.percent": 55.0,
            "net.bytes_sent_delta": 300000,   # 300,000 bytes over 15s -> 20,000 bytes/sec
            "net.bytes_recv_delta": 600000,   # 600,000 bytes over 15s -> 40,000 bytes/sec
            "diskio.write_bytes_delta": 90000,# 90,000 bytes over 15s -> 6,000 bytes/sec
            "conn.established": 30,
            "sys.temp_mean_c": None,
            "sys.battery_percent": 90,
        }
        conn.execute("INSERT INTO samples VALUES (?, ?, ?, ?)", ("dev-1", ts, 15.0, json.dumps(metrics)))

    # Latest sample at 10 seconds ago (fresh/online)
    t_latest = now - timedelta(seconds=10)
    latest_metrics = {
        "cpu.percent_total": 15.0,
        "mem.percent": 52.0,
        "net.bytes_sent_delta": 150000,
        "net.bytes_recv_delta": 300000,
        "diskio.write_bytes_delta": 30000,
        "conn.established": 28,
        "sys.temp_mean_c": None,
        "sys.battery_percent": 88,
    }
    conn.execute("INSERT INTO samples VALUES (?, ?, ?, ?)", ("dev-1", t_latest.isoformat(), 15.0, json.dumps(latest_metrics)))

    conn.commit()
    conn.close()

    app = create_app(data_dir=data_dir, api_key=api_key, processed_dir=proc_dir)
    client = TestClient(app)

    return {
        "client": client,
        "api_key": api_key,
        "data_dir": data_dir,
        "proc_dir": proc_dir,
        "headers": {"X-API-Key": api_key},
        "db_path": db_path,
    }


def test_auth_enforcement(test_env):
    client = test_env["client"]
    # Missing key -> 401
    r1 = client.get("/api/telemetry/latest?device=dev-1")
    assert r1.status_code == 401
    assert "bad api key" in r1.text

    # Wrong key -> 401
    r2 = client.get("/api/telemetry/latest?device=dev-1", headers={"X-API-Key": "wrong_key"})
    assert r2.status_code == 401

    # Valid key -> 200
    r3 = client.get("/api/telemetry/latest?device=dev-1", headers=test_env["headers"])
    assert r3.status_code == 200


def test_telemetry_latest_endpoint(test_env):
    client = test_env["client"]
    headers = test_env["headers"]

    # 1. Successful query
    r = client.get("/api/telemetry/latest?device=dev-1", headers=headers)
    assert r.status_code == 200
    data = r.json()
    assert data["device_id"] == "dev-1"
    assert data["status"] == "online"
    assert data["age_seconds"] < 60
    assert data["interval_s"] == 15.0
    assert "metrics" in data
    assert "rates" in data

    # Verify counter rate calculation on latest sample: 150,000 bytes / 15s = 10,000 bytes/sec
    assert data["rates"]["net.bytes_sent_rate"] == 10000.0
    assert data["rates"]["net.bytes_recv_rate"] == 20000.0

    # 2. Auto-select when only 1 device registered
    r_auto = client.get("/api/telemetry/latest", headers=headers)
    assert r_auto.status_code == 200
    assert r_auto.json()["device_id"] == "dev-1"

    # 3. Non-existent device -> 404
    r_404 = client.get("/api/telemetry/latest?device=non_existent_device", headers=headers)
    assert r_404.status_code == 404


def test_telemetry_series_parameter_validation(test_env):
    client = test_env["client"]
    headers = test_env["headers"]

    # Invalid range -> 400
    r_range = client.get("/api/telemetry/series?device=dev-1&range=10years", headers=headers)
    assert r_range.status_code == 400
    assert "Invalid range parameter" in r_range.json()["detail"]

    # Invalid downsample -> 400
    r_ds = client.get("/api/telemetry/series?device=dev-1&downsample=3days", headers=headers)
    assert r_ds.status_code == 400
    assert "Invalid downsample parameter" in r_ds.json()["detail"]

    # Invalid metric name -> 400
    r_m = client.get("/api/telemetry/series?device=dev-1&metrics=arbitrary_unsupported_metric", headers=headers)
    assert r_m.status_code == 400
    assert "Invalid metric" in r_m.json()["detail"]

    # Non-existent device -> 404
    r_dev = client.get("/api/telemetry/series?device=unknown_laptop", headers=headers)
    assert r_dev.status_code == 404


def test_telemetry_series_counter_rates_and_gaps(test_env):
    client = test_env["client"]
    headers = test_env["headers"]

    # Request 5m downsampling over 1h
    r = client.get(
        "/api/telemetry/series?device=dev-1&range=1h&downsample=5m&metrics=net.bytes_sent_delta,cpu.percent_total",
        headers=headers,
    )
    assert r.status_code == 200
    data = r.json()
    assert data["device_id"] == "dev-1"
    assert "net.bytes_sent_delta" in data["series"]
    assert "cpu.percent_total" in data["series"]

    # Verify that counter delta is divided by the actual covered duration
    sent_series = data["series"]["net.bytes_sent_delta"]
    valid_rates = [v for v in sent_series if v is not None]
    assert len(valid_rates) > 0
    # In the first cluster, 150000 / 15 = 10000 bytes/sec
    assert 10000.0 in valid_rates

    # Verify gap preservation: empty 5m buckets must yield None/null, NOT 0.0!
    assert None in sent_series, "Missing time buckets must contain explicit null, never zero"
    assert len(data["gaps"]) > 0, "Telemetry gaps must be explicitly identified in metadata"


def test_telemetry_series_raw_mode(test_env):
    client = test_env["client"]
    headers = test_env["headers"]

    r = client.get(
        "/api/telemetry/series?device=dev-1&range=1h&downsample=raw&metrics=cpu.percent_total,net.bytes_sent_delta",
        headers=headers,
    )
    assert r.status_code == 200
    data = r.json()
    assert data["downsample"] == "raw"
    assert data["point_count"] == 7  # exact 7 raw samples
    # Rate conversion check for raw counter (150,000 / 15.0 = 10,000)
    assert data["series"]["net.bytes_sent_delta"][0] == 10000.0
    # Gauge preserved (t_early has 10.0)
    assert data["series"]["cpu.percent_total"][0] == 10.0


def test_metrics_catalog_endpoint(test_env):
    client = test_env["client"]
    headers = test_env["headers"]

    # 1. General catalog without device
    r = client.get("/api/metrics/catalog", headers=headers)
    assert r.status_code == 200
    data = r.json()
    assert data["total_metrics"] == len(METRICS_CATALOG)
    assert len(data["catalog"]) == len(METRICS_CATALOG)

    # Verify entry fields
    entry = data["catalog"][0]
    assert "key" in entry
    assert "group" in entry
    assert "type" in entry
    assert "label" in entry
    assert "is_counter" in entry

    # 2. Catalog with device (testing OS sensor availability check)
    r_dev = client.get("/api/metrics/catalog?device=dev-1", headers=headers)
    assert r_dev.status_code == 200
    cat = r_dev.json()["catalog"]
    
    # cpu.percent_total is supported on dev-1
    cpu_meta = next(m for m in cat if m["key"] == "cpu.percent_total")
    assert cpu_meta["is_supported_by_os"] is True

    # sys.temp_mean_c is None on dev-1 (unsupported sensor)
    temp_meta = next(m for m in cat if m["key"] == "sys.temp_mean_c")
    assert temp_meta["is_supported_by_os"] is False


def test_analytics_status_with_real_and_missing_artifacts(test_env):
    client = test_env["client"]
    headers = test_env["headers"]
    proc_dir = test_env["proc_dir"]

    # Case 1: Artifacts missing -> returns unavailable with reason
    r1 = client.get("/api/analytics/status?device=dev-1", headers=headers)
    assert r1.status_code == 200
    data1 = r1.json()
    assert data1["status"] == "unavailable"
    assert data1["reason"] == "scores_artifact_missing"
    assert data1["has_usable_scores"] is False
    assert len(data1["disclaimers"]) > 0

    # Case 2: Create synthetic Task 6 scores and Task 8 corroboration in proc_dir
    times = pd.date_range("2026-10-15 10:00:00", periods=5, freq="5min", tz="UTC")
    df_scores = pd.DataFrame({
        "device_id": ["dev-1"] * 5,
        "ts": times,
        "metric": ["cpu.percent_total"] * 5,
        "z_score": [np.nan] * 5,
        "z_component": [np.nan] * 5,
        "fft_peak_strength": [np.nan] * 5,
        "acf_peak_strength": [np.nan] * 5,
        "w_z": [0.6] * 5,
        "w_p": [0.4] * 5,
        "anomaly_score": [np.nan] * 5,
        "score_status": ["insufficient_history"] * 5,
        "forecast_method": ["insufficient_history"] * 5,
        "periodicity_method": ["none"] * 5,
        "is_interpolated": [False] * 5,
    })
    df_scores.to_parquet(proc_dir / "dev-1_anomaly_scores.parquet", index=False)

    df_corrob = pd.DataFrame({
        "device_id": ["dev-1"] * 5,
        "ts": times,
        "metric": ["cpu.percent_total"] * 5,
        "primary_anomaly_score": [np.nan] * 5,
        "primary_score_status": ["insufficient_history"] * 5,
        "is_interpolated": [False] * 5,
        "peer_usable_count": [0] * 5,
        "corroboration_count": [0] * 5,
        "corroborating_devices": ["[]"] * 5,
        "peer_score_max": [np.nan] * 5,
        "peer_score_mean": [np.nan] * 5,
        "corroboration_ratio": [np.nan] * 5,
        "corroboration_status": ["insufficient_fleet_devices"] * 5,
    })
    df_corrob.to_parquet(proc_dir / "dev-1_cross_device_corroboration.parquet", index=False)

    r2 = client.get("/api/analytics/status?device=dev-1", headers=headers)
    assert r2.status_code == 200
    data2 = r2.json()
    assert data2["status"] == "insufficient_history"
    assert data2["has_usable_scores"] is False
    assert data2["score_status_distribution"] == {"insufficient_history": 5}
    assert data2["corroboration_status"] == "insufficient_fleet_devices"
    assert data2["peer_usable_count"] == 0
    assert len(data2["timeline"]) == 5


def test_read_only_database_guarantee(test_env):
    client = test_env["client"]
    headers = test_env["headers"]
    db_path = test_env["db_path"]

    # Measure sample and device counts before GET requests
    conn = sqlite3.connect(db_path)
    count_before = conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0]
    dev_before = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
    conn.close()

    # Issue multiple read-only API requests
    client.get("/api/telemetry/latest?device=dev-1", headers=headers)
    client.get("/api/telemetry/series?device=dev-1&range=1h&downsample=5m", headers=headers)
    client.get("/api/analytics/status?device=dev-1", headers=headers)
    client.get("/api/metrics/catalog?device=dev-1", headers=headers)

    # Confirm database row counts are completely unchanged
    conn = sqlite3.connect(db_path)
    count_after = conn.execute("SELECT COUNT(*) FROM samples").fetchone()[0]
    dev_after = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
    conn.close()

    assert count_before == count_after == 7
    assert dev_before == dev_after == 1


def test_existing_endpoints_compatibility(test_env):
    client = test_env["client"]
    headers = test_env["headers"]

    # 1. GET /api/devices
    r_dev = client.get("/api/devices", headers=headers)
    assert r_dev.status_code == 200
    assert len(r_dev.json()) == 1

    # 2. GET /api/export.csv
    r_exp = client.get("/api/export.csv", headers=headers)
    assert r_exp.status_code == 200
    assert "cpu.percent_total" in r_exp.text

    # 3. GET /
    r_home = client.get("/")
    assert r_home.status_code == 200
    # With frontend/dist built (as on the live laptop) the dashboard replaces the plain status page.
    assert "Telemetry server" in r_home.text or '<div id="root">' in r_home.text
