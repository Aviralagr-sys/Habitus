"""
acceptance_v4/test_p3_anomaly_landscape.py — P3: Anomaly Landscape 3D/2D Matrix Data & Timeline Gaps.
"""

import json
import sqlite3
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from telemetry.server import create_app


@pytest.fixture
def p3_env(tmp_path: Path):
    data_dir = tmp_path / "server_data"
    proc_dir = tmp_path / "processed"
    data_dir.mkdir(parents=True, exist_ok=True)
    proc_dir.mkdir(parents=True, exist_ok=True)
    api_key = "v4_test_api_key_p3"

    db_path = data_dir / "telemetry.db"
    conn = sqlite3.connect(db_path)
    conn.execute("CREATE TABLE IF NOT EXISTS devices (device_id TEXT PRIMARY KEY, first_seen TEXT, last_seen TEXT, info TEXT);")
    conn.execute("CREATE TABLE IF NOT EXISTS samples (device_id TEXT NOT NULL, ts TEXT NOT NULL, interval_s REAL, metrics TEXT NOT NULL, PRIMARY KEY (device_id, ts)) WITHOUT ROWID;")
    conn.execute("CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY AUTOINCREMENT, device_id TEXT, name TEXT, label TEXT, start_ts TEXT, end_ts TEXT, notes TEXT);")
    conn.commit()
    conn.close()

    app = create_app(data_dir=str(data_dir), proc_dir=str(proc_dir), api_key=api_key, db_path=str(db_path))
    client = TestClient(app)
    return {"client": client, "data_dir": data_dir, "proc_dir": proc_dir, "db_path": db_path, "api_key": api_key}


def test_anomaly_landscape_endpoint_empty_and_populated_states(p3_env):
    """
    1. When no pipeline data exists, returns explicit empty state: status 'empty', reason 'insufficient_history'.
    2. When pipeline matrix is available, returns 10 groups, 5-min bins, matrix, and alert threshold.
    """
    client = p3_env["client"]
    proc_dir = p3_env["proc_dir"]
    headers = {"X-API-Key": p3_env["api_key"]}

    # 1. Empty state
    res_empty = client.get("/api/analytics/landscape?device=laptop-aviral", headers=headers)
    assert res_empty.status_code == 200
    d_empty = res_empty.json()
    assert d_empty["status"] == "empty"
    assert "reason" in d_empty

    # 2. Populated state
    time_bins = [f"2026-10-16T12:{m:02d}:00Z" for m in range(0, 60, 5)]
    metric_groups = ["cpu", "memory", "swap", "disk_read", "disk_write", "net_in", "net_out", "connections", "processes", "load"]
    matrix = [[round(0.1 * i + 0.05 * j, 3) for j in range(len(metric_groups))] for i in range(len(time_bins))]

    landscape_payload = {
        "status": "ready",
        "device_id": "laptop-aviral",
        "time_bins": time_bins,
        "metric_groups": metric_groups,
        "matrix": matrix,
        "alert_threshold": 0.60,
        "labelled_windows": [],
    }
    (proc_dir / "landscape_matrix.json").write_text(json.dumps(landscape_payload), encoding="utf-8")

    res_pop = client.get("/api/analytics/landscape?device=laptop-aviral", headers=headers)
    assert res_pop.status_code == 200
    d_pop = res_pop.json()
    assert d_pop["status"] == "ready"
    assert len(d_pop["time_bins"]) == 12
    assert d_pop["metric_groups"] == metric_groups
    assert len(d_pop["matrix"]) == 12
    assert len(d_pop["matrix"][0]) == 10
    assert d_pop["alert_threshold"] == 0.60


def test_timeline_gap_preservation_no_spline_smoothing(p3_env):
    """
    Missing bins in time series must produce None/null values, not interpolated spline connections.
    """
    from telemetry.transform import format_timeline_series_with_gaps

    bins = [
        {"ts": "2026-10-16T10:00:00Z", "val": 10.0},
        {"ts": "2026-10-16T10:05:00Z", "val": 12.0},
        # Gap from 10:05 to 10:20 (missing 10:10 and 10:15)
        {"ts": "2026-10-16T10:20:00Z", "val": 15.0},
    ]

    formatted = format_timeline_series_with_gaps(bins, expected_step_minutes=5)
    # The formatted series must explicitly contain null entries for the missing bins
    missing_entries = [entry for entry in formatted if entry["val"] is None]
    assert len(missing_entries) >= 2, f"Gaps must be preserved as null, got {missing_entries}"
