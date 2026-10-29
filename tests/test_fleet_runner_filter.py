import sqlite3
import pytest
from datetime import datetime, timezone, timedelta
from pathlib import Path

from telemetry.pipeline_runner import build_fleet_map
from telemetry.fleet_corroboration import evaluate_fleet_corroboration


@pytest.fixture
def init_db(tmp_path):
    """Creates a temporary SQLite database with devices and samples tables."""
    db_path = tmp_path / "telemetry.db"
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "CREATE TABLE devices (device_id TEXT PRIMARY KEY, first_seen TEXT, last_seen TEXT, info TEXT);"
        )
        conn.execute(
            "CREATE TABLE samples (device_id TEXT NOT NULL, ts TEXT NOT NULL, interval_s REAL, metrics TEXT, PRIMARY KEY (device_id, ts));"
        )
        conn.commit()
    return db_path


def test_fleet_filter_excludes_device_with_3_minutes_data(init_db, tmp_path):
    """
    A device with only 3 minutes of data has at most 1 distinct 5-minute bin (valid_bins=1 < 30).
    The detector state machine evaluates this as insufficient_history, so it must be excluded.
    """
    now_utc = datetime(2026, 10, 17, 12, 0, 0, tzinfo=timezone.utc)
    with sqlite3.connect(init_db) as conn:
        conn.execute("INSERT INTO devices VALUES ('dev-3min', '2026-10-17T11:57:00Z', '2026-10-17T12:00:00Z', '{}')")
        # 12 samples over 3 minutes (15s intervals)
        for i in range(12):
            sample_ts = (now_utc - timedelta(seconds=i * 15)).isoformat()
            conn.execute("INSERT INTO samples VALUES ('dev-3min', ?, 15.0, '{}')", (sample_ts,))
        conn.commit()

        fleet_map = build_fleet_map(conn, now_utc=now_utc)

    assert "dev-3min" not in fleet_map, "Device with 3 minutes of data must be excluded due to insufficient_history"
    assert len(fleet_map) == 0

    corrob_res = evaluate_fleet_corroboration(fleet_map, partition_base_dir=str(tmp_path / "devices"))
    assert corrob_res["corroboration_active"] is False
    assert corrob_res["status"] == "insufficient_history"


def test_fleet_filter_excludes_device_with_24h_data_but_none_in_last_24h(init_db, tmp_path):
    """
    A device with 24 hours of historical data (288 bins >= 30) but no data in the last 24 hours
    must be excluded by the recency check.
    """
    now_utc = datetime(2026, 10, 17, 12, 0, 0, tzinfo=timezone.utc)
    # Stale device whose last sample was 25 hours ago
    last_sample_dt = now_utc - timedelta(hours=25)

    with sqlite3.connect(init_db) as conn:
        conn.execute("INSERT INTO devices VALUES ('dev-stale-24h', '2026-10-15T00:00:00Z', '2026-10-16T11:00:00Z', '{}')")
        # 288 bins of data (24 hours), but all ending 25h ago
        for i in range(288):
            sample_ts = (last_sample_dt - timedelta(minutes=i * 5)).isoformat()
            conn.execute("INSERT INTO samples VALUES ('dev-stale-24h', ?, 300.0, '{}')", (sample_ts,))
        conn.commit()

        fleet_map = build_fleet_map(conn, now_utc=now_utc)

    assert "dev-stale-24h" not in fleet_map, "Device without data in the last 24 hours must be excluded"
    assert len(fleet_map) == 0

    corrob_res = evaluate_fleet_corroboration(fleet_map, partition_base_dir=str(tmp_path / "devices"))
    assert corrob_res["corroboration_active"] is False
    assert corrob_res["status"] == "insufficient_history"


def test_fleet_filter_activates_with_two_fully_ready_devices(init_db, tmp_path):
    """
    Two devices each having >= 30 valid 5-minute bins and recent data within the last 24 hours
    must both be admitted into fleet_map and activate fleet corroboration.
    """
    now_utc = datetime(2026, 10, 17, 12, 0, 0, tzinfo=timezone.utc)

    with sqlite3.connect(init_db) as conn:
        conn.execute("INSERT INTO devices VALUES ('dev-alpha', '2026-10-17T06:00:00Z', '2026-10-17T12:00:00Z', '{}')")
        conn.execute("INSERT INTO devices VALUES ('dev-beta', '2026-10-17T06:00:00Z', '2026-10-17T12:00:00Z', '{}')")

        # dev-alpha: 35 valid 5-minute bins ending at now_utc (recent)
        for i in range(35):
            sample_ts = (now_utc - timedelta(minutes=i * 5)).isoformat()
            conn.execute("INSERT INTO samples VALUES ('dev-alpha', ?, 300.0, '{}')", (sample_ts,))

        # dev-beta: 40 valid 5-minute bins ending at now_utc (recent)
        for i in range(40):
            sample_ts = (now_utc - timedelta(minutes=i * 5)).isoformat()
            conn.execute("INSERT INTO samples VALUES ('dev-beta', ?, 300.0, '{}')", (sample_ts,))
        conn.commit()

        fleet_map = build_fleet_map(conn, now_utc=now_utc)

    assert "dev-alpha" in fleet_map, "dev-alpha must be in fleet_map"
    assert "dev-beta" in fleet_map, "dev-beta must be in fleet_map"
    assert fleet_map["dev-alpha"]["valid_bins"] == 35
    assert fleet_map["dev-beta"]["valid_bins"] == 40
    assert len(fleet_map) == 2

    corrob_res = evaluate_fleet_corroboration(fleet_map, partition_base_dir=str(tmp_path / "devices"))
    assert corrob_res["corroboration_active"] is True
    assert corrob_res["reason"] == "fleet_corroboration_active"
    assert corrob_res["participating_devices_count"] == 2
    assert corrob_res["status"] == "corroborating"
