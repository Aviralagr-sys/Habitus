"""
acceptance/conftest.py — Shared fixtures for the frozen acceptance suite.
Strict adherence:
1. All fixtures use temp databases and synthetic data with fixed seeds.
2. The live server_data/telemetry.db is NEVER modified.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Generator, List, Dict, Any

import numpy as np
import pandas as pd
import pytest


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS samples (
    device_id   TEXT NOT NULL,
    ts          TEXT NOT NULL,
    interval_s  REAL NOT NULL,
    metrics     TEXT NOT NULL,
    PRIMARY KEY (device_id, ts)
);
CREATE INDEX IF NOT EXISTS idx_samples_device_ts ON samples(device_id, ts);

CREATE TABLE IF NOT EXISTS devices (
    device_id   TEXT PRIMARY KEY,
    first_seen  TEXT NOT NULL,
    last_seen   TEXT NOT NULL,
    sample_count INTEGER NOT NULL DEFAULT 0,
    info        TEXT NOT NULL DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS events (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id   TEXT NOT NULL DEFAULT '*',
    name        TEXT NOT NULL,
    label       TEXT NOT NULL,
    start_ts    TEXT NOT NULL,
    end_ts      TEXT NOT NULL,
    notes       TEXT NOT NULL DEFAULT ''
);
"""


@pytest.fixture
def temp_db(tmp_path: Path) -> Path:
    """Creates a temporary SQLite database initialized with the schema."""
    db_path = tmp_path / "test_telemetry.db"
    with sqlite3.connect(db_path) as conn:
        conn.executescript(SCHEMA_SQL)
    return db_path


@pytest.fixture
def fixed_seed() -> int:
    return 42


def generate_synthetic_series(
    n_days: float = 3.0,
    cadence_s: float = 15.0,
    seed: int = 42,
    base_cpu: float = 20.0,
    daily_amp: float = 10.0,
    noise_std: float = 2.0,
) -> pd.DataFrame:
    """
    Generates synthetic telemetry observations at raw cadence (e.g. 15s).
    Includes realistic daily cycle: sin(2 * pi * t / 86400).
    """
    rng = np.random.RandomState(seed)
    total_seconds = int(n_days * 86400)
    timestamps = pd.date_range("2026-10-01 00:00:00+00:00", periods=total_seconds // int(cadence_s), freq=f"{int(cadence_s)}s")
    n = len(timestamps)

    seconds_of_day = timestamps.hour * 3600 + timestamps.minute * 60 + timestamps.second
    daily_cycle = daily_amp * np.sin(2 * np.pi * seconds_of_day / 86400.0)
    
    cpu = np.clip(base_cpu + daily_cycle + rng.normal(0, noise_std, n), 0.0, 100.0)
    net_bytes = np.clip(1000 + 200 * daily_cycle + rng.normal(0, 100, n), 0.0, None)
    conn_est = np.clip(15 + 5 * daily_cycle + rng.normal(0, 2, n), 0, None).astype(int)

    df = pd.DataFrame({
        "ts": timestamps.isoformat(),
        "device_id": "test-device-1",
        "interval_s": cadence_s,
        "cpu.percent_total": cpu,
        "net.bytes_sent_delta": net_bytes,
        "net.bytes_recv_delta": net_bytes * 1.5,
        "conn.established": conn_est,
        "diskio.write_bytes_delta": net_bytes * 0.5,
    })
    return df
