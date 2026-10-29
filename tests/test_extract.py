import sqlite3
import json
import pandas as pd
import numpy as np
import pytest
from pathlib import Path

from analysis.extract import identify_and_interpolate_gaps, process_telemetry_dataset
from telemetry.export import resample


def test_gap_identification_and_interpolation():
    # Construct a 5-minute grid with 12 points (1 hour total)
    times = pd.date_range("2026-10-15 00:00:00", periods=12, freq="5min", tz="UTC")
    df = pd.DataFrame({
        "device_id": "test-device",
        "ts": times,
        "n_samples": [20, 20, 0, 0, 20, 0, 0, 0, 0, 20, 20, 20],
        "cpu.percent_total": [10.0, 20.0, np.nan, np.nan, 50.0, np.nan, np.nan, np.nan, np.nan, 100.0, 90.0, 80.0],
        "sys.temp_mean_c": [np.nan] * 12,  # unsupported sensor column
    })

    processed_df, gap_runs = identify_and_interpolate_gaps(df, freq_min=5, max_gap_min=15)

    # There are two gap blocks:
    # 1. 2 bins (10 min) -> <= 15 min -> interpolated
    # 2. 4 bins (20 min) -> > 15 min -> retained_gap
    assert len(gap_runs) == 2
    assert gap_runs[0]["num_bins"] == 2
    assert gap_runs[0]["duration_min"] == 10
    assert gap_runs[0]["action"] == "interpolated"

    assert gap_runs[1]["num_bins"] == 4
    assert gap_runs[1]["duration_min"] == 20
    assert gap_runs[1]["action"] == "retained_gap"

    # Verify interpolation values for the 2-bin gap (indices 2 and 3)
    # Between 20.0 (index 1) and 50.0 (index 4), step is (50-20)/3 = 10.0
    assert np.isclose(processed_df.loc[2, "cpu.percent_total"], 30.0)
    assert np.isclose(processed_df.loc[3, "cpu.percent_total"], 40.0)
    assert processed_df.loc[2, "is_interpolated"] == True
    assert processed_df.loc[3, "is_interpolated"] == True

    # Verify long gap (indices 5, 6, 7, 8) remained NaN
    for idx in [5, 6, 7, 8]:
        assert pd.isna(processed_df.loc[idx, "cpu.percent_total"])
        assert processed_df.loc[idx, "is_interpolated"] == False

    # Verify all-NaN column was untouched
    assert processed_df["sys.temp_mean_c"].isna().all()


def test_full_pipeline_mock_db(tmp_path):
    db_file = tmp_path / "test_telemetry.db"
    out_dir = tmp_path / "processed"

    # Create mock SQLite database matching telemetry schema
    with sqlite3.connect(db_file) as conn:
        conn.execute("""
            CREATE TABLE samples (
                device_id TEXT NOT NULL,
                ts TEXT NOT NULL,
                interval_s REAL,
                metrics TEXT NOT NULL,
                PRIMARY KEY (device_id, ts)
            )
        """)
        # Insert 15-second samples over a 20-minute span
        # Points from 0 to 5 min, gap from 5 to 12 min (7 min gap), points from 12 to 20 min
        base_t = pd.Timestamp("2026-10-15 10:00:00", tz="UTC")
        rows = []
        for sec in range(0, 1200, 15):
            # Skip 5:00 to 12:00 to simulate offline laptop
            if 300 <= sec < 720:
                continue
            ts = (base_t + pd.Timedelta(seconds=sec)).isoformat()
            metrics = {
                "cpu.percent_total": 15.0 + (sec % 30),
                "net.bytes_sent_delta": 1000.0,
            }
            rows.append(("laptop-test", ts, 15.0, json.dumps(metrics)))

        conn.executemany("INSERT INTO samples VALUES (?,?,?,?)", rows)
        conn.commit()

    summary = process_telemetry_dataset(
        db_path=db_file,
        out_dir=out_dir,
        freq="5min",
        max_gap_min=15,
    )

    assert summary["processed_devices"] == 1
    dev_parquet = out_dir / "laptop-test.parquet"
    gaps_log = out_dir / "gaps_log.csv"

    assert dev_parquet.exists()
    assert gaps_log.exists()

    df_out = pd.read_parquet(dev_parquet)
    assert not df_out.empty
    assert "cpu.percent_total" in df_out.columns
    assert "net.bytes_sent_delta" in df_out.columns
    assert "is_interpolated" in df_out.columns

    gaps_df = pd.read_csv(gaps_log)
    assert len(gaps_df) >= 1
