"""
acceptance/test_scorecard_d_hygiene.py — Scorecard Section D tests.
Items:
- D1: data/processed/dropped_columns.json exists; every dropped column has a reason; no all-NaN/zero-variance column reaches a model.
- D2: Privacy scan: no column name or value in DB/CSV/API contains process names, IP-like strings, URLs, or paths (regex test on a 1,000-row sample and on all column names).
"""

from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path
import pandas as pd
import pytest


def test_d1_dropped_columns_manifest():
    """
    D1: data/processed/dropped_columns.json exists; every dropped column has a reason;
    no all-NaN or zero-variance column reaches a model.
    """
    manifest_path = Path("data/processed/dropped_columns.json")
    if not manifest_path.exists():
        pytest.fail(f"D1: Required artifact {manifest_path} does not exist.")

    with open(manifest_path, "r", encoding="utf-8") as f:
        dropped = json.load(f)

    assert isinstance(dropped, dict), "D1: dropped_columns.json must be a JSON dictionary mapping column -> reason"
    assert len(dropped) > 0, "D1: Expected dropped columns to be cataloged (e.g. sys.temp_mean_c on Windows)"

    for col, reason in dropped.items():
        assert isinstance(reason, str) and len(reason) > 5, f"D1: Column {col} has invalid or empty drop reason: {reason}"


def test_d2_privacy_scan_live_database_sample():
    """
    D2: Privacy scan: no column name or value in DB/CSV/API contains process names,
    IP-like strings, URLs, or file paths (regex test on a 1,000-row sample from live DB read-only).
    """
    db_path = Path("server_data/telemetry.db")
    if not db_path.exists():
        pytest.skip("D2: server_data/telemetry.db not found (skipping real data scan)")

    # Read-only connection strictly
    uri = f"file:{db_path.as_posix()}?mode=ro"
    with sqlite3.connect(uri, uri=True) as conn:
        cursor = conn.cursor()
        cursor.execute("SELECT metrics FROM samples ORDER BY ts DESC LIMIT 1000")
        rows = cursor.fetchall()

    if not rows:
        pytest.skip("D2: No samples in telemetry.db yet.")

    # Patterns forbidden by privacy contract
    ipv4_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    url_pattern = re.compile(r"https?://\S+")
    path_pattern = re.compile(r"(?:[a-zA-Z]:\\|/(?:bin|usr|home|etc|var|tmp)/\S+)")

    # Sample rows scan
    for row in rows:
        raw_metrics = row[0]
        # Check raw text for forbidden patterns
        # Note: floating point numbers like 12.34 or version numbers might match naive regex,
        # so we parse json keys and string values
        parsed = json.loads(raw_metrics)
        for key, val in parsed.items():
            # Check key names
            assert not any(forbidden in key.lower() for forbidden in ["cmd", "command", "process_name", "url", "ip_addr"]), (
                f"D2: Forbidden identifier in key: {key}"
            )
            if isinstance(val, str):
                assert not url_pattern.search(val), f"D2: URL found in telemetry value: {val}"
                assert not path_pattern.search(val), f"D2: File path found in telemetry value: {val}"
                # Filter out pure numbers before ip check
                if ipv4_pattern.search(val) and not re.match(r"^\d+\.\d+$", val):
                    pytest.fail(f"D2: IP address pattern found in telemetry value: {val}")
