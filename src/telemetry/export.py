"""
export.py — turn the central database into an analysis-ready dataset.

    telemetry-export --db server_data/telemetry.db --out dataset.csv
    telemetry-export --db server_data/telemetry.db --out dataset.parquet --resample 5min
    telemetry-export --db server_data/telemetry.db --out d1.csv --device laptop-aviral --since 2026-10-10

Output is WIDE: one row per (device_id, ts), one column per metric
(e.g. cpu.percent_total, net.bytes_sent_delta, conn.established ...).
With --resample, `*_delta` columns are summed per bin, everything else averaged,
and `n_samples` records how many raw samples fell into the bin (0 = gap).
"""

from __future__ import annotations

import argparse
import json
import sqlite3
from pathlib import Path
from typing import Optional

import pandas as pd


def load_wide(db: Path, device: Optional[str] = None, since: Optional[str] = None,
              until: Optional[str] = None, limit: Optional[int] = None) -> pd.DataFrame:
    q, args = "SELECT device_id, ts, interval_s, metrics FROM samples WHERE 1=1", []
    if device:
        q += " AND device_id=?"; args.append(device)
    if since:
        q += " AND ts>=?"; args.append(since)
    if until:
        q += " AND ts<=?"; args.append(until)
    q += " ORDER BY device_id, ts"
    if limit:
        q += " LIMIT ?"; args.append(int(limit))
    with sqlite3.connect(str(db), uri=True) as c:
        rows = c.execute(q, args).fetchall()
    if not rows:
        return pd.DataFrame(columns=["device_id", "ts", "interval_s"])
    df = pd.DataFrame(
        [{"device_id": d, "ts": t, "interval_s": iv, **json.loads(m)} for d, t, iv, m in rows]
    )
    df["ts"] = pd.to_datetime(df["ts"], utc=True, format="ISO8601")
    return df


def resample(df: pd.DataFrame, freq: str) -> pd.DataFrame:
    out = []
    for dev, g in df.groupby("device_id"):
        g = g.set_index("ts").drop(columns=["device_id"])
        from analysis.extract import build_aggregation_mapping
        agg = build_aggregation_mapping(list(g.columns))
        sums = [c for c, op in agg.items() if op == "sum"]
        r = g.resample(freq).agg(agg)
        r["n_samples"] = g["interval_s"].resample(freq).count()
        for c in sums:                                   # empty bin -> NaN, not 0
            r.loc[r["n_samples"] == 0, c] = float("nan")
        r.insert(0, "device_id", dev)
        out.append(r.reset_index())
    return pd.concat(out, ignore_index=True) if out else df


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(description="Export telemetry dataset")
    ap.add_argument("--db", type=Path, default=Path("server_data/telemetry.db"))
    ap.add_argument("--out", type=Path, required=True, help=".csv or .parquet")
    ap.add_argument("--device"); ap.add_argument("--since"); ap.add_argument("--until")
    ap.add_argument("--resample", help="pandas freq, e.g. 1min, 5min")
    a = ap.parse_args(argv)
    df = load_wide(a.db, a.device, a.since, a.until)
    if a.resample and len(df):
        df = resample(df, a.resample)
    if a.out.suffix == ".parquet":
        df.to_parquet(a.out, index=False)
    else:
        df.to_csv(a.out, index=False)
    print(f"wrote {len(df):,} rows x {df.shape[1]} cols, "
          f"{df['device_id'].nunique() if len(df) else 0} devices -> {a.out}")


if __name__ == "__main__":
    main()
