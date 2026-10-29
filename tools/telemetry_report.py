"""
tools/telemetry_report.py — Read-only summary report over server SQLite database.

Prints aggregate numbers only, with no process names or filesystem paths:
- Per device: first/last sample time, samples per hour for the last 48h,
  number of gaps longer than 3 tick intervals and the longest gap.
- Alerts by severity and by triage verdict, last alert time per device.
- Triage windows processed vs blind_spot_windows.
- Agent health keys: alert_outbox_pending, alert_outbox_dead.
- Optional Markdown export (--md PATH) writing tables.
"""

from __future__ import annotations

import argparse
from datetime import datetime
import os
from pathlib import Path
import sqlite3
import sys
from typing import Any, Dict, List, Optional, Tuple


def parse_timestamp_to_epoch(ts_val: Any) -> Optional[float]:
    """Parse string ISO-8601 or numeric timestamp to epoch float."""
    if ts_val is None:
        return None
    if isinstance(ts_val, (int, float)):
        return float(ts_val)
    ts_str = str(ts_val).strip()
    if not ts_str:
        return None
    try:
        return float(ts_str)
    except ValueError:
        pass
    try:
        dt = datetime.fromisoformat(ts_str.replace("Z", "+00:00"))
        return dt.timestamp()
    except Exception:
        return None


def open_readonly_db(db_path: str | Path) -> sqlite3.Connection:
    """
    Open SQLite database strictly in read-only mode via URI mode=ro.
    Never modifies the file and forbids write operations.
    """
    p = Path(db_path).resolve()
    if not p.exists():
        raise FileNotFoundError(f"Database file does not exist: {p.name}")
    uri = p.as_uri() + "?mode=ro"
    return sqlite3.connect(uri, uri=True)


def table_exists(conn: sqlite3.Connection, table_name: str) -> bool:
    """Check if table exists in SQLite database."""
    cur = conn.cursor()
    cur.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (table_name,),
    )
    return cur.fetchone() is not None


def generate_report(db_path: str | Path) -> Dict[str, Any]:
    """
    Query database and calculate aggregate statistics across all tables.
    Returns structured dictionary with metrics.
    """
    conn = open_readonly_db(db_path)
    try:
        cur = conn.cursor()

        # 1. Per-device metrics from samples table
        device_stats: Dict[str, Dict[str, Any]] = {}
        if table_exists(conn, "samples"):
            cur.execute("SELECT device_id, ts, interval_s FROM samples ORDER BY device_id, ts ASC")
            rows = cur.fetchall()

            from collections import defaultdict
            dev_rows = defaultdict(list)
            for dev_id, ts, interval_s in rows:
                dev_rows[str(dev_id)].append((str(ts), interval_s))

            for dev_id, samples in dev_rows.items():
                if not samples:
                    continue
                first_ts_str = samples[0][0]
                last_ts_str = samples[-1][0]

                # Parse timestamps and intervals
                parsed = []
                for ts_s, interval_s in samples:
                    ep = parse_timestamp_to_epoch(ts_s)
                    if ep is not None:
                        parsed.append((ep, float(interval_s) if interval_s and float(interval_s) > 0 else 15.0))

                # Samples per hour in last 48h
                samples_last_48h = 0
                samples_per_hour_48h = 0.0
                gaps_gt_3_ticks = 0
                longest_gap_s = 0.0

                if parsed:
                    last_ep = parsed[-1][0]
                    cutoff_48h = last_ep - 48.0 * 3600.0
                    samples_last_48h = sum(1 for ep, _ in parsed if ep >= cutoff_48h)
                    samples_per_hour_48h = round(samples_last_48h / 48.0, 2)

                    # Calculate gaps longer than 3 tick intervals
                    for i in range(len(parsed) - 1):
                        dt = parsed[i + 1][0] - parsed[i][0]
                        tick_interval = parsed[i][1]
                        if dt > 3.0 * tick_interval:
                            gaps_gt_3_ticks += 1
                            if dt > longest_gap_s:
                                longest_gap_s = dt

                device_stats[dev_id] = {
                    "first_sample_time": first_ts_str,
                    "last_sample_time": last_ts_str,
                    "samples_last_48h": samples_last_48h,
                    "samples_per_hour_48h": samples_per_hour_48h,
                    "gaps_gt_3_ticks": gaps_gt_3_ticks,
                    "longest_gap_s": round(longest_gap_s, 2),
                }

        # 2. Alerts by severity, verdict, and last alert time per device
        alerts_by_sev: Dict[str, int] = {}
        alerts_by_verdict: Dict[str, int] = {}
        last_alert_by_dev: Dict[str, str] = {}
        if table_exists(conn, "alerts"):
            cur.execute("SELECT severity, COUNT(*) FROM alerts GROUP BY severity ORDER BY severity")
            alerts_by_sev = {str(k): int(v) for k, v in cur.fetchall()}

            cur.execute("SELECT verdict, COUNT(*) FROM alerts GROUP BY verdict ORDER BY verdict")
            alerts_by_verdict = {str(k): int(v) for k, v in cur.fetchall()}

            cur.execute("SELECT device_id, MAX(last_seen) FROM alerts GROUP BY device_id ORDER BY device_id")
            last_alert_by_dev = {str(k): str(v) for k, v in cur.fetchall()}

        # 3. Triage windows processed vs blind_spot_windows
        triage_windows_processed = 0
        blind_spot_windows = 0
        if table_exists(conn, "triage_results"):
            cur.execute("SELECT COUNT(*) FROM triage_results")
            row = cur.fetchone()
            triage_windows_processed = int(row[0]) if row else 0

            cur.execute("SELECT COUNT(*) FROM triage_results WHERE verdict = 'insufficient_context'")
            row = cur.fetchone()
            blind_spot_windows = int(row[0]) if row else 0

        # 4. Agent health keys: alert_outbox_pending, alert_outbox_dead
        alert_outbox_pending = 0
        if table_exists(conn, "alert_outbox"):
            cur.execute("SELECT COUNT(*) FROM alert_outbox")
            row = cur.fetchone()
            alert_outbox_pending = int(row[0]) if row else 0

        alert_outbox_dead = 0
        if table_exists(conn, "alert_outbox_dead"):
            cur.execute("SELECT COUNT(*) FROM alert_outbox_dead")
            row = cur.fetchone()
            alert_outbox_dead = int(row[0]) if row else 0

        return {
            "devices": device_stats,
            "alerts_by_severity": alerts_by_sev,
            "alerts_by_verdict": alerts_by_verdict,
            "last_alert_per_device": last_alert_by_dev,
            "triage_windows_processed": triage_windows_processed,
            "blind_spot_windows": blind_spot_windows,
            "alert_outbox_pending": alert_outbox_pending,
            "alert_outbox_dead": alert_outbox_dead,
        }
    finally:
        conn.close()


def format_text_report(data: Dict[str, Any]) -> str:
    """Format report data as clean plain-text output with no process names or paths."""
    lines = []
    lines.append("=== Telemetry Summary Report ===")
    devices = data.get("devices", {})
    lines.append(f"devices_count: {len(devices)}")
    lines.append("")

    lines.append("per_device:")
    if not devices:
        lines.append("  (none)")
    else:
        for dev_id in sorted(devices.keys()):
            st = devices[dev_id]
            lines.append(f"  device_id: {dev_id}")
            lines.append(f"  first_sample_time: {st['first_sample_time']}")
            lines.append(f"  last_sample_time: {st['last_sample_time']}")
            lines.append(f"  samples_last_48h: {st['samples_last_48h']}")
            lines.append(f"  samples_per_hour_48h: {st['samples_per_hour_48h']}")
            lines.append(f"  gaps_gt_3_ticks: {st['gaps_gt_3_ticks']}")
            lines.append(f"  longest_gap_seconds: {st['longest_gap_s']}")
    lines.append("")

    lines.append("alerts_by_severity:")
    sev = data.get("alerts_by_severity", {})
    if not sev:
        lines.append("  (none)")
    else:
        for k in sorted(sev.keys()):
            lines.append(f"  {k}: {sev[k]}")
    lines.append("")

    lines.append("alerts_by_verdict:")
    verdict = data.get("alerts_by_verdict", {})
    if not verdict:
        lines.append("  (none)")
    else:
        for k in sorted(verdict.keys()):
            lines.append(f"  {k}: {verdict[k]}")
    lines.append("")

    lines.append("last_alert_per_device:")
    last_al = data.get("last_alert_per_device", {})
    if not last_al:
        lines.append("  (none)")
    else:
        for k in sorted(last_al.keys()):
            lines.append(f"  {k}: {last_al[k]}")
    lines.append("")

    lines.append("triage_windows:")
    lines.append(f"  processed: {data.get('triage_windows_processed', 0)}")
    lines.append(f"  blind_spots: {data.get('blind_spot_windows', 0)}")
    lines.append("")

    lines.append("agent_health:")
    lines.append(f"  alert_outbox_pending: {data.get('alert_outbox_pending', 0)}")
    lines.append(f"  alert_outbox_dead: {data.get('alert_outbox_dead', 0)}")

    return "\n".join(lines)


def format_markdown_report(data: Dict[str, Any]) -> str:
    """Format report data as GitHub-style Markdown tables with no paths or process names."""
    lines = []
    lines.append("# Telemetry Summary Report")
    lines.append("")
    lines.append("## Devices and Collection")
    lines.append("")
    lines.append("| Device ID | First Sample Time | Last Sample Time | Samples (Last 48h) | Samples Per Hour | Gaps (gt 3 ticks) | Longest Gap (s) |")
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")

    devices = data.get("devices", {})
    if not devices:
        lines.append("| (none) | none | none | 0 | 0.0 | 0 | 0.0 |")
    else:
        for dev_id in sorted(devices.keys()):
            st = devices[dev_id]
            lines.append(
                f"| {dev_id} | {st['first_sample_time']} | {st['last_sample_time']} | "
                f"{st['samples_last_48h']} | {st['samples_per_hour_48h']} | "
                f"{st['gaps_gt_3_ticks']} | {st['longest_gap_s']} |"
            )
    lines.append("")

    lines.append("## Alerts")
    lines.append("")
    lines.append("### By Severity")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("| --- | --- |")
    sev = data.get("alerts_by_severity", {})
    if not sev:
        lines.append("| (none) | 0 |")
    else:
        for k in sorted(sev.keys()):
            lines.append(f"| {k} | {sev[k]} |")
    lines.append("")

    lines.append("### By Verdict")
    lines.append("")
    lines.append("| Verdict | Count |")
    lines.append("| --- | --- |")
    verdict = data.get("alerts_by_verdict", {})
    if not verdict:
        lines.append("| (none) | 0 |")
    else:
        for k in sorted(verdict.keys()):
            lines.append(f"| {k} | {verdict[k]} |")
    lines.append("")

    lines.append("### Last Alert Per Device")
    lines.append("")
    lines.append("| Device ID | Last Alert Time |")
    lines.append("| --- | --- |")
    last_al = data.get("last_alert_per_device", {})
    if not last_al:
        lines.append("| (none) | none |")
    else:
        for k in sorted(last_al.keys()):
            lines.append(f"| {k} | {last_al[k]} |")
    lines.append("")

    lines.append("## Triage Windows")
    lines.append("")
    lines.append("| Metric | Count |")
    lines.append("| --- | --- |")
    lines.append(f"| Processed | {data.get('triage_windows_processed', 0)} |")
    lines.append(f"| Blind Spots | {data.get('blind_spot_windows', 0)} |")
    lines.append("")

    lines.append("## Agent Health")
    lines.append("")
    lines.append("| Key | Value |")
    lines.append("| --- | --- |")
    lines.append(f"| alert_outbox_pending | {data.get('alert_outbox_pending', 0)} |")
    lines.append(f"| alert_outbox_dead | {data.get('alert_outbox_dead', 0)} |")
    lines.append("")

    return "\n".join(lines)


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entrypoint for tools/telemetry_report.py."""
    parser = argparse.ArgumentParser(
        description="Read-only aggregate report over telemetry SQLite database",
    )
    parser.add_argument(
        "--db",
        required=True,
        help="Path to SQLite database",
    )
    parser.add_argument(
        "--md",
        default=None,
        help="Path to write Markdown report output",
    )

    args = parser.parse_args(argv)

    try:
        report_data = generate_report(args.db)
    except Exception as exc:
        sys.stderr.write(f"Error generating report: {type(exc).__name__}\n")
        return 1

    text_output = format_text_report(report_data)
    print(text_output)

    if args.md:
        try:
            md_output = format_markdown_report(report_data)
            with open(args.md, "w", encoding="utf-8") as f:
                f.write(md_output)
        except Exception as exc:
            sys.stderr.write(f"Error writing Markdown report: {type(exc).__name__}\n")
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
