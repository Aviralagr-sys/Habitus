"""
Dev API fallback for endpoints introduced in P3-P5 when Vite dev server is running.
Proxies to server logic or queries SQLite directly without restarting live daemons.
"""

import argparse
import io
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

DATA_DIR = Path("server_data")
DB_PATH = DATA_DIR / "telemetry.db"


def get_samples(limit=50, offset=0, device=None, metric=None, start_ts=None, end_ts=None, sort_order="desc", fmt="json"):
    clauses = []
    params = []
    if device and device.strip() and device != "all":
        clauses.append("device_id = ?")
        params.append(device.strip())
    if start_ts and start_ts.strip():
        clauses.append("ts >= ?")
        params.append(start_ts.strip())
    if end_ts and end_ts.strip():
        clauses.append("ts <= ?")
        params.append(end_ts.strip())

    if metric and metric.strip():
        clauses.append("instr(metrics, ?) > 0")
        params.append(metric.strip())

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    order_dir = "ASC" if str(sort_order).lower() == "asc" else "DESC"

    with sqlite3.connect(DB_PATH) as conn:
        count_row = conn.execute(f"SELECT COUNT(*) FROM samples {where_sql}", params).fetchone()
        total_matched = count_row[0] if count_row else 0

        query_sql = f"SELECT device_id, ts, interval_s, metrics FROM samples {where_sql} ORDER BY ts {order_dir} LIMIT ? OFFSET ?"
        rows = conn.execute(query_sql, params + [int(limit), int(offset)]).fetchall()

    items = []
    for d_id, ts, iv, m_raw in rows:
        try:
            m_dict = json.loads(m_raw) if m_raw else {}
        except Exception:
            m_dict = {}

        if metric and metric.strip():
            m_filter = metric.strip().lower()
            filtered_metrics = {k: v for k, v in m_dict.items() if m_filter in k.lower()}
        else:
            filtered_metrics = m_dict

        items.append({
            "device_id": d_id,
            "ts": ts,
            "interval_s": iv,
            "metric_count": len(m_dict),
            "metrics": filtered_metrics,
        })

    if fmt == "csv":
        buf = io.StringIO()
        import csv
        metric_keys = sorted({k for item in items for k in item["metrics"].keys()})
        writer = csv.writer(buf)
        writer.writerow(["device_id", "ts", "interval_s"] + metric_keys)
        for item in items:
            row = [item["device_id"], item["ts"], item["interval_s"]]
            for k in metric_keys:
                row.append(item["metrics"].get(k, ""))
            writer.writerow(row)
        return {"content_type": "text/csv", "body": buf.getvalue()}

    return {
        "content_type": "application/json",
        "body": json.dumps({
            "total": total_matched,
            "limit": int(limit),
            "offset": int(offset),
            "count": len(items),
            "samples": items,
            "items": items,
        })
    }


def get_system_events(limit=100, device=None, event_type=None):
    clauses = []
    params = []
    if device and device.strip() and device != "all":
        clauses.append("(device_id = ? OR device_id = '*')")
        params.append(device.strip())
    if event_type and event_type.strip():
        clauses.append("name = ?")
        params.append(event_type.strip())

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""

    with sqlite3.connect(DB_PATH) as conn:
        rows = conn.execute(
            f"SELECT id, device_id, name, label, start_ts, end_ts, notes FROM events {where_sql} ORDER BY id DESC LIMIT ?",
            params + [int(limit)],
        ).fetchall()

    events = []
    for r in rows:
        notes_parsed = {}
        if r[6]:
            try:
                notes_parsed = json.loads(r[6])
            except Exception:
                notes_parsed = {"raw": r[6]}
        events.append({
            "id": r[0],
            "device_id": r[1],
            "name": r[2],
            "label": r[3],
            "start_ts": r[4],
            "end_ts": r[5],
            "notes": notes_parsed,
        })

    return {
        "content_type": "application/json",
        "body": json.dumps({
            "total": len(events),
            "events": events,
        })
    }


def get_service_logs(service="agent", lines=100):
    lines = min(1000, max(1, int(lines)))
    s_name = service.lower().strip()
    candidates = [
        Path(f"logs/{s_name}.log"),
        Path(f"{s_name}.log"),
        Path(f"server_data/{s_name}.log"),
        Path(f"data/{s_name}.log"),
    ]
    target_file = None
    for c in candidates:
        if c.exists() and c.is_file():
            target_file = c
            break

    if not target_file:
        return {
            "content_type": "application/json",
            "body": json.dumps({
                "service": s_name,
                "lines": 0,
                "content": f"No active log file found for service '{s_name}'.",
            })
        }

    raw_text = ""
    try:
        raw_text = target_file.read_text(encoding="utf-8", errors="replace")
    except Exception:
        try:
            raw_text = target_file.read_text(encoding="utf-16", errors="replace")
        except Exception as e:
            return {
                "content_type": "application/json",
                "body": json.dumps({"service": s_name, "lines": 0, "content": f"Read error: {e}"})
            }

    api_key = ""
    key_file = Path("server_data/api_key.txt")
    if key_file.exists():
        api_key = key_file.read_text(encoding="utf-8").strip()

    redacted = raw_text
    if api_key:
        redacted = redacted.replace(api_key, "***REDACTED***")

    redacted = re.sub(
        r"(key|token|auth|secret|api_key)[:=\s]+([a-zA-Z0-9_\-]{16,})",
        r"\1: ***REDACTED***",
        redacted,
        flags=re.IGNORECASE,
    )

    all_lines = redacted.splitlines()
    tail = all_lines[-lines:] if len(all_lines) > lines else all_lines
    return {
        "content_type": "application/json",
        "body": json.dumps({
            "service": s_name,
            "lines": len(tail),
            "total_lines": len(all_lines),
            "content": "\n".join(tail),
        })
    }


def get_peers():
    peers_db = DATA_DIR / "peers.db"
    if not peers_db.exists():
        with sqlite3.connect(peers_db) as p_conn:
            p_conn.execute("""
            CREATE TABLE IF NOT EXISTS peers (
                username TEXT NOT NULL,
                device_id TEXT PRIMARY KEY,
                key_hash TEXT NOT NULL,
                created_at TEXT NOT NULL,
                last_seen TEXT NOT NULL
            );
            """)
    peers_list = []
    with sqlite3.connect(peers_db) as p_conn:
        rows = p_conn.execute("SELECT username, device_id, created_at, last_seen FROM peers ORDER BY created_at DESC").fetchall()

    with sqlite3.connect(DB_PATH) as conn:
        for u, d, cat, ls in rows:
            sc_row = conn.execute("SELECT COUNT(*) FROM samples WHERE device_id=?", (d,)).fetchone()
            sc = sc_row[0] if sc_row else 0
            peers_list.append({
                "username": u,
                "device_id": d,
                "created_at": cat,
                "last_seen": ls,
                "sample_count": sc,
                "state": "active" if sc >= 10 else "insufficient_history",
            })
    return {"content_type": "application/json", "body": json.dumps({"peers": peers_list})}


def create_peer(username, device_id):
    import secrets
    import hashlib
    peers_db = DATA_DIR / "peers.db"
    peers_db.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(peers_db) as p_conn:
        p_conn.execute("""
        CREATE TABLE IF NOT EXISTS peers (
            username TEXT NOT NULL,
            device_id TEXT PRIMARY KEY,
            key_hash TEXT NOT NULL,
            created_at TEXT NOT NULL,
            last_seen TEXT NOT NULL
        );
        """)
        device_key = f"peer_{secrets.token_urlsafe(24)}"
        key_hash = hashlib.sha256(device_key.encode("utf-8")).hexdigest()
        now_iso = datetime.now(timezone.utc).isoformat()
        p_conn.execute(
            "INSERT OR REPLACE INTO peers (username, device_id, key_hash, created_at, last_seen) VALUES (?, ?, ?, ?, ?)",
            (username, device_id, key_hash, now_iso, now_iso)
        )
        p_conn.commit()

    with sqlite3.connect(DB_PATH) as conn:
        conn.execute(
            "INSERT INTO devices(device_id, first_seen, last_seen, info) VALUES (?,?,?,?) "
            "ON CONFLICT(device_id) DO UPDATE SET last_seen=excluded.last_seen",
            (device_id, now_iso, now_iso, json.dumps({"username": username, "peer": True}))
        )
        conn.commit()

    return {
        "content_type": "application/json",
        "body": json.dumps({
            "ok": True,
            "device_key": device_key,
            "device_id": device_id,
            "username": username,
            "created_at": now_iso,
        })
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--limit", default=50)
    parser.add_argument("--offset", default=0)
    parser.add_argument("--device", default=None)
    parser.add_argument("--metric", default=None)
    parser.add_argument("--start_ts", default=None)
    parser.add_argument("--end_ts", default=None)
    parser.add_argument("--sort_order", default="desc")
    parser.add_argument("--format", default="json")
    parser.add_argument("--service", default="agent")
    parser.add_argument("--lines", default=100)
    parser.add_argument("--event_type", default=None)
    parser.add_argument("--username", default=None)
    parser.add_argument("--device_id", default=None)
    parser.add_argument("--action", default="get")
    args = parser.parse_args()

    if args.endpoint == "samples":
        res = get_samples(
            limit=args.limit,
            offset=args.offset,
            device=args.device,
            metric=args.metric,
            start_ts=args.start_ts,
            end_ts=args.end_ts,
            sort_order=args.sort_order,
            fmt=args.format,
        )
    elif args.endpoint == "system":
        res = get_system_events(
            limit=args.limit,
            device=args.device,
            event_type=args.event_type,
        )
    elif args.endpoint == "service":
        res = get_service_logs(
            service=args.service,
            lines=args.lines,
        )
    elif args.endpoint == "peers":
        if args.action == "create" and args.username and args.device_id:
            res = create_peer(args.username, args.device_id)
        else:
            res = get_peers()
    else:
        res = {"content_type": "application/json", "body": json.dumps({"error": "Unknown endpoint"})}

    print(json.dumps(res))


if __name__ == "__main__":
    main()
