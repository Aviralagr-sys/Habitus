"""Rotate the admin API key and give this laptop's agent and samplers their own per-device key.

Run with the server STOPPED (server_data/apply_security_update.ps1 does this for you):
    python tools/rotate_keys.py --data-dir server_data --device-id laptop-aviral

- server_data/api_key.txt     gets a new admin key (the website and admin tools use it; agents no longer do)
- server_data/device_key.txt  gets a key that can only send data for --device-id; it cannot read anything,
                              grant consent or change settings. Same scheme as POST /api/admin/peers.
Neither key is printed.
"""
from __future__ import annotations

import argparse
import hashlib
import secrets
import sqlite3
from datetime import datetime, timezone
from pathlib import Path


def _write_secret(path: Path, value: str) -> None:
    path.write_text(value, encoding="utf-8")
    try:
        path.chmod(0o600)
    except OSError:
        pass   # Windows: the file inherits the folder's ACL


def rotate(data_dir: Path, device_id: str, username: str = "owner") -> None:
    data_dir.mkdir(parents=True, exist_ok=True)
    _write_secret(data_dir / "api_key.txt", secrets.token_urlsafe(32))
    device_key = f"peer_{secrets.token_urlsafe(24)}"
    now = datetime.now(timezone.utc).isoformat()
    with sqlite3.connect(str(data_dir / "peers.db")) as c:
        c.execute("CREATE TABLE IF NOT EXISTS peers (username TEXT NOT NULL, device_id TEXT PRIMARY KEY, "
                  "key_hash TEXT NOT NULL, created_at TEXT NOT NULL, last_seen TEXT NOT NULL)")
        c.execute("INSERT OR REPLACE INTO peers (username, device_id, key_hash, created_at, last_seen) VALUES (?,?,?,?,?)",
                  (username, device_id, hashlib.sha256(device_key.encode("utf-8")).hexdigest(), now, now))
    _write_secret(data_dir / "device_key.txt", device_key)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--data-dir", type=Path, default=Path("server_data"))
    ap.add_argument("--device-id", required=True)
    a = ap.parse_args(argv)
    rotate(a.data_dir, a.device_id)
    print(f"rotated: new admin key in {a.data_dir / 'api_key.txt'}, device key for {a.device_id} in {a.data_dir / 'device_key.txt'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
