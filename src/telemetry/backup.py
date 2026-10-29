"""
telemetry/backup.py — Online SQLite database backup utility.
Uses the sqlite3 online backup API to copy data safely without locking or corrupting the live WAL database.
"""

from __future__ import annotations

import argparse
import logging
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

logging.basicConfig(level=logging.INFO, format="[backup] %(levelname)s: %(message)s")
logger = logging.getLogger(__name__)


def perform_database_backup(
    source_db: Path = Path("server_data/telemetry.db"),
    backup_dir: Path = Path("server_data/backups"),
    keep_count: int = 7,
) -> Path:
    """
    Performs an online, non-blocking backup of source_db into backup_dir.
    Verifies PRAGMA integrity_check on the resulting copy.
    Enforces a retention limit of keep_count recent backups.
    """
    source_db = Path(source_db)
    backup_dir = Path(backup_dir)
    backup_dir.mkdir(parents=True, exist_ok=True)

    if not source_db.exists():
        raise FileNotFoundError(f"Source database '{source_db}' does not exist.")

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    backup_file = backup_dir / f"{source_db.stem}_backup_{timestamp}.db"

    # Strictly read-only connection to source
    source_uri = f"file:{source_db.resolve().as_posix()}?mode=ro"
    src_conn = sqlite3.connect(source_uri, uri=True)
    dst_conn = sqlite3.connect(str(backup_file))
    try:
        logger.info(f"Initiating online backup: {source_db} -> {backup_file}")
        src_conn.backup(dst_conn)
    finally:
        dst_conn.close()
        src_conn.close()

    # Verify backup integrity
    check_conn = sqlite3.connect(str(backup_file))
    try:
        integrity = check_conn.execute("PRAGMA integrity_check").fetchone()[0]
        if str(integrity).lower() != "ok":
            raise RuntimeError(f"Backup failed integrity check: {integrity}")
        logger.info(f"Backup verified healthy: PRAGMA integrity_check = {integrity}")
    finally:
        check_conn.close()

    # Enforce retention policy
    existing_backups = sorted(list(backup_dir.glob(f"{source_db.stem}_backup_*.db")))
    if len(existing_backups) > keep_count:
        for old_file in existing_backups[:-keep_count]:
            try:
                old_file.unlink()
                logger.info(f"Pruned older backup: {old_file.name}")
            except Exception as e:
                logger.warning(f"Could not prune old backup {old_file}: {e}")

    return backup_file


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Create online backup of telemetry database.")
    parser.add_argument("--db", type=Path, default=Path("server_data/telemetry.db"), help="Source DB path")
    parser.add_argument("--out-dir", type=Path, default=Path("server_data/backups"), help="Backup directory")
    parser.add_argument("--keep", type=int, default=7, help="Number of backups to retain")
    args = parser.parse_args(argv)

    backup_path = perform_database_backup(source_db=args.db, backup_dir=args.out_dir, keep_count=args.keep)
    print(f"Database backup created and verified: {backup_path}")


if __name__ == "__main__":
    main()
