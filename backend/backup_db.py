"""Create a consistent, SQLite-native workspace backup.

Run manually or from a scheduler with the same COMPLYGUARD_DB_PATH used by the API.
Keep the destination on a separate durable volume and periodically test restoration.
"""
import argparse
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))
from app.db.store import SQLiteStore


def main() -> int:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description="Create a consistent ComplyGuard SQLite backup.")
    parser.add_argument("--output", help="Destination file. Defaults to the configured backup directory.")
    parser.add_argument("--retain-days", type=int, default=30, help="Keep generated timestamped backups for this many days (default: 30).")
    args = parser.parse_args()
    if args.retain_days < 1:
        parser.error("--retain-days must be at least 1")
    store = SQLiteStore()
    if args.output:
        destination = Path(args.output)
    else:
        directory = Path(os.environ.get("COMPLYGUARD_BACKUP_DIR", Path(store.path).resolve().parent / "backups"))
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        destination = directory / f"complyguard-{stamp}.sqlite3"
    result = store.backup(str(destination))
    cutoff = datetime.now(timezone.utc) - timedelta(days=args.retain_days)
    for previous in destination.parent.glob("complyguard-????????T??????Z.sqlite3"):
        if previous.resolve() == Path(result).resolve():
            continue
        modified = datetime.fromtimestamp(previous.stat().st_mtime, timezone.utc)
        if modified < cutoff:
            previous.unlink()
    print(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
