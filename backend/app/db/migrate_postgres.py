"""Apply immutable, checksummed PostgreSQL migrations as a schema owner/admin."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

MIGRATIONS = Path(__file__).resolve().parent / "postgres" / "migrations"


def apply_migrations(database_url: str) -> list[str]:
    try:
        import psycopg
        from psycopg.rows import dict_row
    except ImportError as error:
        raise RuntimeError("Install backend/requirements.txt before applying PostgreSQL migrations") from error

    applied_now: list[str] = []
    with psycopg.connect(database_url, row_factory=dict_row) as connection:
        connection.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, sha256 TEXT NOT NULL, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())")
        for migration in sorted(MIGRATIONS.glob("*.sql")):
            sql = migration.read_text(encoding="utf-8-sig")
            digest = hashlib.sha256(sql.encode("utf-8")).hexdigest()
            current = connection.execute("SELECT sha256 FROM schema_migrations WHERE version=%s", (migration.name,)).fetchone()
            if current:
                if current["sha256"] != digest:
                    raise RuntimeError(f"Applied migration {migration.name} was edited; add a new migration instead")
                continue
            with connection.transaction():
                connection.execute(sql, prepare=False)
                connection.execute("INSERT INTO schema_migrations(version, sha256) VALUES (%s, %s)", (migration.name, digest))
            applied_now.append(migration.name)
    return applied_now


def main() -> None:
    database_url = os.environ.get("COMPLYGUARD_DATABASE_MIGRATION_URL")
    if not database_url:
        raise SystemExit("Set COMPLYGUARD_DATABASE_MIGRATION_URL to a schema owner/admin connection string")
    for version in apply_migrations(database_url):
        print(f"Applied {version}")
    print("PostgreSQL migrations are current.")


if __name__ == "__main__":
    main()
