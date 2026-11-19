"""Copy all durable SQLite records into an empty, migrated PostgreSQL database.

The SQLite source is opened read-only. A single PostgreSQL transaction ensures
that an interrupted migration leaves no partial destination records.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
from pathlib import Path
from typing import Any

TABLES = (
    ("tenants", "id"),
    ("users", "id"),
    ("compliance_frameworks", "id"),
    ("framework_controls", "id"),
    ("ai_models", "id"),
    ("evidence_artifacts", "id"),
    ("system_control_status", "tenant_id,system_id,control_id"),
    ("system_control_evidence", "tenant_id,system_id,control_id,evidence_id"),
    ("organization_invites", "id"),
    ("evidence_reviews", "id"),
    ("auditor_scopes", "tenant_id,user_id,system_id"),
    ("auditor_reviews", "id"),
    ("github_connections", "id"),
    ("collector_runs", "id"),
    ("mfa_recovery_codes", "tenant_id,user_id,code_hash"),
    ("guard_api_keys", "id"),
    ("guard_events", "id"),
    ("assessments", "id"),
    ("reports", "id"),
    ("audit_logs", "sequence"),
    ("sales_leads", "id"),
    ("billing_events", "event_id"),
    ("login_attempts", "attempt_key"),
    ("auth_tokens", "token_hash"),
    ("auth_sessions", "jti"),
    ("schema_meta", "key"),
)
SEEDED_TABLES = {"compliance_frameworks", "framework_controls"}
DATA_TABLES = tuple(name for name, _ in TABLES if name not in {"schema_meta", *SEEDED_TABLES})


def _canonical_row(row: dict[str, Any]) -> str:
    normalized = {key: (int(value) if key in {"is_verified", "is_active", "mfa_enabled"} and value is not None else value) for key, value in row.items()}
    return json.dumps(normalized, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def _rows_as_dicts(source: sqlite3.Connection, table: str):
    exists = source.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone()
    if not exists:
        return
    columns = {row["name"] for row in source.execute(f"PRAGMA table_info({table})")}
    if "tenant_id" not in columns and table in {"auth_tokens", "auth_sessions"}:
        rows = source.execute(
            f"SELECT owned.*, users.tenant_id AS _migration_tenant_id FROM {table} AS owned "
            "LEFT JOIN users ON users.id=owned.user_id"
        )
        for row in rows:
            item = dict(row)
            item["tenant_id"] = item.pop("_migration_tenant_id")
            if not item["tenant_id"]:
                raise RuntimeError(f"Cannot determine tenant for an {table} row; source data needs review")
            yield item
        return
    for row in source.execute(f"SELECT * FROM {table}"):
        item = dict(row)
        if table in {"auth_tokens", "auth_sessions"} and not item.get("tenant_id"):
            item["tenant_id"] = source.execute("SELECT tenant_id FROM users WHERE id=?", (item["user_id"],)).fetchone()[0]
        yield item


def _fingerprint(rows: list[dict[str, Any]]) -> str:
    digest = hashlib.sha256()
    for row in rows:
        digest.update(_canonical_row(row).encode("utf-8"))
        digest.update(b"\n")
    return digest.hexdigest()


def _row_sort_key(row: dict[str, Any], columns: str):
    return tuple(row[column] for column in columns.split(","))


def migrate(source_path: str, target_url: str, *, evidence_source_root: str | None = None) -> dict[str, dict[str, Any]]:
    try:
        import psycopg
        from psycopg.rows import dict_row
    except ImportError as error:
        raise RuntimeError("Install backend/requirements.txt before migrating to PostgreSQL") from error

    source_file = Path(source_path).expanduser().resolve()
    if not source_file.is_file():
        raise FileNotFoundError(f"SQLite source database not found: {source_file}")
    source_uri = f"file:{source_file.as_posix()}?mode=ro"
    result: dict[str, dict[str, Any]] = {}
    from ..services.evidence_storage import EvidenceStorage
    source_root = evidence_source_root or os.environ.get("COMPLYGUARD_EVIDENCE_LOCAL_PATH")
    source_storage = EvidenceStorage(local_root=source_root)
    target_storage = EvidenceStorage()
    with sqlite3.connect(source_uri, uri=True) as source:
        source.row_factory = sqlite3.Row
        source.execute("PRAGMA query_only = ON")
        with psycopg.connect(target_url, row_factory=dict_row) as target:
            with target.transaction():
                nonempty = target.execute(
                    "SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema() "
                    "AND table_name = ANY(%s)", (list(DATA_TABLES),),
                ).fetchall()
                for row in nonempty:
                    count = target.execute(f"SELECT count(*) AS total FROM {row['table_name']}").fetchone()["total"]
                    if count:
                        raise RuntimeError(f"Destination table {row['table_name']} is not empty; migration stopped before writing")

                for table, key_column in TABLES:
                    sqlite_rows = list(_rows_as_dicts(source, table))
                    target_columns = [row["column_name"] for row in target.execute(
                        "SELECT column_name FROM information_schema.columns "
                        "WHERE table_schema=current_schema() AND table_name=%s ORDER BY ordinal_position", (table,),
                    ).fetchall()]
                    if not target_columns:
                        raise RuntimeError(f"PostgreSQL table {table} is missing; apply migrations first")
                    for row in sqlite_rows:
                        missing = set(target_columns) - set(row)
                        if missing:
                            raise RuntimeError(f"SQLite table {table} is missing columns: {', '.join(sorted(missing))}")
                    placeholders = ",".join(["%s"] * len(target_columns))
                    columns_sql = ",".join('"' + column.replace('"', '""') + '"' for column in target_columns)
                    if table == "schema_meta":
                        statement = f"INSERT INTO {table} ({columns_sql}) VALUES ({placeholders}) ON CONFLICT (key) DO UPDATE SET value=CASE WHEN schema_meta.key='schema_version' THEN schema_meta.value ELSE EXCLUDED.value END"
                    else:
                        statement = f"INSERT INTO {table} ({columns_sql}) VALUES ({placeholders})"
                    if table == "evidence_artifacts" and sqlite_rows:
                        for row in sqlite_rows:
                            content = source_storage.get_local(row["object_key"])
                            digest = hashlib.sha256(content).hexdigest()
                            if len(content) != row["size_bytes"] or digest != row["sha256"]:
                                raise RuntimeError(f"Evidence integrity check failed for {row['id']}; migration stopped")
                            if target_storage.bucket or os.environ.get("ENVIRONMENT", "development").casefold() in {"prod", "production"}:
                                destination_key = target_storage.put(row["tenant_id"], row["id"], content, digest)
                            else:
                                destination_key = target_storage._object_key(row["tenant_id"], row["id"])
                                source_object = (source_storage.local_root / row["object_key"]).resolve()
                                destination_object = (target_storage.local_root / destination_key).resolve()
                                if source_object != destination_object:
                                    destination_key = target_storage.put(row["tenant_id"], row["id"], content, digest)
                            if destination_key != row["object_key"]:
                                raise RuntimeError("Evidence object key changed during migration; review storage paths before retrying")
                    if sqlite_rows and table not in SEEDED_TABLES:
                        values = [tuple(
                            bool(row[column]) if column in {"is_verified", "is_active", "mfa_enabled"} else row[column]
                            for column in target_columns
                        ) for row in sqlite_rows]
                        target.cursor().executemany(statement, values)
                    postgres_rows = target.execute(f"SELECT * FROM {table} ORDER BY {key_column}").fetchall()
                    target_dicts = [dict(row) for row in postgres_rows]
                    source_sorted = sorted(sqlite_rows, key=lambda row: _row_sort_key(row, key_column))
                    target_sorted = sorted(target_dicts, key=lambda row: _row_sort_key(row, key_column))
                    source_fingerprint = _fingerprint(source_sorted)
                    target_fingerprint = _fingerprint(target_sorted)
                    if len(source_sorted) != len(target_sorted) or source_fingerprint != target_fingerprint:
                        raise RuntimeError(f"Post-migration verification failed for {table}")
                    result[table] = {"rows": len(source_sorted), "sha256": source_fingerprint}

                target.execute(
                    "SELECT setval(pg_get_serial_sequence('audit_logs','sequence'), "
                    "COALESCE(MAX(sequence),1), MAX(sequence) IS NOT NULL) FROM audit_logs"
                )
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", default=os.environ.get("COMPLYGUARD_DB_PATH"), help="SQLite source file (opened read-only)")
    parser.add_argument("--target", default=os.environ.get("COMPLYGUARD_DATABASE_MIGRATION_URL"), help="empty PostgreSQL target URL; must have schema-owner privileges")
    args = parser.parse_args()
    if not args.source or not args.target:
        parser.error("provide --source/COMPLYGUARD_DB_PATH and --target/COMPLYGUARD_DATABASE_MIGRATION_URL")
    for table, info in migrate(args.source, args.target).items():
        print(f"{table}: {info['rows']} rows · SHA-256 {info['sha256']}")
    print("Migration copied and verified; the SQLite source remains unchanged.")


if __name__ == "__main__":
    main()
