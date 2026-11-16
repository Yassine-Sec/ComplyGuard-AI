"""PostgreSQL implementation of the SQLiteStore contract.

Every tenant-scoped operation opens a pooled transaction and sets the tenant
GUC with set_config(..., true), so context is transaction-local and cannot leak
when a connection returns to the pool.
"""
from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from functools import wraps
from typing import Any, Callable, Iterator, Optional

from .store import SQLiteStore


class _PostgresConnection:
    """Keep the store's small DB-API surface while translating its placeholders."""

    def __init__(self, connection: Any, integrity_error: type[Exception]):
        self.connection = connection
        self.integrity_error = integrity_error

    def execute(self, statement: str, params: Any = ()) -> Any:
        # Store SQL contains no question-mark literals; SQLite's positional marker
        # is the only dialect detail translated here.
        statement = statement.replace("?", "%s")
        try:
            return self.connection.execute(statement, params)
        except self.integrity_error as error:
            raise sqlite3.IntegrityError(str(error)) from error


def _tenant_arg(index: int, *, attribute: Optional[str] = None, keyword: Optional[str] = None) -> Callable:
    def extract(args: tuple, kwargs: dict) -> Optional[str]:
        value = kwargs.get(keyword) if keyword and keyword in kwargs else (args[index] if len(args) > index else None)
        if attribute:
            value = getattr(value, attribute, None)
        return value
    return extract


def _tenant_scoped(extractor: Callable):
    def decorate(method: Callable):
        @wraps(method)
        def call(self: "PostgresStore", *args: Any, **kwargs: Any):
            tenant_id = extractor(args, kwargs)
            if not isinstance(tenant_id, str) or not tenant_id:
                raise ValueError(f"{method.__name__} requires a tenant scope")
            previous = getattr(self._tenant_context, "tenant_id", None)
            self._tenant_context.tenant_id = tenant_id
            try:
                return method(self, *args, **kwargs)
            finally:
                self._tenant_context.tenant_id = previous
        return call
    return decorate


class PostgresStore(SQLiteStore):
    """Tenant-scoped, pooled PostgreSQL store; runtime DB role must not own tables."""

    storage_backend = "postgresql"

    def __init__(self, database_url: str, *, min_pool_size: int = 1, max_pool_size: int = 10):
        if not database_url:
            raise ValueError("COMPLYGUARD_DATABASE_URL is required for PostgreSQL storage")
        try:
            from psycopg import IntegrityError
            from psycopg.rows import dict_row
            from psycopg_pool import ConnectionPool
        except ImportError as error:
            raise RuntimeError("Install backend/requirements.txt to enable PostgreSQL storage") from error
        self._integrity_error = IntegrityError
        self._tenant_context = threading.local()
        self._pool = ConnectionPool(
            conninfo=database_url,
            min_size=min_pool_size,
            max_size=max_pool_size,
            # Avoid session-bound prepared statements: transaction poolers may
            # route a client transaction to a different PostgreSQL session.
            kwargs={"row_factory": dict_row, "prepare_threshold": None},
            open=False,
        )
        try:
            self._pool.open(wait=True, timeout=10)
            self._verify_runtime_role()
        except Exception:
            self._pool.close()
            raise

    def _verify_runtime_role(self) -> None:
        with self._pool.connection() as connection:
            role = connection.execute(
                "SELECT current_user AS name, rolsuper, rolbypassrls FROM pg_roles WHERE rolname=current_user"
            ).fetchone()
            if not role or role["rolsuper"] or role["rolbypassrls"]:
                raise RuntimeError("PostgreSQL runtime role must be neither SUPERUSER nor BYPASSRLS")
            schema_owner = connection.execute(
                "SELECT r.rolname FROM pg_namespace n JOIN pg_roles r ON r.oid=n.nspowner "
                "WHERE n.nspname=current_schema()"
            ).fetchone()
            if schema_owner and schema_owner["rolname"] == role["name"]:
                raise RuntimeError("PostgreSQL runtime role must not own the application schema")
            owned = connection.execute(
                "SELECT tablename FROM pg_tables WHERE schemaname=current_schema() "
                "AND tablename = ANY(%s) AND tableowner=current_user",
                (["tenants", "users", "ai_models", "assessments", "reports", "audit_logs", "auth_tokens", "auth_sessions", "evidence_artifacts", "system_control_status", "system_control_evidence"],),
            ).fetchall()
            if owned:
                names = ", ".join(row["tablename"] for row in owned)
                raise RuntimeError(f"PostgreSQL runtime role must not own RLS-protected tables: {names}")
            helper_member = connection.execute(
                "SELECT pg_has_role(current_user, 'complyguard_auth', 'MEMBER') AS allowed"
            ).fetchone()
            if helper_member and helper_member["allowed"]:
                raise RuntimeError("PostgreSQL runtime role must not be a member of complyguard_auth")
            protected = connection.execute(
                "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
                "WHERE relnamespace = current_schema()::regnamespace AND relname = ANY(%s)",
                (["tenants", "users", "ai_models", "assessments", "reports", "audit_logs", "auth_tokens", "auth_sessions", "evidence_artifacts", "system_control_status", "system_control_evidence"],),
            ).fetchall()
            if len(protected) != 11 or any(not row["relrowsecurity"] or not row["relforcerowsecurity"] for row in protected):
                raise RuntimeError("PostgreSQL tenant tables must have ENABLE and FORCE ROW LEVEL SECURITY")
            migrations = connection.execute("SELECT to_regclass('public.schema_migrations') AS table_name").fetchone()
            if not migrations or migrations["table_name"] is None:
                raise RuntimeError("PostgreSQL migrations are missing; run python -m app.db.migrate_postgres")

    @contextmanager
    def _connect(self) -> Iterator[_PostgresConnection]:
        tenant_id = getattr(self._tenant_context, "tenant_id", None) or ""
        with self._pool.connection() as connection:
            # `true` makes the value local to this transaction. The empty value
            # explicitly fails closed for global/control-plane operations.
            connection.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tenant_id,))
            yield _PostgresConnection(connection, self._integrity_error)

    def _begin_immediate(self, db: Any, lock_key: str = "global") -> None:
        # Preserve SQLite's serialized read/modify/write behavior per login key,
        # tenant audit chain, one-use token, and workspace operation.
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", (lock_key,))

    def close(self) -> None:
        self._pool.close()

    def user_by_email(self, email: str):
        with self._connect() as db:
            row = db.execute("SELECT * FROM complyguard_user_by_email(?)", (email,)).fetchone()
        return self._user_tenant(row) if row else None

    def tenant_by_customer(self, customer_id: str):
        from ..domain.models import PlanTier, Tenant
        with self._connect() as db:
            row = db.execute("SELECT * FROM complyguard_tenant_by_customer(?)", (customer_id,)).fetchone()
        if not row:
            return None
        return Tenant(
            id=row["id"], name=row["name"], slug=row["slug"], plan_tier=PlanTier(row["plan_tier"]),
            subscription_status=row["subscription_status"], stripe_customer_id=row["stripe_customer_id"],
            stripe_subscription_id=row["stripe_subscription_id"], trial_ends_at=row["trial_ends_at"],
            created_at=row["created_at"],
        )

    def consume_auth_token(self, token_hash: str, purpose: str, now: float):
        with self._connect() as db:
            row = db.execute(
                "SELECT user_id, tenant_id FROM complyguard_consume_auth_token(?,?,?)",
                (token_hash, purpose, now),
            ).fetchone()
        return (row["user_id"], row["tenant_id"]) if row else None


# Keep one shared implementation of domain serialization and query behavior, but
# require an explicit tenant for every table that stores customer-owned records.
_SCOPED_METHODS = {
    "create_workspace": _tenant_arg(0, attribute="id"),
    "user_by_id": _tenant_arg(1, keyword="tenant_id"),
    "models_for_tenant": _tenant_arg(0),
    "model_for_tenant": _tenant_arg(0),
    "save_model": _tenant_arg(0, attribute="tenant_id"),
    "latest_assessment_for_model": _tenant_arg(0),
    "ensure_control_status": _tenant_arg(0),
    "control_statuses": _tenant_arg(0),
    "evidence_for_system": _tenant_arg(0),
    "evidence_for_tenant": _tenant_arg(0),
    "evidence_artifact_for_tenant": _tenant_arg(0),
    "save_evidence_artifact": _tenant_arg(0, keyword="tenant_id"),
    "save_assessment": _tenant_arg(1),
    "assessment_for_tenant": _tenant_arg(0),
    "assessments_for_tenant": _tenant_arg(0),
    "save_report": _tenant_arg(0, attribute="tenant_id"),
    "report_for_tenant": _tenant_arg(0),
    "reports_for_tenant": _tenant_arg(0),
    "record_audit_event": _tenant_arg(0, keyword="tenant_id"),
    "audit_logs": _tenant_arg(0),
    "verify_audit_chain": _tenant_arg(0),
    "export_workspace": _tenant_arg(0),
    "add_session": _tenant_arg(2),
    "session_is_active": _tenant_arg(2),
    "revoke_session": _tenant_arg(2),
    "revoke_user_sessions": _tenant_arg(1),
    "add_auth_token": _tenant_arg(2),
    "set_user_verified": _tenant_arg(1),
    "set_user_password": _tenant_arg(1),
    "update_subscription": _tenant_arg(0),
    "delete_workspace": _tenant_arg(0),
}
for _method_name, _extractor in _SCOPED_METHODS.items():
    setattr(PostgresStore, _method_name, _tenant_scoped(_extractor)(getattr(SQLiteStore, _method_name)))
