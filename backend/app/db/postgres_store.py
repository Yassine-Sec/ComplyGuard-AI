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
                (["tenants", "users", "ai_models", "assessments", "reports", "audit_logs", "auth_tokens", "auth_sessions", "evidence_artifacts", "system_control_status", "system_control_evidence", "organization_invites", "evidence_reviews", "auditor_scopes", "auditor_reviews", "github_connections", "collector_runs", "mfa_recovery_codes", "guard_api_keys", "guard_events"],),
            ).fetchall()
            if owned:
                names = ", ".join(row["tablename"] for row in owned)
                raise RuntimeError(f"PostgreSQL runtime role must not own RLS-protected tables: {names}")
            helper_member = connection.execute(
                "SELECT pg_has_role(current_user, 'complyguard_auth', 'MEMBER') AS auth_allowed, "
                "pg_has_role(current_user, 'complyguard_workflows', 'MEMBER') AS workflows_allowed, "
                "pg_has_role(current_user, 'complyguard_backup', 'MEMBER') AS backup_allowed"
            ).fetchone()
            if helper_member and any(helper_member[key] for key in ("auth_allowed", "workflows_allowed", "backup_allowed")):
                raise RuntimeError("PostgreSQL runtime role must not be a member of auth, workflow, or backup roles")
            protected = connection.execute(
                "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class "
                "WHERE relnamespace = current_schema()::regnamespace AND relname = ANY(%s)",
                (["tenants", "users", "ai_models", "assessments", "reports", "audit_logs", "auth_tokens", "auth_sessions", "evidence_artifacts", "system_control_status", "system_control_evidence", "organization_invites", "evidence_reviews", "auditor_scopes", "auditor_reviews", "github_connections", "collector_runs", "mfa_recovery_codes", "guard_api_keys", "guard_events"],),
            ).fetchall()
            if len(protected) != 20 or any(not row["relrowsecurity"] or not row["relforcerowsecurity"] for row in protected):
                raise RuntimeError("PostgreSQL tenant tables must have ENABLE and FORCE ROW LEVEL SECURITY")
            migrations = connection.execute("SELECT to_regclass('public.schema_migrations') AS table_name").fetchone()
            if not migrations or migrations["table_name"] is None:
                raise RuntimeError("PostgreSQL migrations are missing; run python -m app.db.migrate_postgres")

    @contextmanager
    def _connect(self) -> Iterator[_PostgresConnection]:
        tenant_id = getattr(self._tenant_context, "tenant_id", None) or ""
        user_id = getattr(self._tenant_context, "user_id", "") or ""
        user_role = getattr(self._tenant_context, "user_role", "") or ""
        invite_token_hash = getattr(self._tenant_context, "invite_token_hash", "") or ""
        guard_key_id = getattr(self._tenant_context, "guard_key_id", "") or ""
        with self._pool.connection() as connection:
            # `true` makes the value local to this transaction. The empty value
            # explicitly fails closed for global/control-plane operations.
            connection.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tenant_id,))
            connection.execute("SELECT set_config('app.current_user_id', %s, true)", (user_id,))
            connection.execute("SELECT set_config('app.current_user_role', %s, true)", (user_role,))
            connection.execute("SELECT set_config('app.current_invite_token_hash', %s, true)", (invite_token_hash,))
            connection.execute("SELECT set_config('app.current_guard_key_id', %s, true)", (guard_key_id,))
            yield _PostgresConnection(connection, self._integrity_error)

    def _begin_immediate(self, db: Any, lock_key: str = "global") -> None:
        # Preserve SQLite's serialized read/modify/write behavior per login key,
        # tenant audit chain, one-use token, and workspace operation.
        db.execute("SELECT pg_advisory_xact_lock(hashtextextended(?, 0))", (lock_key,))

    def close(self) -> None:
        self._pool.close()

    def set_request_principal(self, user_id: str, role: str) -> None:
        self._tenant_context.user_id = user_id
        self._tenant_context.user_role = role

    def clear_request_principal(self) -> None:
        self._tenant_context.user_id = ""
        self._tenant_context.user_role = ""
        self._tenant_context.guard_key_id = ""

    def set_guard_key_context(self, key_id: str) -> None:
        self._tenant_context.guard_key_id = key_id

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

    def guard_api_key_by_hash(self, key_hash: str):
        with self._connect() as db:
            row = db.execute("SELECT * FROM complyguard_guard_key_by_hash(?)", (key_hash,)).fetchone()
        return dict(row) if row else None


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
    "list_members": _tenant_arg(0),
    "update_member_access": _tenant_arg(0),
    "create_invite": _tenant_arg(0, keyword="tenant_id"),
    "invite_for_tenant": _tenant_arg(0),
    "accept_invite": _tenant_arg(0, keyword="tenant_id"),
    "list_invites": _tenant_arg(0),
    "revoke_invite": _tenant_arg(0),
    "record_evidence_review": _tenant_arg(0, keyword="tenant_id"),
    "evidence_reviews_for_system": _tenant_arg(0),
    "auditor_scope_ids": _tenant_arg(0),
    "auditor_scope_active": _tenant_arg(0),
    "add_auditor_review": _tenant_arg(0, keyword="tenant_id"),
    "auditor_reviews_for_system": _tenant_arg(0),
    "create_github_connection": _tenant_arg(0, keyword="tenant_id"),
    "github_connection": _tenant_arg(0),
    "github_connections_for_tenant": _tenant_arg(0),
    "save_collector_run": _tenant_arg(0, keyword="tenant_id"),
    "collector_runs_for_connection": _tenant_arg(0),
    "claim_github_scan": _tenant_arg(0),
    "set_mfa_pending_secret": _tenant_arg(0),
    "activate_mfa": _tenant_arg(0),
    "consume_mfa_step": _tenant_arg(0),
    "consume_mfa_recovery_code": _tenant_arg(0),
    "save_guard_event": _tenant_arg(0, keyword="tenant_id"),
    "guard_events_for_system": _tenant_arg(0),
    "update_subscription": _tenant_arg(0),
    "delete_workspace": _tenant_arg(0),
}
for _method_name, _extractor in _SCOPED_METHODS.items():
    setattr(PostgresStore, _method_name, _tenant_scoped(_extractor)(getattr(SQLiteStore, _method_name)))


def _pg_update_member_access(self: PostgresStore, tenant_id: str, user_id: str, *, role: Optional[str] = None,
                             is_active: Optional[bool] = None) -> bool:
    member = next((item for item in self.list_members(tenant_id) if item["id"] == user_id), None)
    if not member or (role is None and is_active is None):
        return False
    final_role = role or member["role"]
    final_active = bool(member["is_active"] if is_active is None else is_active)
    with self._connect() as db:
        row = db.execute("SELECT complyguard_update_member_access(?,?,?,?,?) AS updated",
                         (tenant_id, getattr(self._tenant_context, "user_id", ""), user_id,
                          final_role, final_active)).fetchone()
    return bool(row and row["updated"])


def _pg_record_evidence_review(self: PostgresStore, *, review_id: str, tenant_id: str,
                               system_id: str, evidence_id: str, reviewer_id: str,
                               decision: str, reason: str, expected_sha256: str):
    with self._connect() as db:
        row = db.execute(
            "SELECT * FROM complyguard_update_evidence_review_status(?,?,?,?,?,?,?,?)",
            (tenant_id, system_id, evidence_id, reviewer_id, decision, reason, expected_sha256, review_id),
        ).fetchone()
    return ({"id": review_id, "sha256": row["review_sha256"], "uploaded_by": row["uploaded_by"],
             "created_at": row["created_at"]} if row else None)


def _pg_accept_invite(self: PostgresStore, *, tenant_id: str, invite_id: str,
                      token_hash: str, user_id: str, full_name: str, password_hash: str):
    previous_user = getattr(self._tenant_context, "user_id", "")
    previous_role = getattr(self._tenant_context, "user_role", "")
    previous_token = getattr(self._tenant_context, "invite_token_hash", "")
    self._tenant_context.user_id = ""
    self._tenant_context.user_role = "invite_accept"
    self._tenant_context.invite_token_hash = token_hash
    try:
        return SQLiteStore.accept_invite(
            self, tenant_id=tenant_id, invite_id=invite_id, token_hash=token_hash,
            user_id=user_id, full_name=full_name, password_hash=password_hash,
        )
    finally:
        self._tenant_context.user_id = previous_user
        self._tenant_context.user_role = previous_role
        self._tenant_context.invite_token_hash = previous_token


def _pg_create_workspace(self: PostgresStore, tenant: Any, user: Any) -> None:
    previous_user = getattr(self._tenant_context, "user_id", "")
    previous_role = getattr(self._tenant_context, "user_role", "")
    self._tenant_context.user_id = user.id
    self._tenant_context.user_role = user.role.value
    try:
        SQLiteStore.create_workspace(self, tenant, user)
    finally:
        self._tenant_context.user_id = previous_user
        self._tenant_context.user_role = previous_role


def _pg_user_token_update(self: PostgresStore, user_id: str, tenant_id: str, *args: Any, method: str) -> bool:
    previous_user = getattr(self._tenant_context, "user_id", "")
    previous_role = getattr(self._tenant_context, "user_role", "")
    self._tenant_context.user_id = user_id
    self._tenant_context.user_role = "one_time_token"
    try:
        return bool(getattr(SQLiteStore, method)(self, user_id, tenant_id, *args))
    finally:
        self._tenant_context.user_id = previous_user
        self._tenant_context.user_role = previous_role


PostgresStore.update_member_access = _tenant_scoped(_tenant_arg(0))(_pg_update_member_access)
PostgresStore.record_evidence_review = _tenant_scoped(_tenant_arg(0, keyword="tenant_id"))(_pg_record_evidence_review)
PostgresStore.accept_invite = _tenant_scoped(_tenant_arg(0, keyword="tenant_id"))(_pg_accept_invite)
PostgresStore.create_workspace = _tenant_scoped(_tenant_arg(0, attribute="id"))(_pg_create_workspace)
PostgresStore.set_user_verified = _tenant_scoped(_tenant_arg(1))(
    lambda self, user_id, tenant_id: _pg_user_token_update(self, user_id, tenant_id, method="set_user_verified")
)
PostgresStore.set_user_password = _tenant_scoped(_tenant_arg(1))(
    lambda self, user_id, tenant_id, password_hash: _pg_user_token_update(
        self, user_id, tenant_id, password_hash, method="set_user_password")
)


def _pg_create_guard_api_key(self: PostgresStore, *, key_id: str, tenant_id: str, system_id: str,
                             key_hash: str, key_prefix: str, created_by: str):
    with self._connect() as db:
        row = db.execute("SELECT complyguard_create_guard_key(?,?,?,?,?) AS created",
                         (tenant_id, system_id, key_id, key_hash, key_prefix)).fetchone()
        if not row or not row["created"]:
            return None
        created = db.execute("SELECT * FROM complyguard_list_guard_keys(?,?) WHERE id=?",
                             (tenant_id, system_id, key_id)).fetchone()
    return dict(created) if created else None


def _pg_list_guard_api_keys(self: PostgresStore, tenant_id: str, system_id: str):
    with self._connect() as db:
        rows = db.execute("SELECT * FROM complyguard_list_guard_keys(?,?)", (tenant_id, system_id)).fetchall()
    return [dict(row) for row in rows]


def _pg_revoke_guard_api_key(self: PostgresStore, tenant_id: str, key_id: str):
    with self._connect() as db:
        row = db.execute("SELECT complyguard_revoke_guard_key(?,?) AS revoked", (tenant_id, key_id)).fetchone()
    return bool(row and row["revoked"])


PostgresStore.create_guard_api_key = _tenant_scoped(_tenant_arg(0, keyword="tenant_id"))(_pg_create_guard_api_key)
PostgresStore.list_guard_api_keys = _tenant_scoped(_tenant_arg(0))(_pg_list_guard_api_keys)
PostgresStore.revoke_guard_api_key = _tenant_scoped(_tenant_arg(0))(_pg_revoke_guard_api_key)


def _pg_mfa_call(self: PostgresStore, tenant_id: str, user_id: str, function: str, args: tuple,
                 *, role: Optional[str] = None) -> bool:
    previous_user = getattr(self._tenant_context, "user_id", "")
    previous_role = getattr(self._tenant_context, "user_role", "")
    self._tenant_context.user_id = user_id
    if role is not None:
        self._tenant_context.user_role = role
    try:
        with self._connect() as db:
            row = db.execute(f"SELECT {function}({','.join('?' for _ in args)}) AS allowed", args).fetchone()
        return bool(row and row["allowed"])
    finally:
        self._tenant_context.user_id = previous_user
        self._tenant_context.user_role = previous_role


def _pg_set_mfa_pending(self: PostgresStore, tenant_id: str, user_id: str, ciphertext: str) -> bool:
    return _pg_mfa_call(self, tenant_id, user_id, "complyguard_set_mfa_pending", (tenant_id, user_id, ciphertext))


def _pg_activate_mfa(self: PostgresStore, tenant_id: str, user_id: str, ciphertext: str, step: int,
                     recovery_hashes: list[str]) -> bool:
    return _pg_mfa_call(self, tenant_id, user_id, "complyguard_activate_mfa",
                        (tenant_id, user_id, ciphertext, step, recovery_hashes))


def _pg_consume_mfa_step(self: PostgresStore, tenant_id: str, user_id: str, step: int) -> bool:
    return _pg_mfa_call(self, tenant_id, user_id, "complyguard_consume_mfa_step",
                        (tenant_id, user_id, step), role="mfa_login")


def _pg_consume_mfa_recovery_code(self: PostgresStore, tenant_id: str, user_id: str, code_hash: str) -> bool:
    return _pg_mfa_call(self, tenant_id, user_id, "complyguard_consume_mfa_recovery",
                        (tenant_id, user_id, code_hash), role="mfa_login")


PostgresStore.set_mfa_pending_secret = _tenant_scoped(_tenant_arg(0))(_pg_set_mfa_pending)
PostgresStore.activate_mfa = _tenant_scoped(_tenant_arg(0))(_pg_activate_mfa)
PostgresStore.consume_mfa_step = _tenant_scoped(_tenant_arg(0))(_pg_consume_mfa_step)
PostgresStore.consume_mfa_recovery_code = _tenant_scoped(_tenant_arg(0))(_pg_consume_mfa_recovery_code)
