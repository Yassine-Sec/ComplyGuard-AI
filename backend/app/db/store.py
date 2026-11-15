"""Small SQLite persistence layer for the single-process ComplyGuard service.

SQLite is suitable for a single-node deployment. A multi-node production rollout
should move this interface to PostgreSQL before adding horizontal API replicas.
"""
from __future__ import annotations

import json
import os
import sqlite3
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ..core.security import SecurityManager
from ..domain.models import (
    AIModelRecord, AuditLogEntry, ComplianceReport, DataClassification,
    DeploymentType, LifecycleStatus, ModelStatus, PlanTier, Tenant, User, UserRole,
)


class _ClosingConnection(sqlite3.Connection):
    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> Any:
        try:
            return super().__exit__(exc_type, exc, traceback)
        finally:
            self.close()


def _json_default(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    raise TypeError(f"Cannot serialize {type(value).__name__}")


def _model_from_json(value: str) -> AIModelRecord:
    data = json.loads(value)
    data["deployment_type"] = DeploymentType(data["deployment_type"])
    data["data_classification"] = DataClassification(data["data_classification"])
    data["status"] = ModelStatus(data["status"])
    if "lifecycle_status" in data:
        data["lifecycle_status"] = LifecycleStatus(data["lifecycle_status"])
    return AIModelRecord(**data)


def _report_from_json(value: str) -> ComplianceReport:
    data = json.loads(value)
    from ..domain.models import RiskTier
    data["risk_tier"] = RiskTier(data["risk_tier"])
    return ComplianceReport(**data)


class SQLiteStore:
    """Tenant-scoped durable records with an append-only audit event table."""

    storage_backend = "sqlite"

    def __init__(self, path: Optional[str] = None):
        configured = path or os.environ.get("COMPLYGUARD_DB_PATH")
        if configured is None:
            configured = str(Path(__file__).resolve().parents[2] / "data" / "complyguard.sqlite3")
        self._uri = configured == ":memory:"
        self.path = f"file:complyguard-{uuid.uuid4().hex}?mode=memory&cache=shared" if self._uri else configured
        if not self._uri:
            Path(self.path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
        self._anchor = self._connect() if self._uri else None
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10, check_same_thread=False, uri=self._uri, factory=_ClosingConnection)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA busy_timeout = 10000")
        return connection

    def _initialize(self) -> None:
        with self._connect() as db:
            if not self._uri:
                db.execute("PRAGMA journal_mode = WAL")
                db.execute("PRAGMA synchronous = FULL")
            db.executescript("""
                CREATE TABLE IF NOT EXISTS tenants (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    slug TEXT NOT NULL UNIQUE,
                    plan_tier TEXT NOT NULL DEFAULT 'starter',
                    subscription_status TEXT NOT NULL DEFAULT 'trialing',
                    stripe_customer_id TEXT,
                    stripe_subscription_id TEXT,
                    trial_ends_at TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                    full_name TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL,
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    created_at TEXT NOT NULL,
                    is_verified INTEGER NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_users_tenant ON users(tenant_id);
                CREATE TABLE IF NOT EXISTS ai_models (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    record_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_models_tenant ON ai_models(tenant_id, created_at);
                CREATE TABLE IF NOT EXISTS assessments (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    model_id TEXT NOT NULL,
                    result_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_assessments_tenant ON assessments(tenant_id, created_at);
                CREATE TABLE IF NOT EXISTS reports (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    report_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_reports_tenant ON reports(tenant_id, created_at);
                CREATE TABLE IF NOT EXISTS audit_logs (
                    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                    id TEXT NOT NULL UNIQUE,
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    entry_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    current_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_tenant ON audit_logs(tenant_id, sequence);
                CREATE TABLE IF NOT EXISTS sales_leads (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    email TEXT NOT NULL,
                    company TEXT NOT NULL,
                    interest TEXT NOT NULL,
                    consent_at TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS billing_events (
                    event_id TEXT PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    processed_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS login_attempts (
                    attempt_key TEXT PRIMARY KEY,
                    count INTEGER NOT NULL,
                    first_attempt REAL NOT NULL,
                    blocked_until REAL NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS auth_tokens (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    purpose TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS auth_sessions (
                    jti TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    expires_at REAL NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS schema_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                INSERT OR IGNORE INTO schema_meta(key, value) VALUES('schema_version', '2');
            """)
            db.execute("UPDATE schema_meta SET value='2' WHERE key='schema_version'")
            columns = {row["name"] for row in db.execute("PRAGMA table_info(users)").fetchall()}
            if "is_verified" not in columns:
                db.execute("ALTER TABLE users ADD COLUMN is_verified INTEGER NOT NULL DEFAULT 0")
            tenant_columns = {row["name"] for row in db.execute("PRAGMA table_info(tenants)").fetchall()}
            if "trial_ends_at" not in tenant_columns:
                db.execute("ALTER TABLE tenants ADD COLUMN trial_ends_at TEXT")
            lead_columns = {row["name"] for row in db.execute("PRAGMA table_info(sales_leads)").fetchall()}
            if "consent_at" not in lead_columns:
                db.execute("ALTER TABLE sales_leads ADD COLUMN consent_at TEXT")
            for table in ("auth_tokens", "auth_sessions"):
                columns = {row["name"] for row in db.execute(f"PRAGMA table_info({table})").fetchall()}
                if "tenant_id" not in columns:
                    db.execute(f"ALTER TABLE {table} ADD COLUMN tenant_id TEXT REFERENCES tenants(id)")
                    db.execute(f"UPDATE {table} SET tenant_id=(SELECT tenant_id FROM users WHERE users.id={table}.user_id) WHERE tenant_id IS NULL")

    def _begin_immediate(self, db: Any, lock_key: str = "global") -> None:
        # SQLite serializes writers; PostgreSQL uses a transaction-scoped advisory lock.
        db.execute("BEGIN IMMEDIATE")

    @staticmethod
    def _dump(value: Any) -> str:
        return json.dumps(value, default=_json_default, ensure_ascii=False, separators=(",", ":"))

    def create_workspace(self, tenant: Tenant, user: User) -> None:
        with self._connect() as db:
            self._begin_immediate(db, f"workspace:{tenant.id}")
            db.execute(
                "INSERT INTO tenants(id,name,slug,plan_tier,subscription_status,trial_ends_at,created_at) VALUES(?,?,?,?,?,?,?)",
                (tenant.id, tenant.name, tenant.slug, tenant.plan_tier.value, tenant.subscription_status, tenant.trial_ends_at, tenant.created_at),
            )
            db.execute(
                "INSERT INTO users(id,email,full_name,password_hash,role,tenant_id,created_at,is_verified) VALUES(?,?,?,?,?,?,?,?)",
                (user.id, user.email, user.full_name, user.password_hash, user.role.value, user.tenant_id, user.created_at, user.is_verified),
            )

    def user_by_email(self, email: str) -> Optional[Tuple[User, Tenant]]:
        with self._connect() as db:
            row = db.execute(
                "SELECT u.*, t.name AS tenant_name, t.slug, t.plan_tier, t.subscription_status, t.stripe_customer_id, t.stripe_subscription_id, t.trial_ends_at, t.created_at AS tenant_created_at "
                "FROM users u JOIN tenants t ON t.id=u.tenant_id WHERE lower(u.email)=lower(?)",
                (email,),
            ).fetchone()
        return self._user_tenant(row) if row else None

    def user_by_id(self, user_id: str, tenant_id: Optional[str] = None) -> Optional[Tuple[User, Tenant]]:
        with self._connect() as db:
            tenant_clause = " AND u.tenant_id=?" if tenant_id is not None else ""
            params = (user_id, tenant_id) if tenant_id is not None else (user_id,)
            row = db.execute(
                "SELECT u.*, t.name AS tenant_name, t.slug, t.plan_tier, t.subscription_status, t.stripe_customer_id, t.stripe_subscription_id, t.trial_ends_at, t.created_at AS tenant_created_at "
                f"FROM users u JOIN tenants t ON t.id=u.tenant_id WHERE u.id=?{tenant_clause}",
                params,
            ).fetchone()
        return self._user_tenant(row) if row else None

    @staticmethod
    def _user_tenant(row: sqlite3.Row) -> Tuple[User, Tenant]:
        user = User(
            id=row["id"], email=row["email"], full_name=row["full_name"],
            password_hash=row["password_hash"], role=UserRole(row["role"]),
            tenant_id=row["tenant_id"], created_at=row["created_at"], is_verified=bool(row["is_verified"]),
        )
        tenant = Tenant(
            id=row["tenant_id"], name=row["tenant_name"], slug=row["slug"],
            plan_tier=PlanTier(row["plan_tier"]), subscription_status=row["subscription_status"],
            stripe_customer_id=row["stripe_customer_id"], stripe_subscription_id=row["stripe_subscription_id"],
            trial_ends_at=row["trial_ends_at"], created_at=row["tenant_created_at"],
        )
        return user, tenant

    def models_for_tenant(self, tenant_id: str) -> List[AIModelRecord]:
        with self._connect() as db:
            rows = db.execute("SELECT record_json FROM ai_models WHERE tenant_id=? ORDER BY created_at DESC", (tenant_id,)).fetchall()
        return [_model_from_json(row["record_json"]) for row in rows]

    def model_for_tenant(self, tenant_id: str, model_id: str) -> Optional[AIModelRecord]:
        with self._connect() as db:
            row = db.execute("SELECT record_json FROM ai_models WHERE tenant_id=? AND id=?", (tenant_id, model_id)).fetchone()
        return _model_from_json(row["record_json"]) if row else None

    def save_model(self, model: AIModelRecord) -> None:
        with self._connect() as db:
            db.execute(
                "INSERT INTO ai_models(id,tenant_id,record_json,created_at) VALUES(?,?,?,?) "
                "ON CONFLICT(id) DO UPDATE SET record_json=excluded.record_json WHERE ai_models.tenant_id=excluded.tenant_id",
                (model.id, model.tenant_id, self._dump(asdict(model)), model.created_at),
            )

    def save_assessment(self, assessment_id: str, tenant_id: str, model_id: str, result: Dict[str, Any]) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as db:
            db.execute(
                "INSERT INTO assessments(id,tenant_id,model_id,result_json,created_at) VALUES(?,?,?,?,?)",
                (assessment_id, tenant_id, model_id, self._dump(result), now),
            )

    def assessment_for_tenant(self, tenant_id: str, assessment_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as db:
            row = db.execute(
                "SELECT result_json FROM assessments WHERE tenant_id=? AND id=?",
                (tenant_id, assessment_id),
            ).fetchone()
        return json.loads(row["result_json"]) if row else None

    def assessments_for_tenant(self, tenant_id: str, limit: int = 100) -> List[Dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT result_json FROM assessments WHERE tenant_id=? ORDER BY created_at DESC LIMIT ?",
                (tenant_id, max(1, min(limit, 500))),
            ).fetchall()
        return [json.loads(row["result_json"]) for row in rows]

    def save_report(self, report: ComplianceReport) -> None:
        with self._connect() as db:
            db.execute(
                "INSERT INTO reports(id,tenant_id,report_json,created_at) VALUES(?,?,?,?)",
                (report.id, report.tenant_id, self._dump(asdict(report)), report.issued_at),
            )

    def report_for_tenant(self, tenant_id: str, report_id: str) -> Optional[ComplianceReport]:
        with self._connect() as db:
            row = db.execute("SELECT report_json FROM reports WHERE tenant_id=? AND id=?", (tenant_id, report_id)).fetchone()
        return _report_from_json(row["report_json"]) if row else None

    def reports_for_tenant(self, tenant_id: str, limit: int = 100) -> List[ComplianceReport]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT report_json FROM reports WHERE tenant_id=? ORDER BY created_at DESC LIMIT ?",
                (tenant_id, max(1, min(limit, 500))),
            ).fetchall()
        return [_report_from_json(row["report_json"]) for row in rows]

    def record_audit_event(self, *, tenant_id: str, actor_id: str, actor_email: str, action: str,
                           resource_type: str, resource_id: str, payload_changes: Dict[str, Any],
                           ip_address: str = "") -> AuditLogEntry:
        import uuid
        now = datetime.now(timezone.utc).isoformat()
        event_id = str(uuid.uuid4())
        with self._connect() as db:
            self._begin_immediate(db, f"audit:{tenant_id}")
            previous = db.execute(
                "SELECT current_hash FROM audit_logs WHERE tenant_id=? ORDER BY sequence DESC LIMIT 1",
                (tenant_id,),
            ).fetchone()
            previous_hash = previous["current_hash"] if previous else "0" * 64
            current_hash = SecurityManager.compute_audit_hash(
                previous_hash, event_id, tenant_id, actor_email, action,
                resource_type, resource_id, payload_changes, now,
            )
            entry = AuditLogEntry(
                id=event_id, tenant_id=tenant_id, actor_id=actor_id, actor_email=actor_email,
                action=action, resource_type=resource_type, resource_id=resource_id,
                ip_address=ip_address or "unknown", payload_changes=payload_changes,
                previous_hash=previous_hash, current_hash=current_hash, timestamp=now,
            )
            db.execute(
                "INSERT INTO audit_logs(id,tenant_id,entry_json,previous_hash,current_hash,created_at) VALUES(?,?,?,?,?,?)",
                (event_id, tenant_id, self._dump(asdict(entry)), previous_hash, current_hash, now),
            )
        return entry

    def audit_logs(self, tenant_id: str, limit: int = 50) -> List[AuditLogEntry]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT entry_json FROM audit_logs WHERE tenant_id=? ORDER BY sequence DESC LIMIT ?",
                (tenant_id, max(1, min(limit, 500))),
            ).fetchall()
        return [AuditLogEntry(**json.loads(row["entry_json"])) for row in rows]

    def verify_audit_chain(self, tenant_id: str) -> Tuple[bool, Optional[str]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT entry_json FROM audit_logs WHERE tenant_id=? ORDER BY sequence ASC",
                (tenant_id,),
            ).fetchall()
        previous_hash = "0" * 64
        for index, row in enumerate(rows):
            entry = AuditLogEntry(**json.loads(row["entry_json"]))
            expected_hash = SecurityManager.compute_audit_hash(
                entry.previous_hash, entry.id, entry.tenant_id, entry.actor_email,
                entry.action, entry.resource_type, entry.resource_id,
                entry.payload_changes, entry.timestamp,
            )
            if entry.previous_hash != previous_hash:
                return False, f"Broken chain at record {index + 1}."
            if not __import__("hmac").compare_digest(entry.current_hash, expected_hash):
                return False, f"Tampered audit record {entry.id}."
            previous_hash = entry.current_hash
        return True, None

    def create_lead(self, *, lead_id: str, name: str, email: str, company: str, interest: str, consent_at: Optional[str] = None) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as db:
            db.execute(
                "INSERT INTO sales_leads(id,name,email,company,interest,consent_at,created_at) VALUES(?,?,?,?,?,?,?)",
                (lead_id, name, email, company, interest, consent_at or now, now),
            )

    def sales_leads(self, limit: int = 100) -> List[Dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT id,name,email,company,interest,consent_at,created_at FROM sales_leads ORDER BY created_at DESC LIMIT ?",
                (max(1, min(limit, 500)),),
            ).fetchall()
        return [dict(row) for row in rows]

    def export_workspace(self, tenant_id: str) -> Dict[str, Any]:
        with self._connect() as db:
            tenant = db.execute(
                "SELECT id,name,slug,plan_tier,subscription_status,trial_ends_at,created_at FROM tenants WHERE id=?",
                (tenant_id,),
            ).fetchone()
            if not tenant:
                return {}
            users = db.execute(
                "SELECT id,email,full_name,role,created_at,is_verified FROM users WHERE tenant_id=? ORDER BY created_at",
                (tenant_id,),
            ).fetchall()
            models = db.execute("SELECT record_json FROM ai_models WHERE tenant_id=? ORDER BY created_at", (tenant_id,)).fetchall()
            assessments = db.execute("SELECT result_json FROM assessments WHERE tenant_id=? ORDER BY created_at", (tenant_id,)).fetchall()
            reports = db.execute("SELECT report_json FROM reports WHERE tenant_id=? ORDER BY created_at", (tenant_id,)).fetchall()
            audit = db.execute("SELECT entry_json FROM audit_logs WHERE tenant_id=? ORDER BY sequence", (tenant_id,)).fetchall()
        return {
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "workspace": dict(tenant),
            "users": [{**dict(row), "is_verified": bool(row["is_verified"])} for row in users],
            "models": [json.loads(row["record_json"]) for row in models],
            "assessments": [json.loads(row["result_json"]) for row in assessments],
            "reports": [json.loads(row["report_json"]) for row in reports],
            "audit_events": [json.loads(row["entry_json"]) for row in audit],
        }

    def mark_billing_event(self, event_id: str, event_type: str) -> bool:
        try:
            with self._connect() as db:
                db.execute(
                    "INSERT INTO billing_events(event_id,event_type,processed_at) VALUES(?,?,?)",
                    (event_id, event_type, datetime.now(timezone.utc).isoformat()),
                )
            return True
        except sqlite3.IntegrityError:
            return False

    def record_login_attempt(self, attempt_key: str, now: float, window: int = 900, limit: int = 8) -> bool:
        with self._connect() as db:
            self._begin_immediate(db, f"login:{attempt_key}")
            row = db.execute("SELECT count,first_attempt,blocked_until FROM login_attempts WHERE attempt_key=?", (attempt_key,)).fetchone()
            if row and row["blocked_until"] > now:
                return False
            if not row or now - row["first_attempt"] > window:
                db.execute(
                    "INSERT INTO login_attempts(attempt_key,count,first_attempt,blocked_until) VALUES(?,?,?,0) "
                    "ON CONFLICT(attempt_key) DO UPDATE SET count=excluded.count,first_attempt=excluded.first_attempt,blocked_until=0",
                    (attempt_key, 1, now),
                )
                return True
            count = row["count"] + 1
            blocked_until = now + window if count > limit else 0
            db.execute("UPDATE login_attempts SET count=?,blocked_until=? WHERE attempt_key=?", (count, blocked_until, attempt_key))
            return blocked_until == 0

    def clear_login_attempts(self, attempt_key: str) -> None:
        with self._connect() as db:
            db.execute("DELETE FROM login_attempts WHERE attempt_key=?", (attempt_key,))

    def add_session(self, jti: str, user_id: str, tenant_id: str, expires_at: float) -> None:
        with self._connect() as db:
            db.execute("INSERT INTO auth_sessions(jti,user_id,tenant_id,expires_at,created_at) VALUES(?,?,?,?,?)",
                       (jti, user_id, tenant_id, expires_at, datetime.now(timezone.utc).isoformat()))

    def session_is_active(self, jti: str, user_id: str, tenant_id: str, now: float) -> bool:
        with self._connect() as db:
            row = db.execute("SELECT 1 FROM auth_sessions WHERE jti=? AND user_id=? AND tenant_id=? AND expires_at>?", (jti, user_id, tenant_id, now)).fetchone()
        return row is not None

    def revoke_session(self, jti: str, user_id: str, tenant_id: str) -> None:
        with self._connect() as db:
            db.execute("DELETE FROM auth_sessions WHERE jti=? AND user_id=? AND tenant_id=?", (jti, user_id, tenant_id))

    def revoke_user_sessions(self, user_id: str, tenant_id: str) -> None:
        with self._connect() as db:
            db.execute("DELETE FROM auth_sessions WHERE user_id=? AND tenant_id=?", (user_id, tenant_id))

    def add_auth_token(self, token_hash: str, user_id: str, tenant_id: str, purpose: str, expires_at: float) -> None:
        with self._connect() as db:
            db.execute(
                "INSERT INTO auth_tokens(token_hash,user_id,tenant_id,purpose,expires_at,created_at) VALUES(?,?,?,?,?,?)",
                (token_hash, user_id, tenant_id, purpose, expires_at, datetime.now(timezone.utc).isoformat()),
            )

    def consume_auth_token(self, token_hash: str, purpose: str, now: float) -> Optional[Tuple[str, str]]:
        with self._connect() as db:
            self._begin_immediate(db, f"token:{token_hash}")
            row = db.execute(
                "SELECT user_id,tenant_id,expires_at FROM auth_tokens WHERE token_hash=? AND purpose=?",
                (token_hash, purpose),
            ).fetchone()
            db.execute("DELETE FROM auth_tokens WHERE token_hash=?", (token_hash,))
            if not row or row["expires_at"] < now:
                return None
            return row["user_id"], row["tenant_id"]

    def set_user_verified(self, user_id: str, tenant_id: str) -> bool:
        with self._connect() as db:
            result = db.execute("UPDATE users SET is_verified=1 WHERE id=? AND tenant_id=?", (user_id, tenant_id))
            return result.rowcount == 1

    def set_user_password(self, user_id: str, tenant_id: str, password_hash: str) -> bool:
        with self._connect() as db:
            result = db.execute("UPDATE users SET password_hash=? WHERE id=? AND tenant_id=?", (password_hash, user_id, tenant_id))
            return result.rowcount == 1

    def update_subscription(self, tenant_id: str, *, status: str, customer_id: Optional[str] = None,
                            subscription_id: Optional[str] = None, plan_tier: Optional[str] = None) -> bool:
        with self._connect() as db:
            result = db.execute(
                "UPDATE tenants SET subscription_status=?, trial_ends_at=NULL, stripe_customer_id=COALESCE(?,stripe_customer_id), "
                "stripe_subscription_id=COALESCE(?,stripe_subscription_id), plan_tier=COALESCE(?,plan_tier) WHERE id=?",
                (status, customer_id, subscription_id, plan_tier, tenant_id),
            )
            return result.rowcount == 1

    def delete_workspace(self, tenant_id: str) -> bool:
        with self._connect() as db:
            self._begin_immediate(db, f"workspace-delete:{tenant_id}")
            result = db.execute("DELETE FROM tenants WHERE id=?", (tenant_id,))
            return result.rowcount == 1

    def tenant_by_customer(self, customer_id: str) -> Optional[Tenant]:
        with self._connect() as db:
            row = db.execute("SELECT * FROM tenants WHERE stripe_customer_id=?", (customer_id,)).fetchone()
        if not row:
            return None
        return Tenant(
            id=row["id"], name=row["name"], slug=row["slug"], plan_tier=PlanTier(row["plan_tier"]),
            subscription_status=row["subscription_status"], stripe_customer_id=row["stripe_customer_id"],
            stripe_subscription_id=row["stripe_subscription_id"], trial_ends_at=row["trial_ends_at"], created_at=row["created_at"],
        )

    def backup(self, destination: str) -> str:
        target = Path(destination).expanduser().resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as source:
            output = sqlite3.connect(str(target))
            try:
                source.backup(output)
            finally:
                output.close()
        return str(target)
