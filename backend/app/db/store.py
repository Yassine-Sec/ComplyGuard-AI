"""Small SQLite persistence layer for the single-process ComplyGuard service.

SQLite is suitable for a single-node deployment. A multi-node production rollout
should move this interface to PostgreSQL before adding horizontal API replicas.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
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
                    is_verified INTEGER NOT NULL DEFAULT 0,
                    is_active INTEGER NOT NULL DEFAULT 1,
                    mfa_enabled INTEGER NOT NULL DEFAULT 0,
                    mfa_secret_ciphertext TEXT,
                    mfa_last_step INTEGER NOT NULL DEFAULT -1
                );
                CREATE INDEX IF NOT EXISTS idx_users_tenant ON users(tenant_id);
                CREATE TABLE IF NOT EXISTS ai_models (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    record_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE UNIQUE INDEX IF NOT EXISTS idx_ai_models_tenant_id_id ON ai_models(tenant_id, id);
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
                CREATE INDEX IF NOT EXISTS idx_login_attempts_first_attempt ON login_attempts(first_attempt);
                CREATE TABLE IF NOT EXISTS auth_tokens (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    purpose TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_auth_tokens_tenant_expiry ON auth_tokens(tenant_id,expires_at);
                CREATE INDEX IF NOT EXISTS idx_auth_tokens_expiry ON auth_tokens(expires_at);
                CREATE TABLE IF NOT EXISTS auth_sessions (
                    jti TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    expires_at REAL NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_auth_sessions_tenant_expiry ON auth_sessions(tenant_id,expires_at);
                CREATE TABLE IF NOT EXISTS compliance_frameworks (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    jurisdiction TEXT NOT NULL,
                    version TEXT NOT NULL,
                    source_url TEXT,
                    publication_date TEXT,
                    effective_date TEXT,
                    review_status TEXT NOT NULL,
                    last_verified_at TEXT NOT NULL,
                    description TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS framework_controls (
                    id TEXT PRIMARY KEY,
                    framework_id TEXT NOT NULL REFERENCES compliance_frameworks(id),
                    provision TEXT NOT NULL,
                    title TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    applicability_json TEXT NOT NULL,
                    priority TEXT NOT NULL,
                    version TEXT NOT NULL,
                    source_url TEXT,
                    publication_date TEXT,
                    effective_date TEXT,
                    review_status TEXT NOT NULL,
                    last_verified_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_framework_controls_framework ON framework_controls(framework_id, priority);
                CREATE TABLE IF NOT EXISTS evidence_artifacts (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    system_id TEXT NOT NULL,
                    original_filename TEXT NOT NULL,
                    content_type TEXT NOT NULL,
                    size_bytes INTEGER NOT NULL CHECK(size_bytes > 0),
                    sha256 TEXT NOT NULL CHECK(length(sha256) = 64),
                    object_key TEXT NOT NULL UNIQUE,
                    uploaded_by TEXT NOT NULL,
                    review_status TEXT NOT NULL DEFAULT 'PENDING_REVIEW',
                    scan_status TEXT NOT NULL DEFAULT 'NOT_SCANNED',
                    uploaded_at TEXT NOT NULL,
                    UNIQUE(tenant_id, system_id, id),
                    FOREIGN KEY(tenant_id, system_id) REFERENCES ai_models(tenant_id, id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_evidence_tenant_system ON evidence_artifacts(tenant_id, system_id, uploaded_at);
                CREATE TABLE IF NOT EXISTS system_control_status (
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    system_id TEXT NOT NULL,
                    control_id TEXT NOT NULL REFERENCES framework_controls(id),
                    status TEXT NOT NULL DEFAULT 'MISSING' CHECK(status IN ('MISSING','IN_REVIEW','APPROVED')),
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY(tenant_id, system_id, control_id),
                    FOREIGN KEY(tenant_id, system_id) REFERENCES ai_models(tenant_id, id) ON DELETE CASCADE
                );
                CREATE TABLE IF NOT EXISTS system_control_evidence (
                    tenant_id TEXT NOT NULL,
                    system_id TEXT NOT NULL,
                    control_id TEXT NOT NULL,
                    evidence_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY(tenant_id, system_id, control_id, evidence_id),
                    FOREIGN KEY(tenant_id, system_id, control_id) REFERENCES system_control_status(tenant_id, system_id, control_id) ON DELETE CASCADE,
                    FOREIGN KEY(tenant_id, system_id, evidence_id) REFERENCES evidence_artifacts(tenant_id, system_id, id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_control_evidence_evidence ON system_control_evidence(tenant_id, evidence_id);
                CREATE TABLE IF NOT EXISTS organization_invites (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    email TEXT NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('admin','compliance_officer','developer','auditor_readonly')),
                    system_scope_json TEXT NOT NULL DEFAULT '[]',
                    token_hash TEXT NOT NULL UNIQUE,
                    invited_by TEXT NOT NULL REFERENCES users(id),
                    expires_at REAL NOT NULL,
                    accepted_at TEXT,
                    revoked_at TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_org_invites_tenant ON organization_invites(tenant_id,created_at DESC);
                CREATE TABLE IF NOT EXISTS evidence_reviews (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    system_id TEXT NOT NULL,
                    evidence_id TEXT NOT NULL,
                    reviewer_id TEXT NOT NULL REFERENCES users(id),
                    decision TEXT NOT NULL CHECK(decision IN ('APPROVED','REJECTED')),
                    reason TEXT NOT NULL,
                    evidence_sha256 TEXT NOT NULL CHECK(length(evidence_sha256)=64),
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(tenant_id,system_id,evidence_id) REFERENCES evidence_artifacts(tenant_id,system_id,id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_evidence_reviews_scope ON evidence_reviews(tenant_id,system_id,evidence_id,created_at);
                CREATE TABLE IF NOT EXISTS auditor_scopes (
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    system_id TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    created_by TEXT NOT NULL REFERENCES users(id),
                    created_at TEXT NOT NULL,
                    revoked_at TEXT,
                    PRIMARY KEY(tenant_id,user_id,system_id),
                    FOREIGN KEY(tenant_id,system_id) REFERENCES ai_models(tenant_id,id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_auditor_scope_user ON auditor_scopes(tenant_id,user_id,expires_at);
                CREATE TABLE IF NOT EXISTS auditor_reviews (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    system_id TEXT NOT NULL,
                    evidence_id TEXT,
                    reviewer_id TEXT NOT NULL REFERENCES users(id),
                    decision TEXT NOT NULL CHECK(decision IN ('COMMENT','VERIFIED','CHANGES_REQUESTED')),
                    comment TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(tenant_id,system_id) REFERENCES ai_models(tenant_id,id) ON DELETE CASCADE,
                    FOREIGN KEY(tenant_id,system_id,evidence_id) REFERENCES evidence_artifacts(tenant_id,system_id,id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_auditor_reviews_scope ON auditor_reviews(tenant_id,system_id,created_at);
                CREATE TABLE IF NOT EXISTS github_connections (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    system_id TEXT NOT NULL,
                    repo_owner TEXT NOT NULL,
                    repo_name TEXT NOT NULL,
                    installation_id INTEGER NOT NULL CHECK(installation_id > 0),
                    created_by TEXT NOT NULL REFERENCES users(id),
                    interval_seconds INTEGER NOT NULL DEFAULT 604800 CHECK(interval_seconds >= 3600),
                    next_scan_at REAL NOT NULL,
                    revoked_at TEXT,
                    created_at TEXT NOT NULL,
                    UNIQUE(tenant_id,system_id,repo_owner,repo_name),
                    FOREIGN KEY(tenant_id,system_id) REFERENCES ai_models(tenant_id,id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_github_due_scan ON github_connections(next_scan_at);
                CREATE TABLE IF NOT EXISTS collector_runs (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    connection_id TEXT NOT NULL REFERENCES github_connections(id) ON DELETE CASCADE,
                    status TEXT NOT NULL CHECK(status IN ('SUCCEEDED','FAILED')),
                    snapshot_json TEXT NOT NULL,
                    snapshot_sha256 TEXT NOT NULL CHECK(length(snapshot_sha256)=64),
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_collector_runs_connection ON collector_runs(tenant_id,connection_id,created_at DESC);
                CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    code_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    used_at TEXT,
                    PRIMARY KEY(tenant_id,user_id,code_hash)
                );
                CREATE TABLE IF NOT EXISTS guard_api_keys (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    system_id TEXT NOT NULL,
                    key_hash TEXT NOT NULL UNIQUE,
                    key_prefix TEXT NOT NULL,
                    created_by TEXT NOT NULL REFERENCES users(id),
                    created_at TEXT NOT NULL,
                    revoked_at TEXT,
                    UNIQUE(tenant_id,id),
                    FOREIGN KEY(tenant_id,system_id) REFERENCES ai_models(tenant_id,id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_guard_keys_tenant_system ON guard_api_keys(tenant_id,system_id,created_at DESC);
                CREATE TABLE IF NOT EXISTS guard_events (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                    system_id TEXT NOT NULL,
                    key_id TEXT NOT NULL,
                    decision TEXT NOT NULL CHECK(decision IN ('ALLOW','BLOCK')),
                    risk_level TEXT NOT NULL CHECK(risk_level IN ('LOW','MEDIUM','CRITICAL')),
                    findings_json TEXT NOT NULL,
                    prompt_hmac_sha256 TEXT NOT NULL CHECK(length(prompt_hmac_sha256)=64),
                    response_hmac_sha256 TEXT NOT NULL CHECK(length(response_hmac_sha256)=64),
                    latency_ms INTEGER NOT NULL CHECK(latency_ms>=0),
                    created_at TEXT NOT NULL,
                    FOREIGN KEY(tenant_id,system_id) REFERENCES ai_models(tenant_id,id) ON DELETE CASCADE,
                    FOREIGN KEY(tenant_id,key_id) REFERENCES guard_api_keys(tenant_id,id) ON DELETE CASCADE
                );
                CREATE INDEX IF NOT EXISTS idx_guard_events_system_time ON guard_events(tenant_id,system_id,created_at DESC);
                CREATE TRIGGER IF NOT EXISTS evidence_reviews_no_update BEFORE UPDATE ON evidence_reviews BEGIN SELECT RAISE(ABORT,'evidence reviews are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS evidence_reviews_no_delete BEFORE DELETE ON evidence_reviews
                    WHEN EXISTS(SELECT 1 FROM tenants WHERE id=OLD.tenant_id)
                    BEGIN SELECT RAISE(ABORT,'evidence reviews are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS auditor_reviews_no_update BEFORE UPDATE ON auditor_reviews BEGIN SELECT RAISE(ABORT,'auditor reviews are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS auditor_reviews_no_delete BEFORE DELETE ON auditor_reviews
                    WHEN EXISTS(SELECT 1 FROM tenants WHERE id=OLD.tenant_id)
                    BEGIN SELECT RAISE(ABORT,'auditor reviews are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS collector_runs_no_update BEFORE UPDATE ON collector_runs BEGIN SELECT RAISE(ABORT,'collector snapshots are append-only'); END;
                CREATE TRIGGER IF NOT EXISTS collector_runs_no_delete BEFORE DELETE ON collector_runs
                    WHEN EXISTS(SELECT 1 FROM tenants WHERE id=OLD.tenant_id)
                    BEGIN SELECT RAISE(ABORT,'collector snapshots are append-only'); END;
                CREATE TABLE IF NOT EXISTS schema_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                INSERT OR IGNORE INTO schema_meta(key, value) VALUES('schema_version', '7');
            """)
            db.execute("UPDATE schema_meta SET value='7' WHERE key='schema_version'")
            columns = {row["name"] for row in db.execute("PRAGMA table_info(users)").fetchall()}
            if "is_verified" not in columns:
                db.execute("ALTER TABLE users ADD COLUMN is_verified INTEGER NOT NULL DEFAULT 0")
            if "is_active" not in columns:
                db.execute("ALTER TABLE users ADD COLUMN is_active INTEGER NOT NULL DEFAULT 1")
            if "mfa_enabled" not in columns:
                db.execute("ALTER TABLE users ADD COLUMN mfa_enabled INTEGER NOT NULL DEFAULT 0")
            if "mfa_secret_ciphertext" not in columns:
                db.execute("ALTER TABLE users ADD COLUMN mfa_secret_ciphertext TEXT")
            if "mfa_last_step" not in columns:
                db.execute("ALTER TABLE users ADD COLUMN mfa_last_step INTEGER NOT NULL DEFAULT -1")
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
            evidence_columns = {row["name"] for row in db.execute("PRAGMA table_info(evidence_artifacts)").fetchall()}
            if "scan_status" not in evidence_columns:
                db.execute("ALTER TABLE evidence_artifacts ADD COLUMN scan_status TEXT NOT NULL DEFAULT 'NOT_SCANNED'")
        self._seed_governance_catalog()

    def _seed_governance_catalog(self) -> None:
        from ..services.governance_catalog import control_rows, framework_rows

        with self._connect() as db:
            for framework in framework_rows():
                db.execute(
                    "INSERT INTO compliance_frameworks(id,name,jurisdiction,version,source_url,publication_date,effective_date,review_status,last_verified_at,description) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING",
                    tuple(framework[key] for key in ("id", "name", "jurisdiction", "version", "source_url", "publication_date", "effective_date", "review_status", "last_verified_at", "description")),
                )
            for control in control_rows():
                db.execute(
                    "INSERT INTO framework_controls(id,framework_id,provision,title,summary,applicability_json,priority,version,source_url,publication_date,effective_date,review_status,last_verified_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING",
                    (control["id"], control["framework_id"], control["provision"], control["title"], control["summary"], self._dump(control["applicability"]), control["priority"], control["version"], control["source_url"], control["publication_date"], control["effective_date"], control["review_status"], control["last_verified_at"]),
                )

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
            is_active=bool(row["is_active"]),
            mfa_enabled=bool(row["mfa_enabled"]),
            mfa_secret_ciphertext=row["mfa_secret_ciphertext"],
            mfa_last_step=int(row["mfa_last_step"]),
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

    def framework_catalog(self) -> List[Dict[str, Any]]:
        with self._connect() as db:
            frameworks = db.execute(
                "SELECT id,name,jurisdiction,version,source_url,publication_date,effective_date,review_status,last_verified_at,description FROM compliance_frameworks ORDER BY id"
            ).fetchall()
            controls = db.execute(
                "SELECT id,framework_id,provision,title,summary,applicability_json,priority,version,source_url,publication_date,effective_date,review_status,last_verified_at FROM framework_controls ORDER BY framework_id,priority,id"
            ).fetchall()
        controls_by_framework: Dict[str, List[Dict[str, Any]]] = {}
        for row in controls:
            item = dict(row)
            item["applicability"] = json.loads(item.pop("applicability_json"))
            controls_by_framework.setdefault(item["framework_id"], []).append(item)
        return [{**dict(row), "controls": controls_by_framework.get(row["id"], [])} for row in frameworks]

    def latest_assessment_for_model(self, tenant_id: str, model_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT result_json FROM assessments WHERE tenant_id=? AND model_id=? ORDER BY created_at DESC LIMIT 1",
                (tenant_id, model_id),
            ).fetchall()
        return json.loads(rows[0]["result_json"]) if rows else None

    def ensure_control_status(self, tenant_id: str, system_id: str, control_ids: List[str]) -> None:
        if not control_ids:
            return
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as db:
            self._begin_immediate(db, f"controls:{tenant_id}:{system_id}")
            for control_id in dict.fromkeys(control_ids):
                db.execute(
                    "INSERT INTO system_control_status(tenant_id,system_id,control_id,status,updated_at) VALUES(?,?,?,'MISSING',?) ON CONFLICT(tenant_id,system_id,control_id) DO NOTHING",
                    (tenant_id, system_id, control_id, now),
                )

    def control_statuses(self, tenant_id: str, system_id: str) -> Dict[str, str]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT control_id,status FROM system_control_status WHERE tenant_id=? AND system_id=?",
                (tenant_id, system_id),
            ).fetchall()
        return {row["control_id"]: row["status"] for row in rows}

    def evidence_for_system(self, tenant_id: str, system_id: str) -> List[Dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT a.id,a.tenant_id,a.system_id,a.original_filename,a.content_type,a.size_bytes,a.sha256,a.object_key,a.uploaded_by,a.review_status,a.scan_status,a.uploaded_at,l.control_id "
                "FROM evidence_artifacts a LEFT JOIN system_control_evidence l "
                "ON l.tenant_id=a.tenant_id AND l.system_id=a.system_id AND l.evidence_id=a.id "
                "WHERE a.tenant_id=? AND a.system_id=? ORDER BY a.uploaded_at DESC",
                (tenant_id, system_id),
            ).fetchall()
        return self._group_evidence_rows(rows)

    def evidence_for_tenant(self, tenant_id: str) -> List[Dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT a.id,a.tenant_id,a.system_id,a.original_filename,a.content_type,a.size_bytes,a.sha256,a.object_key,a.uploaded_by,a.review_status,a.scan_status,a.uploaded_at,l.control_id "
                "FROM evidence_artifacts a LEFT JOIN system_control_evidence l "
                "ON l.tenant_id=a.tenant_id AND l.system_id=a.system_id AND l.evidence_id=a.id "
                "WHERE a.tenant_id=? ORDER BY a.uploaded_at DESC",
                (tenant_id,),
            ).fetchall()
        return self._group_evidence_rows(rows)

    @staticmethod
    def _group_evidence_rows(rows: Any) -> List[Dict[str, Any]]:
        grouped: Dict[str, Dict[str, Any]] = {}
        for row in rows:
            item = dict(row)
            evidence_id = item.pop("id")
            control_id = item.pop("control_id")
            if evidence_id not in grouped:
                grouped[evidence_id] = {"id": evidence_id, **item, "control_ids": []}
            if control_id and control_id not in grouped[evidence_id]["control_ids"]:
                grouped[evidence_id]["control_ids"].append(control_id)
        return list(grouped.values())

    def evidence_artifact_for_tenant(self, tenant_id: str, evidence_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT a.id,a.tenant_id,a.system_id,a.original_filename,a.content_type,a.size_bytes,a.sha256,a.object_key,a.uploaded_by,a.review_status,a.scan_status,a.uploaded_at,l.control_id "
                "FROM evidence_artifacts a LEFT JOIN system_control_evidence l "
                "ON l.tenant_id=a.tenant_id AND l.system_id=a.system_id AND l.evidence_id=a.id "
                "WHERE a.tenant_id=? AND a.id=? ORDER BY l.control_id",
                (tenant_id, evidence_id),
            ).fetchall()
        items = self._group_evidence_rows(rows)
        return items[0] if items else None

    def save_evidence_artifact(self, *, evidence_id: str, tenant_id: str, system_id: str,
                               control_id: str, original_filename: str, content_type: str,
                               size_bytes: int, sha256: str, object_key: str, uploaded_by: str,
                               scan_status: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as db:
            self._begin_immediate(db, f"evidence:{tenant_id}:{system_id}")
            db.execute(
                "INSERT INTO system_control_status(tenant_id,system_id,control_id,status,updated_at) VALUES(?,?,?,'MISSING',?) ON CONFLICT(tenant_id,system_id,control_id) DO NOTHING",
                (tenant_id, system_id, control_id, now),
            )
            db.execute(
                "INSERT INTO evidence_artifacts(id,tenant_id,system_id,original_filename,content_type,size_bytes,sha256,object_key,uploaded_by,review_status,scan_status,uploaded_at) VALUES(?,?,?,?,?,?,?,?,?,'PENDING_REVIEW',?,?)",
                (evidence_id, tenant_id, system_id, original_filename, content_type, size_bytes, sha256, object_key, uploaded_by, scan_status, now),
            )
            db.execute(
                "INSERT INTO system_control_evidence(tenant_id,system_id,control_id,evidence_id,created_at) VALUES(?,?,?,?,?)",
                (tenant_id, system_id, control_id, evidence_id, now),
            )
            db.execute(
                "UPDATE system_control_status SET status='IN_REVIEW',updated_at=? WHERE tenant_id=? AND system_id=? AND control_id=?",
                (now, tenant_id, system_id, control_id),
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
            guard_keys = db.execute("SELECT id,system_id,key_prefix,created_by,created_at,revoked_at FROM guard_api_keys WHERE tenant_id=? ORDER BY created_at", (tenant_id,)).fetchall()
            guard_events = db.execute("SELECT id,system_id,key_id,decision,risk_level,findings_json,prompt_hmac_sha256,response_hmac_sha256,latency_ms,created_at FROM guard_events WHERE tenant_id=? ORDER BY created_at", (tenant_id,)).fetchall()
        evidence = self.evidence_for_tenant(tenant_id)
        for item in evidence:
            item.pop("object_key", None)
            item.pop("tenant_id", None)
        return {
            "exported_at": datetime.now(timezone.utc).isoformat(),
            "workspace": dict(tenant),
            "users": [{**dict(row), "is_verified": bool(row["is_verified"])} for row in users],
            "models": [json.loads(row["record_json"]) for row in models],
            "assessments": [json.loads(row["result_json"]) for row in assessments],
            "reports": [json.loads(row["report_json"]) for row in reports],
            "evidence_artifacts": evidence,
            "guard_api_keys": [dict(row) for row in guard_keys],
            "guardrail_events": [{**{key: value for key, value in dict(row).items() if key != "findings_json"},
                                  "findings": json.loads(row["findings_json"])} for row in guard_events],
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
            db.execute(
                "DELETE FROM login_attempts WHERE first_attempt<? AND blocked_until<=?",
                (now - window, now),
            )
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
            db.execute("DELETE FROM auth_sessions WHERE tenant_id=? AND expires_at<=?", (tenant_id, time.time()))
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
            db.execute("DELETE FROM auth_tokens WHERE tenant_id=? AND expires_at<=?", (tenant_id, time.time()))
            db.execute(
                "INSERT INTO auth_tokens(token_hash,user_id,tenant_id,purpose,expires_at,created_at) VALUES(?,?,?,?,?,?)",
                (token_hash, user_id, tenant_id, purpose, expires_at, datetime.now(timezone.utc).isoformat()),
            )

    def consume_auth_token(self, token_hash: str, purpose: str, now: float) -> Optional[Tuple[str, str]]:
        with self._connect() as db:
            self._begin_immediate(db, f"token:{token_hash}")
            db.execute("DELETE FROM auth_tokens WHERE expires_at<=?", (now,))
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

    def set_mfa_pending_secret(self, tenant_id: str, user_id: str, ciphertext: str) -> bool:
        with self._connect() as db:
            result = db.execute(
                "UPDATE users SET mfa_secret_ciphertext=? WHERE id=? AND tenant_id=? AND is_active=1 AND mfa_enabled=0",
                (ciphertext, user_id, tenant_id),
            )
            return result.rowcount == 1

    def activate_mfa(self, tenant_id: str, user_id: str, ciphertext: str, step: int,
                     recovery_hashes: List[str]) -> bool:
        if step < 0 or len(recovery_hashes) != 10 or len(set(recovery_hashes)) != 10:
            return False
        with self._connect() as db:
            self._begin_immediate(db, f"mfa-enable:{tenant_id}:{user_id}")
            result = db.execute(
                "UPDATE users SET mfa_enabled=1,mfa_last_step=? WHERE id=? AND tenant_id=? "
                "AND is_active=1 AND mfa_enabled=0 AND mfa_secret_ciphertext=?",
                (step, user_id, tenant_id, ciphertext),
            )
            if result.rowcount != 1:
                return False
            now = datetime.now(timezone.utc).isoformat()
            db.executemany(
                "INSERT INTO mfa_recovery_codes(tenant_id,user_id,code_hash,created_at) VALUES(?,?,?,?)",
                [(tenant_id, user_id, value, now) for value in recovery_hashes],
            )
            return True

    def consume_mfa_step(self, tenant_id: str, user_id: str, step: int) -> bool:
        if step < 0:
            return False
        with self._connect() as db:
            result = db.execute(
                "UPDATE users SET mfa_last_step=? WHERE id=? AND tenant_id=? AND is_active=1 "
                "AND mfa_enabled=1 AND mfa_last_step<?",
                (step, user_id, tenant_id, step),
            )
            return result.rowcount == 1

    def consume_mfa_recovery_code(self, tenant_id: str, user_id: str, code_hash: str) -> bool:
        with self._connect() as db:
            self._begin_immediate(db, f"mfa-recovery:{tenant_id}:{user_id}:{code_hash}")
            result = db.execute(
                "UPDATE mfa_recovery_codes SET used_at=? WHERE tenant_id=? AND user_id=? AND code_hash=? AND used_at IS NULL",
                (datetime.now(timezone.utc).isoformat(), tenant_id, user_id, code_hash),
            )
            return result.rowcount == 1

    def list_members(self, tenant_id: str) -> List[Dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT id,email,full_name,role,is_verified,is_active,created_at FROM users WHERE tenant_id=? ORDER BY created_at,id",
                (tenant_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def update_member_access(self, tenant_id: str, user_id: str, *, role: Optional[str] = None,
                             is_active: Optional[bool] = None) -> bool:
        if role is None and is_active is None:
            return False
        with self._connect() as db:
            self._begin_immediate(db, f"member-access:{tenant_id}")
            member = db.execute("SELECT role,is_active FROM users WHERE id=? AND tenant_id=?", (user_id, tenant_id)).fetchone()
            if not member or member["role"] == "owner":
                return False
            final_role = role if role is not None else member["role"]
            final_active = int(is_active if is_active is not None else member["is_active"])
            if member["role"] == "admin" and (final_role != "admin" or not final_active):
                other_admin = db.execute(
                    "SELECT count(*) AS n FROM users WHERE tenant_id=? AND role IN ('owner','admin') AND is_active=1 AND id<>?",
                    (tenant_id, user_id),
                ).fetchone()["n"]
                if other_admin < 1:
                    return False
            result = db.execute("UPDATE users SET role=?,is_active=? WHERE id=? AND tenant_id=?",
                                (final_role, final_active, user_id, tenant_id))
            if not final_active:
                db.execute("DELETE FROM auth_sessions WHERE user_id=? AND tenant_id=?", (user_id, tenant_id))
                db.execute("DELETE FROM auth_tokens WHERE user_id=? AND tenant_id=?", (user_id, tenant_id))
                db.execute("UPDATE auditor_scopes SET revoked_at=? WHERE user_id=? AND tenant_id=? AND revoked_at IS NULL",
                           (datetime.now(timezone.utc).isoformat(), user_id, tenant_id))
            return result.rowcount == 1

    def create_invite(self, *, invite_id: str, tenant_id: str, email: str, role: str,
                      system_scope: List[str], token_hash: str, invited_by: str,
                      expires_at: float) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as db:
            self._begin_immediate(db, f"invite:{tenant_id}:{email.casefold()}")
            db.execute(
                "UPDATE organization_invites SET revoked_at=? WHERE tenant_id=? AND lower(email)=lower(?) AND accepted_at IS NULL AND revoked_at IS NULL",
                (now, tenant_id, email),
            )
            db.execute(
                "INSERT INTO organization_invites(id,tenant_id,email,role,system_scope_json,token_hash,invited_by,expires_at,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (invite_id, tenant_id, email.casefold(), role, self._dump(system_scope), token_hash, invited_by, expires_at, now),
            )
            db.execute("DELETE FROM auth_tokens WHERE tenant_id=? AND expires_at<=?", (tenant_id, time.time()))
            db.execute(
                "INSERT INTO auth_tokens(token_hash,user_id,tenant_id,purpose,expires_at,created_at) VALUES(?,?,?,?,?,?)",
                (token_hash, invited_by, tenant_id, "org_invite", expires_at, now),
            )

    def invite_for_tenant(self, tenant_id: str, token_hash: str) -> Optional[Dict[str, Any]]:
        with self._connect() as db:
            row = db.execute(
                "SELECT * FROM organization_invites WHERE tenant_id=? AND token_hash=? AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at>?",
                (tenant_id, token_hash, time.time()),
            ).fetchone()
        if not row:
            return None
        result = dict(row)
        result["system_scope"] = json.loads(result.pop("system_scope_json"))
        return result

    def accept_invite(self, *, tenant_id: str, invite_id: str, token_hash: str,
                      user_id: str, full_name: str, password_hash: str) -> Optional[Tuple[User, Tenant]]:
        with self._connect() as db:
            self._begin_immediate(db, f"accept-invite:{token_hash}")
            invite = db.execute(
                "SELECT * FROM organization_invites WHERE id=? AND tenant_id=? AND token_hash=? AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at>?",
                (invite_id, tenant_id, token_hash, time.time()),
            ).fetchone()
            if not invite:
                return None
            try:
                db.execute(
                    "INSERT INTO users(id,email,full_name,password_hash,role,tenant_id,created_at,is_verified,is_active) VALUES(?,?,?,?,?,?,?,?,1)",
                    (user_id, invite["email"], full_name, password_hash, invite["role"], tenant_id,
                     datetime.now(timezone.utc).isoformat(), 1),
                )
            except sqlite3.IntegrityError:
                return None
            now = datetime.now(timezone.utc).isoformat()
            if invite["role"] == "auditor_readonly":
                for system_id in json.loads(invite["system_scope_json"]):
                    db.execute(
                        "INSERT INTO auditor_scopes(tenant_id,user_id,system_id,expires_at,created_by,created_at) VALUES(?,?,?,?,?,?)",
                        (tenant_id, user_id, system_id, invite["expires_at"], invite["invited_by"], now),
                    )
            db.execute("UPDATE organization_invites SET accepted_at=? WHERE id=? AND tenant_id=?", (now, invite_id, tenant_id))
            row = db.execute(
                "SELECT u.*,t.name AS tenant_name,t.slug,t.plan_tier,t.subscription_status,t.stripe_customer_id,t.stripe_subscription_id,t.trial_ends_at,t.created_at AS tenant_created_at "
                "FROM users u JOIN tenants t ON t.id=u.tenant_id WHERE u.id=? AND u.tenant_id=?",
                (user_id, tenant_id),
            ).fetchone()
        return self._user_tenant(row) if row else None

    def list_invites(self, tenant_id: str) -> List[Dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute(
                "SELECT id,email,role,system_scope_json,expires_at,accepted_at,revoked_at,created_at FROM organization_invites WHERE tenant_id=? ORDER BY created_at DESC LIMIT 100",
                (tenant_id,),
            ).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["system_scope"] = json.loads(item.pop("system_scope_json"))
            result.append(item)
        return result

    def revoke_invite(self, tenant_id: str, invite_id: str) -> Optional[str]:
        with self._connect() as db:
            self._begin_immediate(db, f"revoke-invite:{tenant_id}:{invite_id}")
            row = db.execute("SELECT token_hash FROM organization_invites WHERE id=? AND tenant_id=? AND accepted_at IS NULL AND revoked_at IS NULL",
                             (invite_id, tenant_id)).fetchone()
            if not row:
                return None
            db.execute("UPDATE organization_invites SET revoked_at=? WHERE id=? AND tenant_id=?",
                       (datetime.now(timezone.utc).isoformat(), invite_id, tenant_id))
            db.execute("DELETE FROM auth_tokens WHERE tenant_id=? AND token_hash=?", (tenant_id, row["token_hash"]))
            return row["token_hash"]

    def record_evidence_review(self, *, review_id: str, tenant_id: str, system_id: str,
                               evidence_id: str, reviewer_id: str, decision: str,
                               reason: str, expected_sha256: str) -> Optional[Dict[str, Any]]:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as db:
            self._begin_immediate(db, f"evidence-review:{tenant_id}:{evidence_id}")
            evidence = db.execute(
                "SELECT sha256,uploaded_by FROM evidence_artifacts WHERE tenant_id=? AND system_id=? AND id=?",
                (tenant_id, system_id, evidence_id),
            ).fetchone()
            if not evidence or evidence["sha256"] != expected_sha256:
                return None
            db.execute(
                "INSERT INTO evidence_reviews(id,tenant_id,system_id,evidence_id,reviewer_id,decision,reason,evidence_sha256,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                (review_id, tenant_id, system_id, evidence_id, reviewer_id, decision, reason, evidence["sha256"], now),
            )
            db.execute("UPDATE evidence_artifacts SET review_status=? WHERE tenant_id=? AND system_id=? AND id=?",
                       (decision, tenant_id, system_id, evidence_id))
            return {"id": review_id, "sha256": evidence["sha256"], "uploaded_by": evidence["uploaded_by"], "created_at": now}

    def evidence_reviews_for_system(self, tenant_id: str, system_id: str) -> List[Dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute("SELECT * FROM evidence_reviews WHERE tenant_id=? AND system_id=? ORDER BY created_at DESC",
                              (tenant_id, system_id)).fetchall()
        return [dict(row) for row in rows]

    def auditor_scope_ids(self, tenant_id: str, user_id: str, now: float) -> List[str]:
        with self._connect() as db:
            rows = db.execute("SELECT system_id FROM auditor_scopes WHERE tenant_id=? AND user_id=? AND revoked_at IS NULL AND expires_at>? ORDER BY system_id",
                              (tenant_id, user_id, now)).fetchall()
        return [row["system_id"] for row in rows]

    def auditor_scope_active(self, tenant_id: str, user_id: str, system_id: str, now: float) -> bool:
        with self._connect() as db:
            row = db.execute("SELECT 1 FROM auditor_scopes WHERE tenant_id=? AND user_id=? AND system_id=? AND revoked_at IS NULL AND expires_at>?",
                              (tenant_id, user_id, system_id, now)).fetchone()
        return row is not None

    def add_auditor_review(self, *, review_id: str, tenant_id: str, system_id: str,
                           evidence_id: Optional[str], reviewer_id: str,
                           decision: str, comment: str) -> Dict[str, Any]:
        now = datetime.now(timezone.utc).isoformat()
        with self._connect() as db:
            db.execute("INSERT INTO auditor_reviews(id,tenant_id,system_id,evidence_id,reviewer_id,decision,comment,created_at) VALUES(?,?,?,?,?,?,?,?)",
                       (review_id, tenant_id, system_id, evidence_id, reviewer_id, decision, comment, now))
        return {"id": review_id, "system_id": system_id, "evidence_id": evidence_id,
                "reviewer_id": reviewer_id, "decision": decision, "comment": comment, "created_at": now}

    def auditor_reviews_for_system(self, tenant_id: str, system_id: str) -> List[Dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute("SELECT id,evidence_id,reviewer_id,decision,comment,created_at FROM auditor_reviews WHERE tenant_id=? AND system_id=? ORDER BY created_at",
                              (tenant_id, system_id)).fetchall()
        return [dict(row) for row in rows]

    def create_github_connection(self, *, connection_id: str, tenant_id: str, system_id: str,
                                 repo_owner: str, repo_name: str, installation_id: int,
                                 created_by: str, interval_seconds: int = 604800) -> Dict[str, Any]:
        now = time.time()
        created_at = datetime.now(timezone.utc).isoformat()
        with self._connect() as db:
            db.execute("INSERT INTO github_connections(id,tenant_id,system_id,repo_owner,repo_name,installation_id,created_by,interval_seconds,next_scan_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                       (connection_id, tenant_id, system_id, repo_owner, repo_name, installation_id,
                        created_by, interval_seconds, now, created_at))
        return {"id": connection_id, "system_id": system_id, "repo_owner": repo_owner,
                "repo_name": repo_name, "installation_id": installation_id,
                "interval_seconds": interval_seconds, "next_scan_at": now, "created_at": created_at}

    def github_connection(self, tenant_id: str, connection_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as db:
            row = db.execute("SELECT * FROM github_connections WHERE tenant_id=? AND id=? AND revoked_at IS NULL", (tenant_id, connection_id)).fetchone()
        return dict(row) if row else None

    def github_connections_for_tenant(self, tenant_id: str) -> List[Dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute("SELECT id,system_id,repo_owner,repo_name,installation_id,interval_seconds,next_scan_at,created_at FROM github_connections WHERE tenant_id=? AND revoked_at IS NULL ORDER BY created_at DESC",
                              (tenant_id,)).fetchall()
        return [dict(row) for row in rows]

    def revoke_github_connection(self, tenant_id: str, connection_id: str) -> bool:
        with self._connect() as db:
            result = db.execute("UPDATE github_connections SET revoked_at=? WHERE tenant_id=? AND id=? AND revoked_at IS NULL",
                                (datetime.now(timezone.utc).isoformat(), tenant_id, connection_id))
            return result.rowcount == 1

    def claim_github_scan(self, tenant_id: str, connection_id: str) -> bool:
        now = time.time()
        with self._connect() as db:
            self._begin_immediate(db, f"github-scan:{tenant_id}:{connection_id}")
            result = db.execute(
                "UPDATE github_connections SET next_scan_at=? WHERE tenant_id=? AND id=? "
                "AND revoked_at IS NULL AND next_scan_at<=?",
                (now + 300, tenant_id, connection_id, now),
            )
            return result.rowcount == 1

    def save_collector_run(self, *, run_id: str, tenant_id: str, connection_id: str,
                           status: str, snapshot_json: str, snapshot_sha256: str) -> None:
        with self._connect() as db:
            self._begin_immediate(db, f"collector:{tenant_id}:{connection_id}")
            connection = db.execute("SELECT interval_seconds FROM github_connections WHERE tenant_id=? AND id=?",
                                     (tenant_id, connection_id)).fetchone()
            if not connection:
                raise ValueError("Collector connection not found")
            db.execute("INSERT INTO collector_runs(id,tenant_id,connection_id,status,snapshot_json,snapshot_sha256,created_at) VALUES(?,?,?,?,?,?,?)",
                       (run_id, tenant_id, connection_id, status, snapshot_json, snapshot_sha256,
                        datetime.now(timezone.utc).isoformat()))
            delay = connection["interval_seconds"] if status == "SUCCEEDED" else 300
            db.execute("UPDATE github_connections SET next_scan_at=? WHERE tenant_id=? AND id=?",
                       (time.time() + delay, tenant_id, connection_id))

    def collector_runs_for_connection(self, tenant_id: str, connection_id: str) -> List[Dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute("SELECT id,status,snapshot_json,snapshot_sha256,created_at FROM collector_runs WHERE tenant_id=? AND connection_id=? ORDER BY created_at DESC LIMIT 20",
                              (tenant_id, connection_id)).fetchall()
        result = []
        for row in rows:
            item = dict(row)
            item["snapshot"] = json.loads(item.pop("snapshot_json"))
            result.append(item)
        return result

    def create_guard_api_key(self, *, key_id: str, tenant_id: str, system_id: str, key_hash: str,
                             key_prefix: str, created_by: str) -> Dict[str, Any]:
        created_at = datetime.now(timezone.utc).isoformat()
        with self._connect() as db:
            db.execute("INSERT INTO guard_api_keys(id,tenant_id,system_id,key_hash,key_prefix,created_by,created_at) VALUES(?,?,?,?,?,?,?)",
                       (key_id, tenant_id, system_id, key_hash, key_prefix, created_by, created_at))
        return {"id": key_id, "system_id": system_id, "key_prefix": key_prefix,
                "created_by": created_by, "created_at": created_at, "revoked_at": None}

    def list_guard_api_keys(self, tenant_id: str, system_id: str) -> List[Dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute("SELECT id,system_id,key_prefix,created_by,created_at,revoked_at FROM guard_api_keys "
                              "WHERE tenant_id=? AND system_id=? ORDER BY created_at DESC",
                              (tenant_id, system_id)).fetchall()
        return [dict(row) for row in rows]

    def guard_api_key_by_hash(self, key_hash: str) -> Optional[Dict[str, Any]]:
        with self._connect() as db:
            row = db.execute("SELECT id AS key_id,tenant_id,system_id FROM guard_api_keys "
                              "WHERE key_hash=? AND revoked_at IS NULL", (key_hash,)).fetchone()
        return dict(row) if row else None

    def revoke_guard_api_key(self, tenant_id: str, key_id: str) -> bool:
        with self._connect() as db:
            result = db.execute("UPDATE guard_api_keys SET revoked_at=? WHERE tenant_id=? AND id=? AND revoked_at IS NULL",
                                (datetime.now(timezone.utc).isoformat(), tenant_id, key_id))
        return result.rowcount == 1

    def save_guard_event(self, *, event_id: str, tenant_id: str, system_id: str, key_id: str,
                         decision: str, risk_level: str, findings: Dict[str, Any],
                         prompt_hmac_sha256: str, response_hmac_sha256: str, latency_ms: int) -> Dict[str, Any]:
        created_at = datetime.now(timezone.utc).isoformat()
        with self._connect() as db:
            # Keep the runtime API role read-only on key records. The INSERT's
            # RLS policy independently rechecks that this exact scoped key is
            # still active before accepting the event.
            active_key_query = "SELECT id FROM guard_api_keys WHERE tenant_id=? AND system_id=? AND id=? AND revoked_at IS NULL"
            active_key = db.execute(active_key_query, (tenant_id, system_id, key_id)).fetchone()
            if not active_key:
                raise PermissionError("The guard API key is no longer active for this system")
            db.execute("INSERT INTO guard_events(id,tenant_id,system_id,key_id,decision,risk_level,findings_json,"
                       "prompt_hmac_sha256,response_hmac_sha256,latency_ms,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                       (event_id, tenant_id, system_id, key_id, decision, risk_level, self._dump(findings),
                        prompt_hmac_sha256, response_hmac_sha256, latency_ms, created_at))
        return {"id": event_id, "decision": decision, "risk_level": risk_level,
                "findings": findings, "latency_ms": latency_ms, "created_at": created_at}

    def guard_events_for_system(self, tenant_id: str, system_id: str, limit: int = 100) -> List[Dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute("SELECT id,key_id,decision,risk_level,findings_json,prompt_hmac_sha256,response_hmac_sha256,latency_ms,created_at "
                              "FROM guard_events WHERE tenant_id=? AND system_id=? ORDER BY created_at DESC LIMIT ?",
                              (tenant_id, system_id, max(1, min(limit, 500)))).fetchall()
        return [{**dict(row), "findings": json.loads(row["findings_json"])} for row in rows]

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
