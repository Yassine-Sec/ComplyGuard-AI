import os
import hashlib
import sqlite3
import sys
import unittest
import uuid
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "backend"))
TEST_DATABASE_URL = os.environ.get("COMPLYGUARD_TEST_DATABASE_URL", "")
TEST_ADMIN_URL = os.environ.get("COMPLYGUARD_TEST_ADMIN_URL", "")
TEST_BACKUP_URL = os.environ.get("COMPLYGUARD_TEST_BACKUP_URL", "")


class SQLiteMigrationCompatibilityTests(unittest.TestCase):
    def test_legacy_auth_rows_derive_tenant_without_mutating_source(self):
        import tempfile
        from app.db.migrate_sqlite_to_postgres import _rows_as_dicts
        from app.db.store import SQLiteStore
        from app.domain.models import PlanTier, Tenant, User, UserRole

        with tempfile.TemporaryDirectory() as directory:
            source_path = str(Path(directory) / "legacy.sqlite3")
            store = SQLiteStore(source_path)
            tenant = Tenant(id="legacy-tenant", name="Legacy", slug="legacy", plan_tier=PlanTier.STARTER)
            user = User(id="legacy-user", email="legacy@example.test", full_name="Legacy", password_hash="hash", role=UserRole.OWNER, tenant_id=tenant.id)
            store.create_workspace(tenant, user)
            store.add_session("legacy-session", user.id, tenant.id, time.time() + 60)
            store.add_auth_token("legacy-token", user.id, tenant.id, "verify_email", time.time() + 60)
            legacy = sqlite3.connect(source_path)
            try:
                legacy.execute("DROP INDEX IF EXISTS idx_auth_tokens_tenant_expiry")
                legacy.execute("DROP INDEX IF EXISTS idx_auth_sessions_tenant_expiry")
                legacy.execute("ALTER TABLE auth_tokens DROP COLUMN tenant_id")
                legacy.execute("ALTER TABLE auth_sessions DROP COLUMN tenant_id")
            finally:
                legacy.close()
            readonly = sqlite3.connect(f"file:{Path(source_path).as_posix()}?mode=ro", uri=True)
            try:
                readonly.row_factory = sqlite3.Row
                tokens = list(_rows_as_dicts(readonly, "auth_tokens"))
                sessions = list(_rows_as_dicts(readonly, "auth_sessions"))
                self.assertEqual(tokens[0]["tenant_id"], tenant.id)
                self.assertEqual(sessions[0]["tenant_id"], tenant.id)
                self.assertNotIn("tenant_id", {row["name"] for row in readonly.execute("PRAGMA table_info(auth_tokens)")})
            finally:
                readonly.close()


@unittest.skipUnless(TEST_DATABASE_URL, "Set COMPLYGUARD_TEST_DATABASE_URL to a disposable PostgreSQL test database")
class PostgresRLSTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import sys
        sys.path.insert(0, str(ROOT / "backend"))
        from app.db.postgres_store import PostgresStore
        cls.store = PostgresStore(TEST_DATABASE_URL, min_pool_size=1, max_pool_size=1)
        cls.store._verify_runtime_role()

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "store"):
            cls.store.close()

    def setUp(self):
        from app.domain.models import AIModelRecord, PlanTier, Tenant, User, UserRole
        suffix = uuid.uuid4().hex
        self.tenant_a = Tenant(id=f"pg-a-{suffix}", name="PG Tenant A", slug=f"pg-a-{suffix}", plan_tier=PlanTier.STARTER, subscription_status="active")
        self.tenant_b = Tenant(id=f"pg-b-{suffix}", name="PG Tenant B", slug=f"pg-b-{suffix}", plan_tier=PlanTier.STARTER, subscription_status="active")
        self.user_a = User(email=f"a-{suffix}@example.test", full_name="A", password_hash="test", role=UserRole.OWNER, tenant_id=self.tenant_a.id, is_verified=True)
        user_b = User(email=f"b-{suffix}@example.test", full_name="B", password_hash="test", role=UserRole.OWNER, tenant_id=self.tenant_b.id, is_verified=True)
        self.store.create_workspace(self.tenant_a, self.user_a)
        self.store.create_workspace(self.tenant_b, user_b)
        self.model_a = AIModelRecord(tenant_id=self.tenant_a.id, name="Private model A")
        # Migration 0005 enforces member role permissions inside RLS. Exercise
        # application writes as the same owner principal the API establishes.
        self.store.set_request_principal(self.user_a.id, UserRole.OWNER.value)
        self.store.save_model(self.model_a)

    def tearDown(self):
        self.store.clear_request_principal()

    def test_tenant_context_is_required_and_cannot_leak_through_pool(self):
        store = self.store
        # This test class deliberately has a one-connection pool to force reuse.
        with store._pool.connection() as connection:
            connection.execute("SELECT set_config('app.current_tenant_id', %s, true)", (self.tenant_a.id,))
        with store._pool.connection() as connection:
            context = connection.execute("SELECT current_setting('app.current_tenant_id', true) AS tenant_id").fetchone()["tenant_id"]
            self.assertIn(context, (None, ""))
        with store._connect() as db:
            self.assertIsNone(db.execute("SELECT id FROM ai_models WHERE id=?", (self.model_a.id,)).fetchone())
        self.assertIsNone(store.model_for_tenant(self.tenant_b.id, self.model_a.id))
        self.assertIsNotNone(store.model_for_tenant(self.tenant_a.id, self.model_a.id))
        with store._connect() as db:
            self.assertIsNone(db.execute("SELECT id FROM ai_models WHERE id=?", (self.model_a.id,)).fetchone())

    def test_concurrent_tenant_requests_do_not_cross_read(self):
        from app.db.postgres_store import PostgresStore

        store = PostgresStore(TEST_DATABASE_URL, min_pool_size=1, max_pool_size=4)
        try:
            def check(tenant_id):
                record = store.model_for_tenant(tenant_id, self.model_a.id)
                return record is not None

            requested = [self.tenant_a.id, self.tenant_b.id] * 30
            with ThreadPoolExecutor(max_workers=8) as executor:
                observed = list(executor.map(check, requested))
            self.assertEqual(observed, [True, False] * 30)
        finally:
            store.close()

    def test_cross_tenant_select_and_write_are_denied_by_database(self):
        store = self.store
        previous = getattr(store._tenant_context, "tenant_id", None)
        store._tenant_context.tenant_id = self.tenant_b.id
        try:
            with store._connect() as db:
                rows = db.execute("SELECT id FROM ai_models WHERE id=?", (self.model_a.id,)).fetchall()
                self.assertEqual(rows, [])
            with self.assertRaises(Exception):
                with store._connect() as db:
                    db.execute(
                        "INSERT INTO ai_models(id,tenant_id,record_json,created_at) VALUES(?,?,?,?)",
                        (f"cross-{uuid.uuid4().hex}", self.tenant_a.id, "{}", "2026-01-01T00:00:00+00:00"),
                    )
        finally:
            store._tenant_context.tenant_id = previous

    def test_evidence_and_control_status_tables_are_forced_through_tenant_rls(self):
        artifact_id = str(uuid.uuid4())
        self.store.save_evidence_artifact(
            evidence_id=artifact_id, tenant_id=self.tenant_a.id, system_id=self.model_a.id,
            control_id="CG-B01", original_filename="system.json", content_type="application/json",
            size_bytes=2, sha256="ab" * 32, object_key=f"evidence/{self.tenant_a.id}/{artifact_id}",
            uploaded_by=self.user_a.id, scan_status="CLEAN",
        )
        self.assertEqual(self.store.control_statuses(self.tenant_a.id, self.model_a.id)["CG-B01"], "IN_REVIEW")
        self.assertEqual(self.store.control_statuses(self.tenant_b.id, self.model_a.id), {})
        self.assertIsNone(self.store.evidence_artifact_for_tenant(self.tenant_b.id, artifact_id))
        self.assertEqual(len(self.store.evidence_for_system(self.tenant_a.id, self.model_a.id)), 1)
        with self.store._connect() as db:
            self.assertEqual(db.execute("SELECT id FROM evidence_artifacts").fetchall(), [])
            self.assertEqual(db.execute("SELECT control_id FROM system_control_status").fetchall(), [])

        previous = getattr(self.store._tenant_context, "tenant_id", None)
        self.store._tenant_context.tenant_id = self.tenant_b.id
        try:
            with self.assertRaises(Exception):
                with self.store._connect() as db:
                    db.execute(
                        "INSERT INTO system_control_status(tenant_id,system_id,control_id,status,updated_at) VALUES(?,?,?,'APPROVED',?)",
                        (self.tenant_a.id, self.model_a.id, "CG-B01", "2026-11-15T00:00:00+00:00"),
                    )
        finally:
            self.store._tenant_context.tenant_id = previous

    def test_runtime_role_does_not_bypass_rls_or_own_tables(self):
        self.store._verify_runtime_role()

    def test_guard_api_key_hash_is_private_and_events_stay_system_scoped(self):
        raw_key = "cg_live_" + uuid.uuid4().hex + uuid.uuid4().hex[:8]
        key_id = str(uuid.uuid4())
        self.store.set_request_principal(self.user_a.id, "owner")
        try:
            created = self.store.create_guard_api_key(
                key_id=key_id, tenant_id=self.tenant_a.id, system_id=self.model_a.id,
                key_hash=hashlib.sha256(raw_key.encode()).hexdigest(), key_prefix=raw_key[:16],
                created_by=self.user_a.id,
            )
            self.assertIsNotNone(created)
            self.assertIsNone(self.store.guard_api_key_by_hash("0" * 64))
            self.assertEqual(self.store.guard_api_key_by_hash(hashlib.sha256(raw_key.encode()).hexdigest())["tenant_id"], self.tenant_a.id)
            with self.store._connect() as db:
                with self.assertRaises(Exception):
                    db.execute("SELECT key_hash FROM guard_api_keys WHERE id=?", (key_id,))
        finally:
            self.store.clear_request_principal()

        self.store.set_request_principal("", "guard_api_key")
        self.store.set_guard_key_context(key_id)
        try:
            self.store.save_guard_event(
                event_id=str(uuid.uuid4()), tenant_id=self.tenant_a.id, system_id=self.model_a.id,
                key_id=key_id, decision="BLOCK", risk_level="CRITICAL",
                findings={"response_pii_types": ["EMAIL"]}, prompt_hmac_sha256="ab" * 32,
                response_hmac_sha256="cd" * 32, latency_ms=3,
            )
            with self.assertRaises(PermissionError):
                self.store.save_guard_event(
                    event_id=str(uuid.uuid4()), tenant_id=self.tenant_b.id, system_id=self.model_a.id,
                    key_id=key_id, decision="ALLOW", risk_level="LOW", findings={},
                    prompt_hmac_sha256="ef" * 32, response_hmac_sha256="12" * 32, latency_ms=3,
                )
        finally:
            self.store.clear_request_principal()

        self.store.set_request_principal(self.user_a.id, "owner")
        try:
            self.assertEqual(len(self.store.guard_events_for_system(self.tenant_a.id, self.model_a.id)), 1)
            self.assertEqual(self.store.guard_events_for_system(self.tenant_b.id, self.model_a.id), [])
            self.assertTrue(self.store.revoke_guard_api_key(self.tenant_a.id, key_id))
            self.assertIsNone(self.store.guard_api_key_by_hash(hashlib.sha256(raw_key.encode()).hexdigest()))
        finally:
            self.store.clear_request_principal()

    def test_pre_auth_lookup_and_one_use_token_use_narrow_database_functions(self):
        pair = self.store.user_by_email(self.user_a.email)
        self.assertIsNotNone(pair)
        self.assertEqual(pair[0].tenant_id, self.tenant_a.id)
        token_hash = uuid.uuid4().hex
        self.store.add_auth_token(token_hash, self.user_a.id, self.tenant_a.id, "verify_email", time.time() + 60)
        self.assertEqual(self.store.consume_auth_token(token_hash, "verify_email", time.time()), (self.user_a.id, self.tenant_a.id))
        self.assertIsNone(self.store.consume_auth_token(token_hash, "verify_email", time.time()))
        with self.store._connect() as db:
            grants = db.execute(
                "SELECT p.proname, p.proowner='complyguard_auth'::regrole AS helper_owned, "
                "bool_or(a.grantee='complyguard_app'::regrole AND a.privilege_type='EXECUTE') AS app_can_execute, "
                "bool_or(a.grantee=0 AND a.privilege_type='EXECUTE') AS public_can_execute "
                "FROM pg_proc p CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl,acldefault('f',p.proowner))) a "
                "WHERE p.proname IN ('complyguard_user_by_email','complyguard_tenant_by_customer','complyguard_consume_auth_token') "
                "GROUP BY p.proname,p.proowner"
            ).fetchall()
        self.assertEqual(len(grants), 3)
        self.assertTrue(all(row["helper_owned"] and row["app_can_execute"] and not row["public_can_execute"] for row in grants))


@unittest.skipUnless(TEST_DATABASE_URL and TEST_BACKUP_URL, "Set disposable PostgreSQL app and backup URLs")
class PostgresBackupRoleTests(unittest.TestCase):
    def test_backup_role_reads_cross_tenant_for_dump_but_cannot_write(self):
        import psycopg
        from psycopg import errors
        from psycopg.rows import dict_row

        tenant_ids = [f"backup-{uuid.uuid4().hex}" for _ in range(2)]
        for tenant_id in tenant_ids:
            with psycopg.connect(TEST_DATABASE_URL) as app:
                app.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tenant_id,))
                app.execute(
                    "INSERT INTO tenants(id,name,slug,plan_tier,subscription_status,created_at) VALUES(%s,%s,%s,%s,%s,%s)",
                    (tenant_id, "Backup fixture", tenant_id, "starter", "active", "2026-01-01T00:00:00+00:00"),
                )

        try:
            with psycopg.connect(TEST_BACKUP_URL, row_factory=dict_row) as backup:
                role = backup.execute(
                    "SELECT current_user AS name, rolsuper, rolbypassrls, rolcreatedb, rolcreaterole, rolinherit "
                    "FROM pg_roles WHERE rolname=current_user"
                ).fetchone()
                self.assertEqual(role["name"], "complyguard_backup")
                self.assertFalse(role["rolsuper"])
                self.assertTrue(role["rolbypassrls"])
                self.assertFalse(role["rolcreatedb"])
                self.assertFalse(role["rolcreaterole"])
                self.assertFalse(role["rolinherit"])
                self.assertEqual(
                    backup.execute(
                        "SELECT count(*) AS owned_tables FROM pg_tables WHERE schemaname='public' AND tableowner=current_user"
                    ).fetchone()["owned_tables"],
                    0,
                )
                self.assertEqual(
                    backup.execute(
                        "SELECT count(*) AS tenant_count FROM tenants WHERE id IN (%s,%s)",
                        tuple(tenant_ids),
                    ).fetchone()["tenant_count"],
                    2,
                )
                with self.assertRaises(errors.InsufficientPrivilege):
                    backup.execute(
                        "INSERT INTO tenants(id,name,slug,created_at) VALUES(%s,%s,%s,%s)",
                        (f"write-{tenant_ids[0]}", "Denied", f"write-{tenant_ids[0]}", "2026-01-01T00:00:00+00:00"),
                    )
                backup.rollback()
        finally:
            for tenant_id in tenant_ids:
                with psycopg.connect(TEST_DATABASE_URL) as app:
                    app.execute("SELECT set_config('app.current_tenant_id', %s, true)", (tenant_id,))
                    app.execute("DELETE FROM tenants WHERE id=%s", (tenant_id,))


@unittest.skipUnless(TEST_ADMIN_URL, "Set COMPLYGUARD_TEST_ADMIN_URL to create an isolated migration-test database")
class SQLiteToPostgresMigrationTests(unittest.TestCase):
    def test_copy_is_transactional_read_only_and_fingerprint_verified(self):
        import tempfile
        import psycopg
        from psycopg.conninfo import conninfo_to_dict, make_conninfo
        from psycopg import sql
        from app.db.migrate_postgres import apply_migrations
        from app.db.migrate_sqlite_to_postgres import migrate
        from app.db.store import SQLiteStore
        from app.services.evidence_storage import EvidenceStorage
        from app.domain.models import AIModelRecord, ComplianceReport, PlanTier, RiskTier, Tenant, User, UserRole

        database_name = f"cg_migration_{uuid.uuid4().hex[:14]}"
        admin_args = conninfo_to_dict(TEST_ADMIN_URL)
        with psycopg.connect(TEST_ADMIN_URL, autocommit=True) as admin:
            admin.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(database_name)))
        target_url = make_conninfo(**{**admin_args, "dbname": database_name})
        source_path = str(Path(tempfile.gettempdir()) / f"{database_name}.sqlite3")
        evidence_root = str(Path(tempfile.gettempdir()) / f"{database_name}-evidence")
        try:
            apply_migrations(target_url)
            source = SQLiteStore(source_path)
            tenant = Tenant(id=f"tenant-{uuid.uuid4().hex}", name="Migration fixture", slug=database_name, plan_tier=PlanTier.STARTER, subscription_status="active")
            user = User(id=f"user-{uuid.uuid4().hex}", email=f"{database_name}@example.test", full_name="Migration fixture", password_hash="test-hash", role=UserRole.OWNER, tenant_id=tenant.id, is_verified=True)
            source.create_workspace(tenant, user)
            model = AIModelRecord(id=f"model-{database_name}", tenant_id=tenant.id, name="Fixture model")
            source.save_model(model)
            source.ensure_control_status(tenant.id, model.id, ["CG-B01"])
            raw_evidence = b'{"migration":"verified"}'
            evidence_id = str(uuid.uuid4())
            evidence_digest = hashlib.sha256(raw_evidence).hexdigest()
            with patch.dict(os.environ, {"COMPLYGUARD_EVIDENCE_S3_BUCKET": "", "ENVIRONMENT": "development"}):
                evidence_storage = EvidenceStorage(evidence_root)
                evidence_key = evidence_storage.put(tenant.id, evidence_id, raw_evidence, evidence_digest)
            source.save_evidence_artifact(
                evidence_id=evidence_id, tenant_id=tenant.id, system_id=model.id, control_id="CG-B01",
                original_filename="system-record.json", content_type="application/json", size_bytes=len(raw_evidence),
                sha256=evidence_digest, object_key=evidence_key, uploaded_by=user.id, scan_status="CLEAN",
            )
            source.save_assessment(f"assessment-{database_name}", tenant.id, model.id, {"status": "review"})
            source.save_report(ComplianceReport(
                id=f"report-{database_name}", report_number=f"CG-{database_name}", tenant_id=tenant.id,
                assessment_id=f"assessment-{database_name}", model_name=model.name,
                risk_tier=RiskTier.MINIMAL_RISK, verification_hash="ab" * 32,
            ))
            source.record_audit_event(
                tenant_id=tenant.id, actor_id=user.id, actor_email=user.email, action="MIGRATION_FIXTURE",
                resource_type="AI_MODEL", resource_id=model.id, payload_changes={"name": model.name},
            )
            source.add_session(f"session-{database_name}", user.id, tenant.id, time.time() + 60)
            source.add_auth_token(f"token-{database_name}", user.id, tenant.id, "verify_email", time.time() + 60)
            source.create_lead(lead_id=f"lead-{database_name}", name="Lead", email="lead@example.test", company="Fixture", interest="test")
            source.mark_billing_event(f"event-{database_name}", "test")
            source.record_login_attempt(f"attempt-{database_name}", time.time())

            # Emulate an older SQLite file whose auth records predate explicit
            # tenant_id columns; the copy tool must derive scope without writes.
            with sqlite3.connect(source_path) as legacy:
                legacy.execute("DROP INDEX IF EXISTS idx_auth_tokens_tenant_expiry")
                legacy.execute("DROP INDEX IF EXISTS idx_auth_sessions_tenant_expiry")
                legacy.execute("ALTER TABLE auth_tokens DROP COLUMN tenant_id")
                legacy.execute("ALTER TABLE auth_sessions DROP COLUMN tenant_id")

            with patch.dict(os.environ, {"COMPLYGUARD_EVIDENCE_LOCAL_PATH": evidence_root, "COMPLYGUARD_EVIDENCE_S3_BUCKET": "", "ENVIRONMENT": "development"}):
                copied = migrate(source_path, target_url, evidence_source_root=evidence_root)
            self.assertEqual(copied["tenants"]["rows"], 1)
            self.assertEqual(copied["users"]["rows"], 1)
            self.assertEqual(copied["audit_logs"]["rows"], 1)
            self.assertEqual(copied["evidence_artifacts"]["rows"], 1)
            self.assertEqual(copied["system_control_status"]["rows"], 1)
            self.assertEqual(copied["system_control_evidence"]["rows"], 1)
            with sqlite3.connect(f"file:{Path(source_path).as_posix()}?mode=ro", uri=True) as original:
                self.assertEqual(original.execute("SELECT count(*) FROM tenants").fetchone()[0], 1)
            with self.assertRaisesRegex(RuntimeError, "is not empty"):
                migrate(source_path, target_url)
        finally:
            with psycopg.connect(TEST_ADMIN_URL, autocommit=True) as admin:
                admin.execute(sql.SQL("DROP DATABASE IF EXISTS {}").format(sql.Identifier(database_name)))
            Path(source_path).unlink(missing_ok=True)
            import shutil
            shutil.rmtree(evidence_root, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
