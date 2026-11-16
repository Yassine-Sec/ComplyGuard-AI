-- Run as a trusted PostgreSQL administrator after pg_restore --no-owner.
-- Roles are cluster-global and are deliberately not embedded in pg_dump files.
DO $roles$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'complyguard_app' AND NOT rolsuper AND NOT rolbypassrls) THEN
        RAISE EXCEPTION 'complyguard_app must exist and must not have SUPERUSER or BYPASSRLS';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'complyguard_auth' AND NOT rolsuper AND NOT rolbypassrls AND NOT rolcanlogin) THEN
        RAISE EXCEPTION 'complyguard_auth must exist as NOLOGIN, NOSUPERUSER, NOBYPASSRLS';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'complyguard_backup' AND rolcanlogin AND NOT rolsuper AND rolbypassrls AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolinherit) THEN
        RAISE EXCEPTION 'complyguard_backup must be a dedicated login role with BYPASSRLS and no admin flags';
    END IF;
    IF pg_has_role('complyguard_app', 'complyguard_auth', 'MEMBER') THEN
        RAISE EXCEPTION 'complyguard_app must not be a member of complyguard_auth';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tableowner = 'complyguard_backup') THEN
        RAISE EXCEPTION 'complyguard_backup must not own application tables';
    END IF;
END
$roles$;

GRANT USAGE ON SCHEMA public TO complyguard_app, complyguard_auth, complyguard_backup;
GRANT SELECT ON users, tenants, auth_tokens TO complyguard_auth;
GRANT DELETE ON auth_tokens TO complyguard_auth;
GRANT SELECT, INSERT, UPDATE, DELETE ON tenants, users, ai_models, assessments, reports,
    audit_logs, auth_tokens, auth_sessions TO complyguard_app;
GRANT SELECT ON compliance_frameworks, framework_controls TO complyguard_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON evidence_artifacts, system_control_status,
    system_control_evidence TO complyguard_app;
GRANT INSERT, SELECT, UPDATE, DELETE ON sales_leads, billing_events, login_attempts TO complyguard_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON schema_meta TO complyguard_app;
GRANT USAGE, SELECT ON SEQUENCE audit_logs_sequence_seq TO complyguard_app;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO complyguard_backup;
GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO complyguard_backup;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO complyguard_backup;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON SEQUENCES TO complyguard_backup;

-- Restore with --no-owner makes the trusted restore administrator the initial
-- function owner. Reassign only the narrow pre-authentication functions.
GRANT CREATE ON SCHEMA public TO complyguard_auth;
ALTER FUNCTION complyguard_user_by_email(TEXT) OWNER TO complyguard_auth;
ALTER FUNCTION complyguard_tenant_by_customer(TEXT) OWNER TO complyguard_auth;
ALTER FUNCTION complyguard_consume_auth_token(TEXT, TEXT, DOUBLE PRECISION) OWNER TO complyguard_auth;
REVOKE CREATE ON SCHEMA public FROM complyguard_auth;

REVOKE ALL ON FUNCTION complyguard_user_by_email(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION complyguard_tenant_by_customer(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION complyguard_consume_auth_token(TEXT, TEXT, DOUBLE PRECISION) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION complyguard_user_by_email(TEXT) TO complyguard_app;
GRANT EXECUTE ON FUNCTION complyguard_tenant_by_customer(TEXT) TO complyguard_app;
GRANT EXECUTE ON FUNCTION complyguard_consume_auth_token(TEXT, TEXT, DOUBLE PRECISION) TO complyguard_app;

DO $rls$
DECLARE target_table TEXT;
BEGIN
    FOREACH target_table IN ARRAY ARRAY['tenants', 'users', 'ai_models', 'assessments', 'reports', 'audit_logs', 'auth_tokens', 'auth_sessions', 'evidence_artifacts', 'system_control_status', 'system_control_evidence'] LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_class
            WHERE oid = format('public.%I', target_table)::regclass
              AND relrowsecurity AND relforcerowsecurity
        ) THEN
            RAISE EXCEPTION 'RLS is not enabled and forced for restored table %', target_table;
        END IF;
        IF NOT EXISTS (
            SELECT 1 FROM pg_policies
            WHERE schemaname = 'public' AND tablename = target_table AND policyname = 'cg_tenant_scope'
        ) THEN
            RAISE EXCEPTION 'Tenant isolation policy is missing for restored table %', target_table;
        END IF;
    END LOOP;
END
$rls$;
