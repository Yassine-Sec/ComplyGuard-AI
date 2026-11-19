-- Run as a trusted PostgreSQL administrator after pg_restore --no-owner --no-privileges.
-- Reapply the runtime grants exactly; a restore must not widen application access.
DO $workflow_role$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='complyguard_workflows') THEN
        CREATE ROLE complyguard_workflows NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS NOREPLICATION;
    END IF;
END
$workflow_role$;
ALTER ROLE complyguard_workflows NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS NOREPLICATION;
DO $roles$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='complyguard_app' AND NOT rolsuper AND NOT rolbypassrls AND NOT rolinherit) THEN
        RAISE EXCEPTION 'complyguard_app must be a non-admin, NOINHERIT, NOBYPASSRLS runtime role';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='complyguard_auth' AND NOT rolsuper AND NOT rolbypassrls AND NOT rolcanlogin) THEN
        RAISE EXCEPTION 'complyguard_auth must exist as a NOLOGIN, NOSUPERUSER, NOBYPASSRLS helper role';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='complyguard_workflows' AND NOT rolsuper AND NOT rolbypassrls AND NOT rolcanlogin) THEN
        RAISE EXCEPTION 'complyguard_workflows must exist as a NOLOGIN, NOSUPERUSER, NOBYPASSRLS helper role';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='complyguard_backup' AND rolcanlogin AND NOT rolsuper AND rolbypassrls AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolinherit) THEN
        RAISE EXCEPTION 'complyguard_backup must be a dedicated non-admin, NOINHERIT BYPASSRLS login';
    END IF;
    IF pg_has_role('complyguard_app','complyguard_auth','MEMBER') OR pg_has_role('complyguard_app','complyguard_workflows','MEMBER') THEN
        RAISE EXCEPTION 'complyguard_app must not be a member of helper roles';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_tables WHERE schemaname='public' AND tableowner IN ('complyguard_app','complyguard_backup','complyguard_auth','complyguard_workflows')) THEN
        RAISE EXCEPTION 'Application, backup, and helper roles must not own restored tables';
    END IF;
END
$roles$;

GRANT USAGE ON SCHEMA public TO complyguard_app,complyguard_auth,complyguard_workflows,complyguard_backup;

-- Remove table-wide privileges from the runtime role before restoring narrow grants.
REVOKE ALL ON users,evidence_artifacts,organization_invites,auditor_scopes,github_connections,
    evidence_reviews,auditor_reviews,collector_runs,mfa_recovery_codes,guard_api_keys,guard_events FROM complyguard_app;
GRANT SELECT,INSERT,UPDATE,DELETE ON tenants,users,ai_models,assessments,reports,audit_logs,auth_tokens,auth_sessions TO complyguard_app;
GRANT SELECT ON compliance_frameworks,framework_controls TO complyguard_app;
GRANT SELECT,INSERT,UPDATE,DELETE ON evidence_artifacts,system_control_status,system_control_evidence TO complyguard_app;
GRANT SELECT,INSERT ON organization_invites,auditor_scopes,github_connections TO complyguard_app;
GRANT UPDATE (accepted_at,revoked_at) ON organization_invites TO complyguard_app;
GRANT UPDATE (revoked_at,next_scan_at) ON github_connections TO complyguard_app;
GRANT SELECT,INSERT ON evidence_reviews,auditor_reviews,collector_runs TO complyguard_app;
GRANT INSERT,SELECT,UPDATE,DELETE ON sales_leads,billing_events,login_attempts,schema_meta TO complyguard_app;
GRANT USAGE,SELECT ON SEQUENCE audit_logs_sequence_seq TO complyguard_app;

REVOKE UPDATE,DELETE ON users FROM complyguard_app;
GRANT SELECT,UPDATE (is_active,password_hash,is_verified) ON users TO complyguard_app;
REVOKE UPDATE,DELETE ON evidence_artifacts FROM complyguard_app;
GRANT SELECT,INSERT ON evidence_artifacts TO complyguard_app;
REVOKE ALL ON mfa_recovery_codes FROM complyguard_app;
GRANT SELECT (id,tenant_id,system_id,key_prefix,created_by,created_at,revoked_at) ON guard_api_keys TO complyguard_app;
GRANT SELECT,INSERT ON guard_events TO complyguard_app;

-- Fixed security-definer helpers own only the narrowly-scoped writes they need.
GRANT SELECT ON users TO complyguard_workflows;
GRANT UPDATE (role,is_active,mfa_enabled,mfa_secret_ciphertext,mfa_last_step) ON users TO complyguard_workflows;
GRANT SELECT,DELETE ON auth_sessions,auth_tokens TO complyguard_workflows;
GRANT SELECT,UPDATE ON auditor_scopes TO complyguard_workflows;
GRANT SELECT,INSERT,UPDATE ON evidence_artifacts TO complyguard_workflows;
GRANT SELECT,INSERT ON evidence_reviews TO complyguard_workflows;
GRANT SELECT,UPDATE ON organization_invites TO complyguard_workflows;
GRANT SELECT,INSERT,UPDATE ON mfa_recovery_codes TO complyguard_workflows;
GRANT SELECT,INSERT,UPDATE ON guard_api_keys TO complyguard_workflows;
GRANT SELECT ON ai_models TO complyguard_workflows;
GRANT SELECT ON guard_api_keys TO complyguard_auth;
GRANT SELECT ON guard_events TO complyguard_backup;
GRANT SELECT ON guard_api_keys TO complyguard_backup;

GRANT SELECT ON users,tenants,auth_tokens TO complyguard_auth;
GRANT DELETE ON auth_tokens TO complyguard_auth;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO complyguard_backup;
GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO complyguard_backup;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO complyguard_backup;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON SEQUENCES TO complyguard_backup;

GRANT CREATE ON SCHEMA public TO complyguard_auth;
ALTER FUNCTION complyguard_user_by_email(TEXT) OWNER TO complyguard_auth;
ALTER FUNCTION complyguard_tenant_by_customer(TEXT) OWNER TO complyguard_auth;
ALTER FUNCTION complyguard_consume_auth_token(TEXT,TEXT,DOUBLE PRECISION) OWNER TO complyguard_auth;
REVOKE CREATE ON SCHEMA public FROM complyguard_auth;
REVOKE ALL ON FUNCTION complyguard_user_by_email(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION complyguard_tenant_by_customer(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION complyguard_consume_auth_token(TEXT,TEXT,DOUBLE PRECISION) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION complyguard_user_by_email(TEXT) TO complyguard_app;
GRANT EXECUTE ON FUNCTION complyguard_tenant_by_customer(TEXT) TO complyguard_app;
GRANT EXECUTE ON FUNCTION complyguard_consume_auth_token(TEXT,TEXT,DOUBLE PRECISION) TO complyguard_app;

ALTER FUNCTION complyguard_update_evidence_review_status(TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT) OWNER TO complyguard_workflows;
ALTER FUNCTION complyguard_update_member_access(TEXT,TEXT,TEXT,TEXT,BOOLEAN) OWNER TO complyguard_workflows;
ALTER FUNCTION complyguard_set_mfa_pending(TEXT,TEXT,TEXT) OWNER TO complyguard_workflows;
ALTER FUNCTION complyguard_activate_mfa(TEXT,TEXT,TEXT,BIGINT,TEXT[]) OWNER TO complyguard_workflows;
ALTER FUNCTION complyguard_consume_mfa_step(TEXT,TEXT,BIGINT) OWNER TO complyguard_workflows;
ALTER FUNCTION complyguard_consume_mfa_recovery(TEXT,TEXT,TEXT) OWNER TO complyguard_workflows;
ALTER FUNCTION complyguard_create_guard_key(TEXT,TEXT,TEXT,TEXT,TEXT) OWNER TO complyguard_workflows;
ALTER FUNCTION complyguard_list_guard_keys(TEXT,TEXT) OWNER TO complyguard_workflows;
ALTER FUNCTION complyguard_revoke_guard_key(TEXT,TEXT) OWNER TO complyguard_workflows;
ALTER FUNCTION complyguard_guard_key_by_hash(TEXT) OWNER TO complyguard_auth;
REVOKE ALL ON FUNCTION complyguard_update_evidence_review_status(TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION complyguard_update_member_access(TEXT,TEXT,TEXT,TEXT,BOOLEAN) FROM PUBLIC;
REVOKE ALL ON FUNCTION complyguard_set_mfa_pending(TEXT,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION complyguard_activate_mfa(TEXT,TEXT,TEXT,BIGINT,TEXT[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION complyguard_consume_mfa_step(TEXT,TEXT,BIGINT) FROM PUBLIC;
REVOKE ALL ON FUNCTION complyguard_consume_mfa_recovery(TEXT,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION complyguard_create_guard_key(TEXT,TEXT,TEXT,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION complyguard_list_guard_keys(TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION complyguard_revoke_guard_key(TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION complyguard_guard_key_by_hash(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION complyguard_update_evidence_review_status(TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT) TO complyguard_app;
GRANT EXECUTE ON FUNCTION complyguard_update_member_access(TEXT,TEXT,TEXT,TEXT,BOOLEAN) TO complyguard_app;
GRANT EXECUTE ON FUNCTION complyguard_set_mfa_pending(TEXT,TEXT,TEXT) TO complyguard_app;
GRANT EXECUTE ON FUNCTION complyguard_activate_mfa(TEXT,TEXT,TEXT,BIGINT,TEXT[]) TO complyguard_app;
GRANT EXECUTE ON FUNCTION complyguard_consume_mfa_step(TEXT,TEXT,BIGINT) TO complyguard_app;
GRANT EXECUTE ON FUNCTION complyguard_consume_mfa_recovery(TEXT,TEXT,TEXT) TO complyguard_app;
GRANT EXECUTE ON FUNCTION complyguard_create_guard_key(TEXT,TEXT,TEXT,TEXT,TEXT) TO complyguard_app;
GRANT EXECUTE ON FUNCTION complyguard_list_guard_keys(TEXT,TEXT) TO complyguard_app;
GRANT EXECUTE ON FUNCTION complyguard_revoke_guard_key(TEXT,TEXT) TO complyguard_app;
GRANT EXECUTE ON FUNCTION complyguard_guard_key_by_hash(TEXT) TO complyguard_app;

DO $rls$
DECLARE target_table TEXT;
BEGIN
    FOREACH target_table IN ARRAY ARRAY[
      'tenants','users','ai_models','assessments','reports','audit_logs','auth_tokens','auth_sessions',
      'evidence_artifacts','system_control_status','system_control_evidence','organization_invites',
      'evidence_reviews','auditor_scopes','auditor_reviews','github_connections','collector_runs','mfa_recovery_codes',
      'guard_api_keys','guard_events'
    ] LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_class WHERE oid=format('public.%I',target_table)::regclass
                       AND relrowsecurity AND relforcerowsecurity) THEN
            RAISE EXCEPTION 'RLS is not enabled and forced for restored table %',target_table;
        END IF;
        IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE schemaname='public' AND tablename=target_table
                       AND (coalesce(qual,'') || coalesce(with_check,'')) ILIKE '%complyguard_current_tenant%') THEN
            RAISE EXCEPTION 'A tenant-scoping policy is missing for restored table %',target_table;
        END IF;
    END LOOP;
END
$rls$;
