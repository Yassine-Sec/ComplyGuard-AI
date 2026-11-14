-- Fail closed when no transaction-scoped tenant identity is present.
CREATE OR REPLACE FUNCTION complyguard_current_tenant()
RETURNS TEXT
LANGUAGE SQL STABLE
SET search_path = pg_catalog, public
AS $$ SELECT NULLIF(current_setting('app.current_tenant_id', true), '') $$;

ALTER TABLE tenants ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenants FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS cg_tenant_scope ON tenants;
CREATE POLICY cg_tenant_scope ON tenants
    USING (id = complyguard_current_tenant())
    WITH CHECK (id = complyguard_current_tenant());

DO $rls$
DECLARE target_table TEXT;
BEGIN
    FOREACH target_table IN ARRAY ARRAY['users', 'ai_models', 'assessments', 'reports', 'audit_logs', 'auth_tokens', 'auth_sessions'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', target_table);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', target_table);
        EXECUTE format('DROP POLICY IF EXISTS cg_tenant_scope ON %I', target_table);
        EXECUTE format(
            'CREATE POLICY cg_tenant_scope ON %I USING (tenant_id = complyguard_current_tenant()) WITH CHECK (tenant_id = complyguard_current_tenant())',
            target_table
        );
    END LOOP;
END
$rls$;

-- A non-login helper role can read only through the three fixed auth functions.
-- Its broad table policies do not apply to the runtime role (which is never a member).
DO $role$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'complyguard_auth') THEN
        EXECUTE 'CREATE ROLE complyguard_auth NOLOGIN NOINHERIT NOBYPASSRLS';
    END IF;
END
$role$;
ALTER ROLE complyguard_auth NOLOGIN NOINHERIT NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO complyguard_auth;
GRANT SELECT ON users, tenants, auth_tokens TO complyguard_auth;
GRANT DELETE ON auth_tokens TO complyguard_auth;
DROP POLICY IF EXISTS cg_auth_function_access ON users;
CREATE POLICY cg_auth_function_access ON users TO complyguard_auth USING (true);
DROP POLICY IF EXISTS cg_auth_function_access ON tenants;
CREATE POLICY cg_auth_function_access ON tenants TO complyguard_auth USING (true);
DROP POLICY IF EXISTS cg_auth_function_access ON auth_tokens;
CREATE POLICY cg_auth_function_access ON auth_tokens TO complyguard_auth USING (true) WITH CHECK (true);

-- Narrow pre-authentication lookups; application SQL otherwise sees only the
-- tenant selected by its signed session. Both functions use fixed search paths.
CREATE OR REPLACE FUNCTION complyguard_user_by_email(p_email TEXT)
RETURNS TABLE (
    id TEXT, email TEXT, full_name TEXT, password_hash TEXT, role TEXT,
    tenant_id TEXT, created_at TEXT, is_verified BOOLEAN,
    tenant_name TEXT, slug TEXT, plan_tier TEXT, subscription_status TEXT,
    stripe_customer_id TEXT, stripe_subscription_id TEXT, trial_ends_at TEXT,
    tenant_created_at TEXT
)
LANGUAGE SQL STABLE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    SELECT u.id, u.email, u.full_name, u.password_hash, u.role, u.tenant_id,
           u.created_at, u.is_verified, t.name, t.slug, t.plan_tier,
           t.subscription_status, t.stripe_customer_id, t.stripe_subscription_id,
           t.trial_ends_at, t.created_at
    FROM public.users u JOIN public.tenants t ON t.id = u.tenant_id
    WHERE lower(u.email) = lower(p_email)
    LIMIT 1
$$;

CREATE OR REPLACE FUNCTION complyguard_tenant_by_customer(p_customer_id TEXT)
RETURNS SETOF public.tenants
LANGUAGE SQL STABLE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$ SELECT t.* FROM public.tenants t WHERE t.stripe_customer_id = p_customer_id LIMIT 1 $$;

CREATE OR REPLACE FUNCTION complyguard_consume_auth_token(p_hash TEXT, p_purpose TEXT, p_now DOUBLE PRECISION)
RETURNS TABLE (user_id TEXT, tenant_id TEXT)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
DECLARE consumed RECORD;
BEGIN
    DELETE FROM public.auth_tokens t WHERE t.token_hash = p_hash
    RETURNING t.user_id, t.tenant_id, t.purpose, t.expires_at INTO consumed;
    IF NOT FOUND OR consumed.purpose <> p_purpose OR consumed.expires_at < p_now THEN
        RETURN;
    END IF;
    RETURN QUERY SELECT consumed.user_id, consumed.tenant_id;
END
$function$;

REVOKE ALL ON FUNCTION complyguard_user_by_email(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION complyguard_tenant_by_customer(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION complyguard_consume_auth_token(TEXT, TEXT, DOUBLE PRECISION) FROM PUBLIC;
ALTER FUNCTION complyguard_user_by_email(TEXT) OWNER TO complyguard_auth;
ALTER FUNCTION complyguard_tenant_by_customer(TEXT) OWNER TO complyguard_auth;
ALTER FUNCTION complyguard_consume_auth_token(TEXT, TEXT, DOUBLE PRECISION) OWNER TO complyguard_auth;

-- Only grant when the operator has provisioned the non-owner runtime role.
DO $grants$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'complyguard_app') THEN
        RAISE EXCEPTION 'Provision the non-owner complyguard_app role before applying ComplyGuard migrations';
    END IF;
    IF NOT EXISTS (
        SELECT 1 FROM pg_roles WHERE rolname = 'complyguard_backup' AND rolcanlogin
          AND NOT rolsuper AND rolbypassrls AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolinherit
    ) THEN
        RAISE EXCEPTION 'Provision a dedicated non-admin, NOINHERIT complyguard_backup login with BYPASSRLS for complete logical backups';
    END IF;
    IF EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = current_schema() AND tableowner = 'complyguard_backup') THEN
        RAISE EXCEPTION 'complyguard_backup must not own application tables';
    END IF;
    EXECUTE 'GRANT USAGE ON SCHEMA public TO complyguard_app';
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON tenants, users, ai_models, assessments, reports, audit_logs, auth_tokens, auth_sessions TO complyguard_app';
    EXECUTE 'GRANT INSERT, SELECT, UPDATE, DELETE ON sales_leads, billing_events, login_attempts TO complyguard_app';
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON schema_meta TO complyguard_app';
    EXECUTE 'GRANT USAGE, SELECT ON SEQUENCE audit_logs_sequence_seq TO complyguard_app';
    EXECUTE 'GRANT EXECUTE ON FUNCTION complyguard_user_by_email(TEXT) TO complyguard_app';
    EXECUTE 'GRANT EXECUTE ON FUNCTION complyguard_tenant_by_customer(TEXT) TO complyguard_app';
    EXECUTE 'GRANT EXECUTE ON FUNCTION complyguard_consume_auth_token(TEXT, TEXT, DOUBLE PRECISION) TO complyguard_app';
    EXECUTE 'GRANT USAGE ON SCHEMA public TO complyguard_backup';
    EXECUTE 'GRANT SELECT ON ALL TABLES IN SCHEMA public TO complyguard_backup';
    EXECUTE 'GRANT SELECT ON ALL SEQUENCES IN SCHEMA public TO complyguard_backup';
END
$grants$;

ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO complyguard_backup;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON SEQUENCES TO complyguard_backup;
