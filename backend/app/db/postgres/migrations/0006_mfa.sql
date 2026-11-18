-- TOTP MFA for privileged accounts; secret material is encrypted by the app.
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_secret_ciphertext TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS mfa_last_step BIGINT NOT NULL DEFAULT -1;

DROP FUNCTION complyguard_user_by_email(TEXT);
CREATE FUNCTION complyguard_user_by_email(p_email TEXT)
RETURNS TABLE (
    id TEXT,email TEXT,full_name TEXT,password_hash TEXT,role TEXT,tenant_id TEXT,
    created_at TEXT,is_verified BOOLEAN,is_active BOOLEAN,mfa_enabled BOOLEAN,
    mfa_secret_ciphertext TEXT,mfa_last_step BIGINT,tenant_name TEXT,slug TEXT,
    plan_tier TEXT,subscription_status TEXT,stripe_customer_id TEXT,
    stripe_subscription_id TEXT,trial_ends_at TEXT,tenant_created_at TEXT
)
LANGUAGE SQL STABLE SECURITY DEFINER SET search_path=pg_catalog,public
AS $$
    SELECT u.id,u.email,u.full_name,u.password_hash,u.role,u.tenant_id,u.created_at,
      u.is_verified,u.is_active,u.mfa_enabled,u.mfa_secret_ciphertext,u.mfa_last_step,
      t.name,t.slug,t.plan_tier,t.subscription_status,t.stripe_customer_id,
      t.stripe_subscription_id,t.trial_ends_at,t.created_at
    FROM public.users u JOIN public.tenants t ON t.id=u.tenant_id
    WHERE lower(u.email)=lower(p_email) LIMIT 1
$$;
GRANT CREATE ON SCHEMA public TO complyguard_auth;
ALTER FUNCTION complyguard_user_by_email(TEXT) OWNER TO complyguard_auth;
REVOKE CREATE ON SCHEMA public FROM complyguard_auth;
REVOKE ALL ON FUNCTION complyguard_user_by_email(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION complyguard_user_by_email(TEXT) TO complyguard_app;

CREATE TABLE mfa_recovery_codes (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    used_at TEXT,
    PRIMARY KEY(tenant_id,user_id,code_hash)
);

DO $roles$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='complyguard_workflows' AND NOT rolcanlogin
      AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolinherit AND NOT rolbypassrls) THEN
        RAISE EXCEPTION 'Migration 0005 must provision a NOLOGIN, non-admin complyguard_workflows role before MFA';
    END IF;
END
$roles$;

GRANT SELECT ON users TO complyguard_workflows;
GRANT UPDATE (mfa_enabled,mfa_secret_ciphertext,mfa_last_step) ON users TO complyguard_workflows;
GRANT SELECT, INSERT, UPDATE ON mfa_recovery_codes TO complyguard_workflows;
GRANT USAGE ON SCHEMA public TO complyguard_workflows;

ALTER TABLE mfa_recovery_codes ENABLE ROW LEVEL SECURITY;
ALTER TABLE mfa_recovery_codes FORCE ROW LEVEL SECURITY;
CREATE POLICY cg_mfa_recovery_owner ON mfa_recovery_codes FOR ALL
    USING (tenant_id=complyguard_current_tenant() AND user_id=NULLIF(current_setting('app.current_user_id',true),''))
    WITH CHECK (tenant_id=complyguard_current_tenant() AND user_id=NULLIF(current_setting('app.current_user_id',true),''));

CREATE OR REPLACE FUNCTION complyguard_set_mfa_pending(p_tenant TEXT,p_user TEXT,p_ciphertext TEXT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public
AS $$
BEGIN
    IF p_tenant<>complyguard_current_tenant() OR p_user<>NULLIF(current_setting('app.current_user_id',true),'')
       OR p_ciphertext IS NULL OR length(p_ciphertext)>512 THEN
        RAISE EXCEPTION 'MFA setup is not authorized';
    END IF;
    UPDATE public.users SET mfa_secret_ciphertext=p_ciphertext
      WHERE id=p_user AND tenant_id=p_tenant AND is_active AND NOT mfa_enabled;
    RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION complyguard_activate_mfa(p_tenant TEXT,p_user TEXT,p_ciphertext TEXT,p_step BIGINT,p_codes TEXT[])
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public
AS $$
DECLARE updated_rows INTEGER;
BEGIN
    IF p_tenant<>complyguard_current_tenant() OR p_user<>NULLIF(current_setting('app.current_user_id',true),'')
       OR p_step<0 OR cardinality(p_codes)<>10 THEN
        RAISE EXCEPTION 'MFA activation is not authorized';
    END IF;
    UPDATE public.users SET mfa_enabled=TRUE,mfa_last_step=p_step
      WHERE id=p_user AND tenant_id=p_tenant AND is_active AND NOT mfa_enabled
        AND mfa_secret_ciphertext=p_ciphertext;
    GET DIAGNOSTICS updated_rows = ROW_COUNT;
    IF updated_rows<>1 THEN RETURN FALSE; END IF;
    INSERT INTO public.mfa_recovery_codes(tenant_id,user_id,code_hash,created_at)
      SELECT p_tenant,p_user,item,to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"+00:00"')
      FROM unnest(p_codes) AS item;
    RETURN TRUE;
END;
$$;

CREATE OR REPLACE FUNCTION complyguard_consume_mfa_step(p_tenant TEXT,p_user TEXT,p_step BIGINT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public
AS $$
BEGIN
    IF p_tenant<>complyguard_current_tenant() OR p_user<>NULLIF(current_setting('app.current_user_id',true),'') THEN
        RAISE EXCEPTION 'MFA verification is not authorized';
    END IF;
    IF p_step<0 THEN RETURN FALSE; END IF;
    UPDATE public.users SET mfa_last_step=p_step
      WHERE id=p_user AND tenant_id=p_tenant AND is_active AND mfa_enabled AND p_step>mfa_last_step;
    RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION complyguard_consume_mfa_recovery(p_tenant TEXT,p_user TEXT,p_hash TEXT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public
AS $$
BEGIN
    IF p_tenant<>complyguard_current_tenant() OR p_user<>NULLIF(current_setting('app.current_user_id',true),'') THEN
        RAISE EXCEPTION 'MFA recovery is not authorized';
    END IF;
    UPDATE public.mfa_recovery_codes SET used_at=to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"+00:00"')
      WHERE tenant_id=p_tenant AND user_id=p_user AND code_hash=p_hash AND used_at IS NULL;
    RETURN FOUND;
END;
$$;

DO $owners$
DECLARE fn TEXT;
BEGIN
    FOREACH fn IN ARRAY ARRAY['complyguard_set_mfa_pending(TEXT,TEXT,TEXT)',
      'complyguard_activate_mfa(TEXT,TEXT,TEXT,BIGINT,TEXT[])',
      'complyguard_consume_mfa_step(TEXT,TEXT,BIGINT)',
      'complyguard_consume_mfa_recovery(TEXT,TEXT,TEXT)'] LOOP
        EXECUTE format('ALTER FUNCTION %s OWNER TO complyguard_workflows',fn);
        EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC',fn);
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO complyguard_app',fn);
    END LOOP;
END
$owners$;

DO $grants$
BEGIN
    EXECUTE 'GRANT SELECT ON mfa_recovery_codes TO complyguard_backup';
    EXECUTE 'REVOKE ALL ON mfa_recovery_codes FROM complyguard_app';
END
$grants$;

INSERT INTO schema_meta(key,value) VALUES('schema_version','6')
ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value;
