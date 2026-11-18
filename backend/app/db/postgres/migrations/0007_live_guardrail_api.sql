-- Per-system, high-entropy API keys and metadata-only guardrail events.
CREATE TABLE guard_api_keys (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    system_id TEXT NOT NULL,
    key_hash TEXT NOT NULL UNIQUE CHECK(key_hash ~ '^[0-9a-f]{64}$'),
    key_prefix TEXT NOT NULL CHECK(length(key_prefix) BETWEEN 10 AND 32),
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    UNIQUE(tenant_id,id),
    FOREIGN KEY(tenant_id,system_id) REFERENCES ai_models(tenant_id,id) ON DELETE CASCADE
);
CREATE INDEX idx_guard_keys_tenant_system ON guard_api_keys(tenant_id,system_id,created_at DESC);

CREATE TABLE guard_events (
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
CREATE INDEX idx_guard_events_system_time ON guard_events(tenant_id,system_id,created_at DESC);

ALTER TABLE guard_api_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE guard_api_keys FORCE ROW LEVEL SECURITY;
ALTER TABLE guard_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE guard_events FORCE ROW LEVEL SECURITY;

CREATE POLICY cg_guard_key_select ON guard_api_keys FOR SELECT
    USING (tenant_id=complyguard_current_tenant() AND (
        current_setting('app.current_user_role',true) IN ('owner','admin')
        OR (current_setting('app.current_user_role',true)='guard_api_key'
            AND id=NULLIF(current_setting('app.current_guard_key_id',true),''))));
CREATE POLICY cg_guard_key_workflow ON guard_api_keys TO complyguard_workflows FOR ALL
    USING (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true) IN ('owner','admin'))
    WITH CHECK (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true) IN ('owner','admin'));
CREATE POLICY cg_guard_key_auth ON guard_api_keys TO complyguard_auth FOR SELECT USING (true);
CREATE POLICY cg_guard_event_select ON guard_events FOR SELECT
    USING (tenant_id=complyguard_current_tenant()
        AND current_setting('app.current_user_role',true) IN ('owner','admin','compliance_officer'));
CREATE POLICY cg_guard_event_insert ON guard_events FOR INSERT
    WITH CHECK (tenant_id=complyguard_current_tenant()
        AND current_setting('app.current_user_role',true)='guard_api_key'
        AND EXISTS (SELECT 1 FROM guard_api_keys k WHERE k.tenant_id=guard_events.tenant_id
            AND k.system_id=guard_events.system_id AND k.id=guard_events.key_id AND k.revoked_at IS NULL));
CREATE TRIGGER guard_events_immutable BEFORE UPDATE OR DELETE ON guard_events
    FOR EACH ROW EXECUTE FUNCTION complyguard_reject_review_mutation();

REVOKE ALL ON guard_api_keys FROM complyguard_app;
GRANT SELECT (id,tenant_id,system_id,key_prefix,created_by,created_at,revoked_at) ON guard_api_keys TO complyguard_app;
GRANT SELECT,INSERT ON guard_events TO complyguard_app;
GRANT SELECT ON guard_api_keys TO complyguard_workflows,complyguard_auth;
GRANT INSERT,SELECT,UPDATE ON guard_api_keys TO complyguard_workflows;
GRANT SELECT ON ai_models TO complyguard_workflows;
GRANT SELECT ON guard_events TO complyguard_backup;
GRANT SELECT ON guard_api_keys TO complyguard_backup;

CREATE OR REPLACE FUNCTION complyguard_create_guard_key(p_tenant TEXT,p_system TEXT,p_id TEXT,p_hash TEXT,p_prefix TEXT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public
AS $$
BEGIN
    IF p_tenant<>complyguard_current_tenant()
       OR current_setting('app.current_user_role',true) NOT IN ('owner','admin')
       OR NULLIF(current_setting('app.current_user_id',true),'') IS NULL
       OR p_hash IS NULL OR p_hash !~ '^[0-9a-f]{64}$'
       OR p_prefix IS NULL OR p_prefix !~ '^cg_live_[A-Za-z0-9_-]{4,24}$' THEN
        RAISE EXCEPTION 'guard API key creation is not authorized or invalid';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM public.ai_models WHERE tenant_id=p_tenant AND id=p_system) THEN
        RETURN FALSE;
    END IF;
    INSERT INTO public.guard_api_keys(id,tenant_id,system_id,key_hash,key_prefix,created_by,created_at)
      VALUES(p_id,p_tenant,p_system,p_hash,p_prefix,NULLIF(current_setting('app.current_user_id',true),''),
        to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"+00:00"'));
    RETURN TRUE;
END;
$$;

CREATE OR REPLACE FUNCTION complyguard_list_guard_keys(p_tenant TEXT,p_system TEXT)
RETURNS TABLE(id TEXT,system_id TEXT,key_prefix TEXT,created_by TEXT,created_at TEXT,revoked_at TEXT)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public
AS $$
BEGIN
    IF p_tenant<>complyguard_current_tenant()
       OR current_setting('app.current_user_role',true) NOT IN ('owner','admin') THEN
        RAISE EXCEPTION 'guard API key listing is not authorized';
    END IF;
    RETURN QUERY SELECT k.id,k.system_id,k.key_prefix,k.created_by,k.created_at,k.revoked_at
      FROM public.guard_api_keys k WHERE k.tenant_id=p_tenant AND k.system_id=p_system ORDER BY k.created_at DESC;
END;
$$;

CREATE OR REPLACE FUNCTION complyguard_revoke_guard_key(p_tenant TEXT,p_id TEXT)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public
AS $$
BEGIN
    IF p_tenant<>complyguard_current_tenant()
       OR current_setting('app.current_user_role',true) NOT IN ('owner','admin') THEN
        RAISE EXCEPTION 'guard API key revocation is not authorized';
    END IF;
    UPDATE public.guard_api_keys SET revoked_at=to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"+00:00"')
      WHERE tenant_id=p_tenant AND id=p_id AND revoked_at IS NULL;
    RETURN FOUND;
END;
$$;

CREATE OR REPLACE FUNCTION complyguard_guard_key_by_hash(p_hash TEXT)
RETURNS TABLE(key_id TEXT,tenant_id TEXT,system_id TEXT)
LANGUAGE SQL STABLE SECURITY DEFINER SET search_path=pg_catalog,public
AS $$ SELECT k.id,k.tenant_id,k.system_id FROM public.guard_api_keys k
      WHERE p_hash ~ '^[0-9a-f]{64}$' AND k.key_hash=p_hash AND k.revoked_at IS NULL LIMIT 1 $$;

ALTER FUNCTION complyguard_create_guard_key(TEXT,TEXT,TEXT,TEXT,TEXT) OWNER TO complyguard_workflows;
ALTER FUNCTION complyguard_list_guard_keys(TEXT,TEXT) OWNER TO complyguard_workflows;
ALTER FUNCTION complyguard_revoke_guard_key(TEXT,TEXT) OWNER TO complyguard_workflows;
ALTER FUNCTION complyguard_guard_key_by_hash(TEXT) OWNER TO complyguard_auth;
REVOKE ALL ON FUNCTION complyguard_create_guard_key(TEXT,TEXT,TEXT,TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION complyguard_list_guard_keys(TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION complyguard_revoke_guard_key(TEXT,TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION complyguard_guard_key_by_hash(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION complyguard_create_guard_key(TEXT,TEXT,TEXT,TEXT,TEXT) TO complyguard_app;
GRANT EXECUTE ON FUNCTION complyguard_list_guard_keys(TEXT,TEXT) TO complyguard_app;
GRANT EXECUTE ON FUNCTION complyguard_revoke_guard_key(TEXT,TEXT) TO complyguard_app;
GRANT EXECUTE ON FUNCTION complyguard_guard_key_by_hash(TEXT) TO complyguard_app;

INSERT INTO schema_meta(key,value) VALUES('schema_version','7')
ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value;
