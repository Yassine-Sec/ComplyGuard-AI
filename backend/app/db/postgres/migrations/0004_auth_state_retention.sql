-- Keep transient authentication state bounded without weakening active blocks.
CREATE INDEX IF NOT EXISTS idx_login_attempts_first_attempt
    ON login_attempts(first_attempt);
CREATE INDEX IF NOT EXISTS idx_auth_tokens_tenant_expiry
    ON auth_tokens(tenant_id, expires_at);
CREATE INDEX IF NOT EXISTS idx_auth_tokens_expiry
    ON auth_tokens(expires_at);
CREATE INDEX IF NOT EXISTS idx_auth_sessions_tenant_expiry
    ON auth_sessions(tenant_id, expires_at);

CREATE OR REPLACE FUNCTION complyguard_consume_auth_token(p_hash TEXT, p_purpose TEXT, p_now DOUBLE PRECISION)
RETURNS TABLE (user_id TEXT, tenant_id TEXT)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
DECLARE consumed RECORD;
BEGIN
    DELETE FROM public.auth_tokens WHERE expires_at <= p_now;
    DELETE FROM public.auth_tokens t WHERE t.token_hash = p_hash
    RETURNING t.user_id, t.tenant_id, t.purpose, t.expires_at INTO consumed;
    IF NOT FOUND OR consumed.purpose <> p_purpose OR consumed.expires_at < p_now THEN
        RETURN;
    END IF;
    RETURN QUERY SELECT consumed.user_id, consumed.tenant_id;
END
$function$;

INSERT INTO schema_meta(key,value) VALUES('schema_version','4')
ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value;
