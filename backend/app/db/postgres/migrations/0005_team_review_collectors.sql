-- Team invites, append-only decisions, scoped audit access, and GitHub evidence.
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_active BOOLEAN NOT NULL DEFAULT TRUE;

DROP FUNCTION complyguard_user_by_email(TEXT);
CREATE FUNCTION complyguard_user_by_email(p_email TEXT)
RETURNS TABLE (
    id TEXT, email TEXT, full_name TEXT, password_hash TEXT, role TEXT,
    tenant_id TEXT, created_at TEXT, is_verified BOOLEAN, is_active BOOLEAN,
    tenant_name TEXT, slug TEXT, plan_tier TEXT, subscription_status TEXT,
    stripe_customer_id TEXT, stripe_subscription_id TEXT, trial_ends_at TEXT,
    tenant_created_at TEXT
)
LANGUAGE SQL STABLE SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
    SELECT u.id, u.email, u.full_name, u.password_hash, u.role, u.tenant_id,
           u.created_at, u.is_verified, u.is_active, t.name, t.slug, t.plan_tier,
           t.subscription_status, t.stripe_customer_id, t.stripe_subscription_id,
           t.trial_ends_at, t.created_at
    FROM public.users u JOIN public.tenants t ON t.id=u.tenant_id
    WHERE lower(u.email)=lower(p_email)
    LIMIT 1
$$;
GRANT CREATE ON SCHEMA public TO complyguard_auth;
ALTER FUNCTION complyguard_user_by_email(TEXT) OWNER TO complyguard_auth;
REVOKE CREATE ON SCHEMA public FROM complyguard_auth;
REVOKE ALL ON FUNCTION complyguard_user_by_email(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION complyguard_user_by_email(TEXT) TO complyguard_app;

CREATE TABLE organization_invites (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('admin','compliance_officer','developer','auditor_readonly')),
    system_scope_json TEXT NOT NULL DEFAULT '[]',
    token_hash TEXT NOT NULL UNIQUE,
    invited_by TEXT NOT NULL REFERENCES users(id),
    expires_at DOUBLE PRECISION NOT NULL,
    accepted_at TEXT,
    revoked_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX idx_org_invites_tenant ON organization_invites(tenant_id, created_at DESC);

CREATE TABLE evidence_reviews (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    system_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    reviewer_id TEXT NOT NULL REFERENCES users(id),
    decision TEXT NOT NULL CHECK(decision IN ('APPROVED','REJECTED')),
    reason TEXT NOT NULL,
    evidence_sha256 TEXT NOT NULL CHECK(length(evidence_sha256)=64),
    created_at TEXT NOT NULL,
    FOREIGN KEY(tenant_id, system_id, evidence_id)
        REFERENCES evidence_artifacts(tenant_id, system_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_evidence_reviews_scope ON evidence_reviews(tenant_id, system_id, evidence_id, created_at);

CREATE TABLE auditor_scopes (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    system_id TEXT NOT NULL,
    expires_at DOUBLE PRECISION NOT NULL,
    created_by TEXT NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    PRIMARY KEY(tenant_id, user_id, system_id),
    FOREIGN KEY(tenant_id, system_id) REFERENCES ai_models(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_auditor_scope_user ON auditor_scopes(tenant_id, user_id, expires_at);

CREATE TABLE auditor_reviews (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    system_id TEXT NOT NULL,
    evidence_id TEXT,
    reviewer_id TEXT NOT NULL REFERENCES users(id),
    decision TEXT NOT NULL CHECK(decision IN ('COMMENT','VERIFIED','CHANGES_REQUESTED')),
    comment TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY(tenant_id, system_id) REFERENCES ai_models(tenant_id, id) ON DELETE CASCADE,
    FOREIGN KEY(tenant_id, system_id, evidence_id)
        REFERENCES evidence_artifacts(tenant_id, system_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_auditor_reviews_scope ON auditor_reviews(tenant_id, system_id, created_at);

CREATE TABLE github_connections (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    system_id TEXT NOT NULL,
    repo_owner TEXT NOT NULL,
    repo_name TEXT NOT NULL,
    installation_id BIGINT NOT NULL CHECK(installation_id > 0),
    created_by TEXT NOT NULL REFERENCES users(id),
    interval_seconds INTEGER NOT NULL DEFAULT 604800 CHECK(interval_seconds >= 3600),
    next_scan_at DOUBLE PRECISION NOT NULL,
    revoked_at TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(tenant_id, system_id, repo_owner, repo_name),
    FOREIGN KEY(tenant_id, system_id) REFERENCES ai_models(tenant_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_github_due_scan ON github_connections(next_scan_at);

CREATE TABLE collector_runs (
    id TEXT PRIMARY KEY,
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    connection_id TEXT NOT NULL REFERENCES github_connections(id) ON DELETE CASCADE,
    status TEXT NOT NULL CHECK(status IN ('SUCCEEDED','FAILED')),
    snapshot_json TEXT NOT NULL,
    snapshot_sha256 TEXT NOT NULL CHECK(length(snapshot_sha256)=64),
    created_at TEXT NOT NULL
);
CREATE INDEX idx_collector_runs_connection ON collector_runs(tenant_id, connection_id, created_at DESC);

DO $roles$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='complyguard_workflows') THEN
        CREATE ROLE complyguard_workflows NOLOGIN NOINHERIT NOBYPASSRLS;
    END IF;
END
$roles$;
ALTER ROLE complyguard_workflows NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS NOREPLICATION;
GRANT USAGE ON SCHEMA public TO complyguard_workflows;

-- Replace tenant-only permissive policies with tenant + member/role-aware policies.
DO $policies$
DECLARE table_name TEXT;
BEGIN
    FOREACH table_name IN ARRAY ARRAY['users','ai_models','assessments','reports','evidence_artifacts','system_control_status','system_control_evidence'] LOOP
        EXECUTE format('DROP POLICY IF EXISTS cg_tenant_scope ON %I', table_name);
        EXECUTE format('CREATE POLICY cg_tenant_select ON %I FOR SELECT USING (tenant_id=complyguard_current_tenant())', table_name);
    END LOOP;
END
$policies$;

CREATE POLICY cg_users_owner_insert ON users FOR INSERT
    WITH CHECK (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true)='owner'
        AND id=NULLIF(current_setting('app.current_user_id',true),''));
CREATE POLICY cg_users_invite_insert ON users FOR INSERT
    WITH CHECK (tenant_id=complyguard_current_tenant() AND role<>'owner'
        AND current_setting('app.current_user_role',true)='invite_accept'
        AND EXISTS (SELECT 1 FROM organization_invites i WHERE i.tenant_id=users.tenant_id
            AND lower(i.email)=lower(users.email) AND i.role=users.role
            AND i.token_hash=NULLIF(current_setting('app.current_invite_token_hash',true),'')
            AND i.accepted_at IS NULL AND i.revoked_at IS NULL AND i.expires_at>extract(epoch FROM now())));
CREATE POLICY cg_users_member_write ON users FOR UPDATE
    USING (tenant_id=complyguard_current_tenant() AND (id=NULLIF(current_setting('app.current_user_id',true),'') OR current_setting('app.current_user_role',true) IN ('owner','admin')))
    WITH CHECK (tenant_id=complyguard_current_tenant());
CREATE POLICY cg_ai_model_write ON ai_models FOR ALL
    USING (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true) IN ('owner','admin','compliance_officer','developer'))
    WITH CHECK (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true) IN ('owner','admin','compliance_officer','developer'));
CREATE POLICY cg_assessment_write ON assessments FOR ALL
    USING (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true) IN ('owner','admin','compliance_officer'))
    WITH CHECK (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true) IN ('owner','admin','compliance_officer'));
CREATE POLICY cg_report_write ON reports FOR ALL
    USING (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true) IN ('owner','admin','compliance_officer'))
    WITH CHECK (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true) IN ('owner','admin','compliance_officer'));
CREATE POLICY cg_evidence_insert ON evidence_artifacts FOR INSERT
    WITH CHECK (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true) IN ('owner','admin','compliance_officer','developer'));
CREATE POLICY cg_evidence_review_update ON evidence_artifacts FOR UPDATE
    USING (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true) IN ('owner','admin','compliance_officer'))
    WITH CHECK (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true) IN ('owner','admin','compliance_officer'));
CREATE POLICY cg_control_status_write ON system_control_status FOR ALL
    USING (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true) IN ('owner','admin','compliance_officer','developer'))
    WITH CHECK (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true) IN ('owner','admin','compliance_officer','developer'));
CREATE POLICY cg_control_evidence_write ON system_control_evidence FOR ALL
    USING (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true) IN ('owner','admin','compliance_officer','developer'))
    WITH CHECK (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true) IN ('owner','admin','compliance_officer','developer'));

DO $role_policies$
DECLARE table_name TEXT;
BEGIN
    FOREACH table_name IN ARRAY ARRAY['organization_invites','evidence_reviews','auditor_scopes','auditor_reviews','github_connections','collector_runs'] LOOP
        EXECUTE format('DROP POLICY IF EXISTS cg_tenant_scope ON %I', table_name);
        EXECUTE format('CREATE POLICY cg_tenant_select ON %I FOR SELECT USING (tenant_id=complyguard_current_tenant())', table_name);
    END LOOP;
END
$role_policies$;
CREATE POLICY cg_invite_insert ON organization_invites FOR INSERT
    WITH CHECK (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true) IN ('owner','admin'));
CREATE POLICY cg_invite_update ON organization_invites FOR UPDATE
    USING (tenant_id=complyguard_current_tenant() AND (current_setting('app.current_user_role',true) IN ('owner','admin') OR
        (current_setting('app.current_user_role',true)='invite_accept' AND token_hash=NULLIF(current_setting('app.current_invite_token_hash',true),''))))
    WITH CHECK (tenant_id=complyguard_current_tenant() AND (current_setting('app.current_user_role',true) IN ('owner','admin') OR
        (current_setting('app.current_user_role',true)='invite_accept' AND token_hash=NULLIF(current_setting('app.current_invite_token_hash',true),''))));
CREATE POLICY cg_evidence_review_insert ON evidence_reviews FOR INSERT
    WITH CHECK (tenant_id=complyguard_current_tenant() AND reviewer_id=NULLIF(current_setting('app.current_user_id',true),'')
        AND current_setting('app.current_user_role',true)='compliance_officer');
CREATE POLICY cg_auditor_scope_write ON auditor_scopes FOR ALL
    USING (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true) IN ('owner','admin'))
    WITH CHECK (tenant_id=complyguard_current_tenant() AND (current_setting('app.current_user_role',true) IN ('owner','admin') OR
        (current_setting('app.current_user_role',true)='invite_accept' AND EXISTS (
            SELECT 1 FROM organization_invites i WHERE i.tenant_id=auditor_scopes.tenant_id
             AND i.token_hash=NULLIF(current_setting('app.current_invite_token_hash',true),'')
             AND i.invited_by=auditor_scopes.created_by AND i.role='auditor_readonly'
             AND i.accepted_at IS NULL AND i.revoked_at IS NULL AND i.expires_at>extract(epoch FROM now())))));
CREATE POLICY cg_auditor_review_insert ON auditor_reviews FOR INSERT
    WITH CHECK (tenant_id=complyguard_current_tenant() AND reviewer_id=NULLIF(current_setting('app.current_user_id',true),'')
        AND current_setting('app.current_user_role',true)='auditor_readonly'
        AND EXISTS (SELECT 1 FROM auditor_scopes s WHERE s.tenant_id=auditor_reviews.tenant_id
            AND s.user_id=auditor_reviews.reviewer_id AND s.system_id=auditor_reviews.system_id
            AND s.revoked_at IS NULL AND s.expires_at>extract(epoch FROM now())));
CREATE POLICY cg_github_connection_write ON github_connections FOR ALL
    USING (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true) IN ('owner','admin'))
    WITH CHECK (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true) IN ('owner','admin'));
CREATE POLICY cg_collector_run_insert ON collector_runs FOR INSERT
    WITH CHECK (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true) IN ('owner','admin','compliance_officer'));

REVOKE UPDATE, DELETE ON users FROM complyguard_app;
GRANT SELECT, UPDATE (is_active,password_hash,is_verified) ON users TO complyguard_app;
GRANT UPDATE (role,is_active) ON users TO complyguard_workflows;
GRANT SELECT ON users TO complyguard_workflows;
GRANT SELECT, DELETE ON auth_sessions TO complyguard_workflows;
GRANT SELECT, DELETE ON auth_tokens TO complyguard_workflows;
GRANT SELECT, UPDATE ON auditor_scopes TO complyguard_workflows;
REVOKE UPDATE, DELETE ON evidence_artifacts FROM complyguard_app;
GRANT SELECT, INSERT ON evidence_artifacts TO complyguard_app;
GRANT SELECT, INSERT ON evidence_reviews, auditor_reviews, collector_runs TO complyguard_app;
GRANT SELECT, INSERT ON organization_invites, auditor_scopes, github_connections TO complyguard_app;
GRANT UPDATE (accepted_at,revoked_at) ON organization_invites TO complyguard_app;
GRANT UPDATE (revoked_at,next_scan_at) ON github_connections TO complyguard_app;
GRANT SELECT, INSERT, UPDATE ON evidence_artifacts TO complyguard_workflows;
CREATE POLICY cg_workflow_evidence_update ON evidence_artifacts TO complyguard_workflows FOR UPDATE
    USING (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true)='compliance_officer')
    WITH CHECK (tenant_id=complyguard_current_tenant() AND current_setting('app.current_user_role',true)='compliance_officer');
GRANT SELECT ON evidence_artifacts TO complyguard_workflows;
GRANT SELECT, UPDATE ON evidence_artifacts TO complyguard_workflows;
GRANT SELECT, INSERT ON evidence_reviews TO complyguard_workflows;
GRANT SELECT, UPDATE ON organization_invites TO complyguard_workflows;
GRANT SELECT, INSERT, UPDATE ON auditor_scopes TO complyguard_workflows;
GRANT SELECT, DELETE ON auth_sessions, auth_tokens TO complyguard_workflows;

CREATE OR REPLACE FUNCTION complyguard_update_evidence_review_status(p_tenant TEXT,p_system TEXT,p_evidence TEXT,p_reviewer TEXT,p_decision TEXT,p_reason TEXT,p_sha256 TEXT,p_review_id TEXT)
RETURNS TABLE(review_sha256 TEXT,uploaded_by TEXT,created_at TEXT)
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public
AS $$
DECLARE artifact RECORD;
DECLARE created TEXT;
BEGIN
    IF p_tenant<>complyguard_current_tenant()
       OR p_reviewer<>NULLIF(current_setting('app.current_user_id',true),'')
       OR current_setting('app.current_user_role',true)<>'compliance_officer'
       OR p_decision NOT IN ('APPROVED','REJECTED') OR length(p_reason)<5 OR length(p_reason)>1500 THEN
        RAISE EXCEPTION 'evidence review authorization or data invalid';
    END IF;
    SELECT sha256,uploaded_by INTO artifact FROM public.evidence_artifacts
        WHERE tenant_id=p_tenant AND system_id=p_system AND id=p_evidence FOR UPDATE;
    IF NOT FOUND OR artifact.sha256<>p_sha256 OR artifact.uploaded_by=p_reviewer THEN
        RAISE EXCEPTION 'evidence integrity or separation-of-duties check failed';
    END IF;
    created=to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"+00:00"');
    INSERT INTO public.evidence_reviews(id,tenant_id,system_id,evidence_id,reviewer_id,decision,reason,evidence_sha256,created_at)
        VALUES(p_review_id,p_tenant,p_system,p_evidence,p_reviewer,p_decision,p_reason,artifact.sha256,created);
    UPDATE public.evidence_artifacts SET review_status=p_decision WHERE tenant_id=p_tenant AND system_id=p_system AND id=p_evidence;
    RETURN QUERY SELECT artifact.sha256,artifact.uploaded_by,created;
END;
$$;
ALTER FUNCTION complyguard_update_evidence_review_status(TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT) OWNER TO complyguard_workflows;
REVOKE ALL ON FUNCTION complyguard_update_evidence_review_status(TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION complyguard_update_evidence_review_status(TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT,TEXT) TO complyguard_app;

CREATE OR REPLACE FUNCTION complyguard_update_member_access(p_tenant TEXT,p_actor TEXT,p_target TEXT,p_role TEXT,p_active BOOLEAN)
RETURNS BOOLEAN LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog,public
AS $$
DECLARE actor_role TEXT;
DECLARE target_role TEXT;
DECLARE other_admins INTEGER;
BEGIN
    actor_role=current_setting('app.current_user_role',true);
    IF p_tenant<>complyguard_current_tenant() OR p_actor<>NULLIF(current_setting('app.current_user_id',true),'')
       OR actor_role NOT IN ('owner','admin') OR p_role NOT IN ('admin','compliance_officer','developer','auditor_readonly') THEN
        RAISE EXCEPTION 'member access change is not authorized';
    END IF;
    IF (p_role='admin' OR p_role='compliance_officer') AND actor_role<>'owner' THEN
        RAISE EXCEPTION 'only the owner can assign privileged roles';
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended('member-access:'||p_tenant,0));
    SELECT role INTO target_role FROM public.users WHERE id=p_target AND tenant_id=p_tenant FOR UPDATE;
    IF NOT FOUND OR target_role='owner' THEN RETURN FALSE; END IF;
    IF target_role IN ('admin','compliance_officer') AND actor_role<>'owner' THEN
        RAISE EXCEPTION 'only the owner can change privileged roles';
    END IF;
    IF (target_role='admin' AND p_role<>'admin') OR (target_role='admin' AND p_active=FALSE) THEN
        SELECT count(*) INTO other_admins FROM public.users WHERE tenant_id=p_tenant AND is_active AND role IN ('owner','admin') AND id<>p_target;
        IF other_admins<1 THEN RETURN FALSE; END IF;
    END IF;
    UPDATE public.users SET role=p_role,is_active=p_active WHERE id=p_target AND tenant_id=p_tenant;
    IF NOT p_active THEN
        DELETE FROM public.auth_sessions WHERE tenant_id=p_tenant AND user_id=p_target;
        DELETE FROM public.auth_tokens WHERE tenant_id=p_tenant AND user_id=p_target;
        UPDATE public.auditor_scopes SET revoked_at=to_char(clock_timestamp() AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"+00:00"')
          WHERE tenant_id=p_tenant AND user_id=p_target AND revoked_at IS NULL;
    END IF;
    RETURN TRUE;
END;
$$;
ALTER FUNCTION complyguard_update_member_access(TEXT,TEXT,TEXT,TEXT,BOOLEAN) OWNER TO complyguard_workflows;
REVOKE ALL ON FUNCTION complyguard_update_member_access(TEXT,TEXT,TEXT,TEXT,BOOLEAN) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION complyguard_update_member_access(TEXT,TEXT,TEXT,TEXT,BOOLEAN) TO complyguard_app;

CREATE OR REPLACE FUNCTION complyguard_reject_review_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF pg_trigger_depth() <= 1 THEN
        RAISE EXCEPTION 'review records are append-only';
    END IF;
    RETURN OLD;
END;
$$;
CREATE TRIGGER evidence_reviews_immutable BEFORE UPDATE OR DELETE ON evidence_reviews
    FOR EACH ROW EXECUTE FUNCTION complyguard_reject_review_mutation();
CREATE TRIGGER auditor_reviews_immutable BEFORE UPDATE OR DELETE ON auditor_reviews
    FOR EACH ROW EXECUTE FUNCTION complyguard_reject_review_mutation();
CREATE TRIGGER collector_runs_immutable BEFORE UPDATE OR DELETE ON collector_runs
    FOR EACH ROW EXECUTE FUNCTION complyguard_reject_review_mutation();

DO $rls$
DECLARE target_table TEXT;
BEGIN
    FOREACH target_table IN ARRAY ARRAY[
        'organization_invites','evidence_reviews','auditor_scopes',
        'auditor_reviews','github_connections','collector_runs'
    ] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', target_table);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', target_table);
    END LOOP;
END
$rls$;

-- Immutable approval and external-review records: the runtime role receives no UPDATE/DELETE.
DO $grants$
BEGIN
    EXECUTE 'GRANT SELECT, INSERT ON organization_invites, evidence_reviews, auditor_scopes, auditor_reviews, github_connections, collector_runs TO complyguard_app';
    EXECUTE 'GRANT UPDATE (accepted_at,revoked_at) ON organization_invites TO complyguard_app';
    EXECUTE 'GRANT UPDATE (revoked_at,next_scan_at) ON github_connections TO complyguard_app';
    EXECUTE 'GRANT SELECT, INSERT ON users TO complyguard_app';
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON auth_sessions, auth_tokens TO complyguard_app';
    EXECUTE 'GRANT SELECT ON organization_invites, evidence_reviews, auditor_scopes, auditor_reviews, github_connections, collector_runs TO complyguard_backup';
END
$grants$;

INSERT INTO schema_meta(key,value) VALUES('schema_version','5')
ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value;
