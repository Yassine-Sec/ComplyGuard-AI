-- Versioned source catalog and tenant-owned evidence records.
-- Normative ISO/IEC text is not copied into the catalog; its content requires a license.
ALTER TABLE ai_models ADD CONSTRAINT ai_models_tenant_system_unique UNIQUE (tenant_id, id);

CREATE TABLE compliance_frameworks (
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

CREATE TABLE framework_controls (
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
CREATE INDEX idx_framework_controls_framework ON framework_controls(framework_id, priority);

CREATE TABLE evidence_artifacts (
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
CREATE INDEX idx_evidence_tenant_system ON evidence_artifacts(tenant_id, system_id, uploaded_at);

CREATE TABLE system_control_status (
    tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    system_id TEXT NOT NULL,
    control_id TEXT NOT NULL REFERENCES framework_controls(id),
    status TEXT NOT NULL DEFAULT 'MISSING' CHECK(status IN ('MISSING','IN_REVIEW','APPROVED')),
    updated_at TEXT NOT NULL,
    PRIMARY KEY(tenant_id, system_id, control_id),
    FOREIGN KEY(tenant_id, system_id) REFERENCES ai_models(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE system_control_evidence (
    tenant_id TEXT NOT NULL,
    system_id TEXT NOT NULL,
    control_id TEXT NOT NULL,
    evidence_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    PRIMARY KEY(tenant_id, system_id, control_id, evidence_id),
    FOREIGN KEY(tenant_id, system_id, control_id)
        REFERENCES system_control_status(tenant_id, system_id, control_id) ON DELETE CASCADE,
    FOREIGN KEY(tenant_id, system_id, evidence_id)
        REFERENCES evidence_artifacts(tenant_id, system_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_control_evidence_evidence ON system_control_evidence(tenant_id, evidence_id);

INSERT INTO schema_meta(key,value) VALUES('schema_version','3')
ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value;

INSERT INTO compliance_frameworks(id,name,jurisdiction,version,source_url,publication_date,effective_date,review_status,last_verified_at,description) VALUES
('COMPLYGUARD_BASELINE','ComplyGuard governance baseline','Product-defined','1.0',NULL,NULL,NULL,'PRODUCT_DEFINED','2026-11-15','Internal evidence prompts; not a legal or certification standard.'),
('EU_AI_ACT_V1','EU Artificial Intelligence Act','European Union','2026-07-27 consolidated text','https://eur-lex.europa.eu/eli/reg/2024/1689','2024-07-12',NULL,'NOT_REVIEWED_BY_COUNSEL','2026-11-15','Selected evidence prompts mapped to cited provisions. Applicability needs human review.'),
('ISO_42001','ISO/IEC 42001:2023','International','2023','https://www.iso.org/standard/42001','2023-12-01',NULL,'LICENSED_CONTENT_NOT_LOADED','2026-11-15','Framework reference only. Licensed normative controls are not included.');

INSERT INTO framework_controls(id,framework_id,provision,title,summary,applicability_json,priority,version,source_url,publication_date,effective_date,review_status,last_verified_at) VALUES
('CG-B01','COMPLYGUARD_BASELINE','Internal prompt','System record','Keep the system purpose, provider, version and lifecycle record current.','["ALL"]','P1','1.0',NULL,NULL,NULL,'PRODUCT_DEFINED','2026-11-15'),
('CG-B02','COMPLYGUARD_BASELINE','Internal prompt','Named accountable owner','Keep an accountable owner and operating department on the system record.','["ALL"]','P1','1.0',NULL,NULL,NULL,'PRODUCT_DEFINED','2026-11-15'),
('CG-B03','COMPLYGUARD_BASELINE','Internal prompt','Human oversight notes','Record who can review, override or stop the system in its operating context.','["ALL"]','P2','1.0',NULL,NULL,NULL,'PRODUCT_DEFINED','2026-11-15'),
('EUAI-A9','EU_AI_ACT_V1','Article 9','Risk management process','Keep evidence of risk identification, evaluation, mitigation and review for the system lifecycle.','["HIGH_RISK"]','P1','2026-07-27','https://eur-lex.europa.eu/eli/reg/2024/1689','2024-07-12',NULL,'NOT_REVIEWED_BY_COUNSEL','2026-11-15'),
('EUAI-A10','EU_AI_ACT_V1','Article 10','Data governance','Document relevant data governance, quality checks and known data gaps for the intended use.','["HIGH_RISK"]','P1','2026-07-27','https://eur-lex.europa.eu/eli/reg/2024/1689','2024-07-12',NULL,'NOT_REVIEWED_BY_COUNSEL','2026-11-15'),
('EUAI-A11','EU_AI_ACT_V1','Article 11','Technical documentation','Keep technical documentation appropriate to the system and its intended purpose.','["HIGH_RISK"]','P2','2026-07-27','https://eur-lex.europa.eu/eli/reg/2024/1689','2024-07-12',NULL,'NOT_REVIEWED_BY_COUNSEL','2026-11-15'),
('EUAI-A12','EU_AI_ACT_V1','Article 12','Record keeping','Retain records needed to understand operation and trace relevant events.','["HIGH_RISK"]','P2','2026-07-27','https://eur-lex.europa.eu/eli/reg/2024/1689','2024-07-12',NULL,'NOT_REVIEWED_BY_COUNSEL','2026-11-15'),
('EUAI-A13','EU_AI_ACT_V1','Article 13','Information for deployers','Document information and instructions needed by deployers to interpret and use the system.','["HIGH_RISK"]','P2','2026-07-27','https://eur-lex.europa.eu/eli/reg/2024/1689','2024-07-12',NULL,'NOT_REVIEWED_BY_COUNSEL','2026-11-15'),
('EUAI-A14','EU_AI_ACT_V1','Article 14','Human oversight','Document the human oversight measures and their operating safeguards.','["HIGH_RISK"]','P1','2026-07-27','https://eur-lex.europa.eu/eli/reg/2024/1689','2024-07-12',NULL,'NOT_REVIEWED_BY_COUNSEL','2026-11-15'),
('EUAI-A15','EU_AI_ACT_V1','Article 15','Accuracy, robustness and cybersecurity','Keep evidence of applicable accuracy, robustness and cybersecurity measures and testing.','["HIGH_RISK"]','P1','2026-07-27','https://eur-lex.europa.eu/eli/reg/2024/1689','2024-07-12',NULL,'NOT_REVIEWED_BY_COUNSEL','2026-11-15'),
('EUAI-A50','EU_AI_ACT_V1','Article 50','Transparency interactions and content','Review whether transparency disclosures apply to the system and keep supporting evidence.','["LIMITED_RISK"]','P1','2026-07-27','https://eur-lex.europa.eu/eli/reg/2024/1689','2024-07-12',NULL,'NOT_REVIEWED_BY_COUNSEL','2026-11-15');

DO $rls$
DECLARE target_table TEXT;
BEGIN
    FOREACH target_table IN ARRAY ARRAY['evidence_artifacts','system_control_status','system_control_evidence'] LOOP
        EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', target_table);
        EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', target_table);
        EXECUTE format('CREATE POLICY cg_tenant_scope ON %I USING (tenant_id = complyguard_current_tenant()) WITH CHECK (tenant_id = complyguard_current_tenant())', target_table);
    END LOOP;
END
$rls$;

DO $grants$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'complyguard_app') THEN
        RAISE EXCEPTION 'Provision complyguard_app before applying evidence migration';
    END IF;
    EXECUTE 'GRANT SELECT ON compliance_frameworks, framework_controls TO complyguard_app';
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON evidence_artifacts, system_control_status, system_control_evidence TO complyguard_app';
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'complyguard_backup') THEN
        EXECUTE 'GRANT SELECT ON compliance_frameworks, framework_controls, evidence_artifacts, system_control_status, system_control_evidence TO complyguard_backup';
    END IF;
END
$grants$;
