-- ==============================================================================
-- Historical PostgreSQL design sketch only. The running service currently uses
-- backend/app/db/store.py (SQLite); this file is not executed or production-ready.
-- It is not evidence of SOC 2, ISO 42001, or security certification.
-- ==============================================================================

-- Enable UUID and Cryptographic Extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";

-- ------------------------------------------------------------------------------
-- 1. Tenants (Organizations / Workspaces)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS tenants (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(100) UNIQUE NOT NULL,
    plan_tier VARCHAR(50) NOT NULL DEFAULT 'starter' CHECK (plan_tier IN ('starter', 'professional', 'enterprise')),
    stripe_customer_id VARCHAR(255),
    stripe_subscription_id VARCHAR(255),
    subscription_status VARCHAR(50) NOT NULL DEFAULT 'active' CHECK (subscription_status IN ('trialing', 'active', 'past_due', 'canceled')),
    max_ai_models INT NOT NULL DEFAULT 5,
    custom_domain VARCHAR(255),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_tenants_slug ON tenants(slug);
CREATE INDEX IF NOT EXISTS idx_tenants_stripe_cust ON tenants(stripe_customer_id);

-- ------------------------------------------------------------------------------
-- 2. Users & Memberships (RBAC & Multi-Tenancy)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    full_name VARCHAR(255) NOT NULL,
    avatar_url TEXT,
    is_superadmin BOOLEAN NOT NULL DEFAULT FALSE,
    email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);

CREATE TABLE IF NOT EXISTS tenant_memberships (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role VARCHAR(50) NOT NULL DEFAULT 'compliance_officer'
        CHECK (role IN ('owner', 'admin', 'compliance_officer', 'developer', 'auditor_readonly')),
    invited_by UUID REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_tenant_user UNIQUE(tenant_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_memberships_tenant ON tenant_memberships(tenant_id);
CREATE INDEX IF NOT EXISTS idx_memberships_user ON tenant_memberships(user_id);

-- ------------------------------------------------------------------------------
-- 3. AI Inventory & Model Registry
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS ai_models (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    provider VARCHAR(100) NOT NULL, -- e.g. OpenAI, Anthropic, Mistral, Self-Hosted (Llama)
    base_model_version VARCHAR(100) NOT NULL, -- e.g. gpt-4o, claude-3-5-sonnet, custom-v2
    business_purpose TEXT NOT NULL,
    deployment_type VARCHAR(50) NOT NULL DEFAULT 'cloud_api' CHECK (deployment_type IN ('cloud_api', 'self_hosted', 'edge', 'hybrid')),
    data_classification VARCHAR(50) NOT NULL DEFAULT 'internal' CHECK (data_classification IN ('public', 'internal', 'confidential', 'pii_regulated')),
    status VARCHAR(50) NOT NULL DEFAULT 'in_assessment' CHECK (status IN ('draft', 'in_assessment', 'compliant', 'high_risk_flagged', 'prohibited', 'archived')),
    governance_owner_id UUID REFERENCES users(id),
    vendor_risk_score INT DEFAULT 20 CHECK (vendor_risk_score BETWEEN 0 AND 100),
    metadata JSONB DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_ai_models_tenant ON ai_models(tenant_id);
CREATE INDEX IF NOT EXISTS idx_ai_models_status ON ai_models(status);

-- ------------------------------------------------------------------------------
-- 4. Compliance Assessments & EU AI Act Risk Evaluations
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS compliance_assessments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    model_id UUID NOT NULL REFERENCES ai_models(id) ON DELETE CASCADE,
    framework VARCHAR(50) NOT NULL DEFAULT 'EU_AI_ACT' CHECK (framework IN ('EU_AI_ACT', 'ISO_42001', 'NIST_AI_RMF', 'UNIFIED_COMPLIANCE')),
    risk_tier VARCHAR(50) NOT NULL DEFAULT 'MINIMAL' CHECK (risk_tier IN ('UNACCEPTABLE', 'HIGH_RISK', 'LIMITED_RISK', 'MINIMAL_RISK')),
    compliance_score NUMERIC(5,2) NOT NULL DEFAULT 0.00 CHECK (compliance_score BETWEEN 0.00 AND 100.00),
    eu_annex_iii_category VARCHAR(150), -- High-risk category if applicable (Biometric, Critical Infra, HR, etc.)
    eu_article_5_flag BOOLEAN NOT NULL DEFAULT FALSE, -- Prohibited practice flag
    transparency_obligations_met BOOLEAN NOT NULL DEFAULT FALSE,
    human_oversight_status VARCHAR(50) NOT NULL DEFAULT 'PENDING' CHECK (human_oversight_status IN ('NOT_REQUIRED', 'PENDING', 'IMPLEMENTED', 'VERIFIED')),
    completed_by UUID REFERENCES users(id),
    status VARCHAR(50) NOT NULL DEFAULT 'IN_PROGRESS' CHECK (status IN ('DRAFT', 'IN_PROGRESS', 'NEEDS_REVIEW', 'CERTIFIED_COMPLIANT', 'REJECTED')),
    notes TEXT,
    responses_snapshot JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_assessments_tenant ON compliance_assessments(tenant_id);
CREATE INDEX IF NOT EXISTS idx_assessments_model ON compliance_assessments(model_id);
CREATE INDEX IF NOT EXISTS idx_assessments_risk ON compliance_assessments(risk_tier);

-- ------------------------------------------------------------------------------
-- 5. Detailed Question Answers (Granular Audit Records)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS assessment_answers (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    assessment_id UUID NOT NULL REFERENCES compliance_assessments(id) ON DELETE CASCADE,
    question_key VARCHAR(100) NOT NULL,
    section_name VARCHAR(100) NOT NULL, -- e.g., 'Article_5_Prohibitions', 'Annex_III_Classification', 'Data_Governance', 'Technical_Documentation'
    answer_value VARCHAR(50) NOT NULL, -- 'YES', 'NO', 'N/A', or custom value
    risk_weight INT NOT NULL DEFAULT 0,
    evidence_url TEXT,
    auditor_comment TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_answers_assessment ON assessment_answers(assessment_id);

-- ------------------------------------------------------------------------------
-- 6. Generated Official Compliance Reports
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS compliance_reports (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    assessment_id UUID NOT NULL REFERENCES compliance_assessments(id) ON DELETE CASCADE,
    report_number VARCHAR(100) UNIQUE NOT NULL, -- e.g., 'CG-EU-2026-78901'
    verification_hash VARCHAR(64) NOT NULL, -- SHA-256 verification hash
    status VARCHAR(50) NOT NULL DEFAULT 'OFFICIAL' CHECK (status IN ('DRAFT', 'OFFICIAL', 'REVOKED', 'SUPERSEDED')),
    executive_summary TEXT NOT NULL,
    remediation_roadmap JSONB NOT NULL DEFAULT '[]'::jsonb,
    pdf_storage_path TEXT,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (CURRENT_TIMESTAMP + INTERVAL '1 year')
);

CREATE INDEX IF NOT EXISTS idx_reports_tenant ON compliance_reports(tenant_id);
CREATE INDEX IF NOT EXISTS idx_reports_number ON compliance_reports(report_number);
CREATE INDEX IF NOT EXISTS idx_reports_hash ON compliance_reports(verification_hash);

-- ------------------------------------------------------------------------------
-- 7. SOC 2 Type II Immutable Audit Log (Cryptographically Chained)
-- ------------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    actor_id UUID REFERENCES users(id),
    actor_email VARCHAR(255) NOT NULL,
    action VARCHAR(100) NOT NULL, -- e.g., 'MODEL_REGISTERED', 'ASSESSMENT_COMPLETED', 'REPORT_ISSUED'
    resource_type VARCHAR(100) NOT NULL,
    resource_id VARCHAR(100) NOT NULL,
    ip_address VARCHAR(45) NOT NULL DEFAULT '127.0.0.1',
    user_agent TEXT,
    payload_changes JSONB NOT NULL DEFAULT '{}'::jsonb,
    previous_hash VARCHAR(64) NOT NULL, -- Chained hash for tamper detection
    current_hash VARCHAR(64) NOT NULL,  -- SHA256(previous_hash + id + action + payload + timestamp)
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX IF NOT EXISTS idx_audit_tenant_created ON audit_logs(tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_logs(action);

-- ------------------------------------------------------------------------------
-- 8. PostgreSQL Row-Level Security (RLS) Policies (Enterprise Tenant Isolation)
-- ------------------------------------------------------------------------------
ALTER TABLE ai_models ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance_assessments ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;

-- Note: In production, app sets 'SET LOCAL app.current_tenant_id = :tenant_id;'
-- For illustration of Tier-1 Enterprise RLS policy:
-- CREATE POLICY tenant_isolation_models ON ai_models
--     USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);
-- CREATE POLICY tenant_isolation_assessments ON compliance_assessments
--     USING (tenant_id = NULLIF(current_setting('app.current_tenant_id', true), '')::UUID);
