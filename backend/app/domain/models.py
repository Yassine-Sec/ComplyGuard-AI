"""
ComplyGuard AI - Demo Domain Models & Enums
"""
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Dict, List, Optional, Any
import uuid


class PlanTier(str, Enum):
    STARTER = "starter"
    PROFESSIONAL = "professional"
    ENTERPRISE = "enterprise"


class UserRole(str, Enum):
    OWNER = "owner"
    ADMIN = "admin"
    COMPLIANCE_OFFICER = "compliance_officer"
    DEVELOPER = "developer"
    AUDITOR_READONLY = "auditor_readonly"


class DeploymentType(str, Enum):
    CLOUD_API = "cloud_api"         # e.g. OpenAI / Anthropic
    SELF_HOSTED = "self_hosted"     # e.g. vLLM / Ollama on private cloud
    EDGE = "edge"                   # On-device or embedded
    HYBRID = "hybrid"


class DataClassification(str, Enum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    PII_REGULATED = "pii_regulated" # GDPR, HIPAA, COPPA sensitive


class ModelStatus(str, Enum):
    DRAFT = "draft"
    IN_ASSESSMENT = "in_assessment"
    COMPLIANT = "compliant"
    HIGH_RISK_FLAGGED = "high_risk_flagged"
    PROHIBITED = "prohibited"
    ARCHIVED = "archived"


class LifecycleStatus(str, Enum):
    DEVELOPMENT = "development"
    PILOT = "pilot"
    PRODUCTION = "production"
    PAUSED = "paused"
    RETIRED = "retired"


class RiskTier(str, Enum):
    UNACCEPTABLE = "UNACCEPTABLE"   # EU AI Act Article 5 (Prohibited)
    HIGH_RISK = "HIGH_RISK"         # EU AI Act Annex III (Strict Requirements)
    LIMITED_RISK = "LIMITED_RISK"   # Article 52 (Transparency obligations, e.g. chatbot)
    MINIMAL_RISK = "MINIMAL_RISK"   # Unregulated / Minimal burden


class ComplianceFramework(str, Enum):
    EU_AI_ACT = "EU_AI_ACT"
    ISO_42001 = "ISO_42001"
    NIST_AI_RMF = "NIST_AI_RMF"
    UNIFIED_COMPLIANCE = "UNIFIED_COMPLIANCE"


class AssessmentStatus(str, Enum):
    DRAFT = "DRAFT"
    IN_PROGRESS = "IN_PROGRESS"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    ASSESSED = "ASSESSED"
    REJECTED = "REJECTED"


@dataclass
class Tenant:
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    name: str = "New Workspace"
    slug: str = "workspace"
    plan_tier: PlanTier = PlanTier.STARTER
    stripe_customer_id: Optional[str] = None
    subscription_status: str = "trialing"
    stripe_subscription_id: Optional[str] = None
    trial_ends_at: Optional[str] = None
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class User:
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    email: str = ""
    full_name: str = ""
    password_hash: str = ""
    role: UserRole = UserRole.COMPLIANCE_OFFICER
    tenant_id: str = ""
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    is_verified: bool = False
    is_active: bool = True
    mfa_enabled: bool = False
    mfa_secret_ciphertext: Optional[str] = None
    mfa_last_step: int = -1


@dataclass
class AIModelRecord:
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    tenant_id: str = ""
    name: str = ""
    provider: str = "OpenAI"
    base_model_version: str = "gpt-4o"
    business_purpose: str = ""
    deployment_type: DeploymentType = DeploymentType.CLOUD_API
    data_classification: DataClassification = DataClassification.INTERNAL
    status: ModelStatus = ModelStatus.IN_ASSESSMENT
    lifecycle_status: LifecycleStatus = LifecycleStatus.DEVELOPMENT
    department: str = ""
    owner_user_id: str = ""
    data_sources: List[str] = field(default_factory=list)
    deployment_context: str = ""
    human_oversight: str = ""
    last_review_date: Optional[str] = None
    last_assessment_at: Optional[str] = None
    vendor_risk_score: int = 25
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class QuestionItem:
    key: str
    section: str
    question_text: str
    guidance_notes: str
    regulatory_article: str
    is_prohibition_check: bool = False
    is_annex_iii_check: bool = False


@dataclass
class AssessmentResult:
    assessment_id: str
    tenant_id: str
    model_id: str
    framework: ComplianceFramework
    risk_tier: RiskTier
    compliance_score: float
    eu_article_5_violation: bool
    eu_annex_iii_category: Optional[str]
    transparency_obligations_met: bool
    human_oversight_required: bool
    required_actions: List[str]
    missing_controls: List[Dict[str, str]]
    framework_mapping: Dict[str, Any]
    rule_engine_version: str = "eu-ai-act-screening-v1"
    matched_rules: List[Dict[str, str]] = field(default_factory=list)
    evaluated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class ComplianceReport:
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    report_number: str = ""
    tenant_id: str = ""
    assessment_id: str = ""
    model_name: str = ""
    risk_tier: RiskTier = RiskTier.MINIMAL_RISK
    compliance_score: float = 0.0
    verification_hash: str = ""
    executive_summary: str = ""
    remediation_roadmap: List[Dict[str, Any]] = field(default_factory=list)
    provider: str = ""
    model_version: str = ""
    report_version: int = 1
    assessment_version: str = "assessment-schema-v1"
    rule_engine_version: str = "eu-ai-act-screening-v1"
    source_catalog_id: str = ""
    source_revision: str = ""
    catalog_last_verified_at: Optional[str] = None
    catalog_review_status: str = "NOT_REVIEWED_BY_COUNSEL"
    created_by: Optional[str] = None
    reviewed_by: Optional[str] = None
    decision_reason: Optional[str] = None
    review_status: str = "PENDING_HUMAN_REVIEW"
    data_scope: str = "Configured questionnaire answers for the selected AI system."
    potentially_relevant_rules: List[Dict[str, str]] = field(default_factory=list)
    open_findings: List[Dict[str, Any]] = field(default_factory=list)
    limitations: List[str] = field(default_factory=list)
    issued_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


@dataclass
class AuditLogEntry:
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    tenant_id: str = ""
    actor_id: str = ""
    actor_email: str = ""
    action: str = ""
    resource_type: str = ""
    resource_id: str = ""
    ip_address: str = "127.0.0.1"
    payload_changes: Dict[str, Any] = field(default_factory=dict)
    previous_hash: str = "0" * 64
    current_hash: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
