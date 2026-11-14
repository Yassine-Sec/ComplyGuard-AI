"""
ComplyGuard AI - Executive Audit & Regulatory Report Generator
Produces printable summaries of the configured screening answers for human review.
"""
from datetime import datetime, timezone
import html
import random
import uuid
from typing import Dict, Any, List
from ..domain.models import AssessmentResult, ComplianceReport, RiskTier
from ..core.security import SecurityManager


class ReportGeneratorService:
    """Report formatting service; reports are not certifications or legal opinions."""

    @classmethod
    def generate_dossier(
        cls,
        assessment_result: AssessmentResult,
        model_name: str,
        provider: str,
        company_name: str
    ) -> ComplianceReport:
        """Synthesizes complete regulatory compliance report with cryptographic verification."""
        report_number = f"CG-EU-{datetime.now(timezone.utc).year}-{random.randint(10000, 99999)}"
        issued_at = datetime.now(timezone.utc).isoformat()

        # Build executive summary
        tier = assessment_result.risk_tier.value
        score = assessment_result.compliance_score

        if tier == "UNACCEPTABLE":
            exec_summary = (
                f"The answers supplied for '{model_name}' matched a configured Article 5 prohibited-practice rule. "
                f"This is a screening result from the demo rules engine, not a legal determination. Review the answers and "
                f"seek qualified legal advice before making a deployment decision."
            )
        elif tier == "HIGH_RISK":
            exec_summary = (
                f"The answers supplied for '{model_name}' matched the configured Annex III category "
                f"({assessment_result.eu_annex_iii_category}). The demo rules engine returned a questionnaire score of {score:.1f}/100. "
                f"Review the follow-up items with qualified counsel; this score is not a legal compliance rating."
            )
        elif tier == "LIMITED_RISK":
            exec_summary = (
                f"The supplied answers indicate a configured limited-risk transparency scenario for '{model_name}'. "
                f"The demo rules engine returned a questionnaire score of {score:.1f}/100. Confirm applicable obligations and notices with qualified counsel."
            )
        else:
            exec_summary = (
                f"No configured prohibited-practice or Annex III criteria matched for '{model_name}' based on the supplied answers. "
                f"The demo rules engine returned a questionnaire score of {score:.1f}/100. Other legal duties may still apply; this is not a compliance opinion."
            )

        # Build remediation roadmap
        remediation_items = []
        for i, req in enumerate(assessment_result.required_actions):
            remediation_items.append({
                "item_id": f"REM-{i+1:02d}",
                "action": req,
                "status": "OPEN"
            })

        # Generate cryptographic verification hash
        verification_hash = SecurityManager.generate_report_verification_hash(
            report_number=report_number,
            tenant_id=assessment_result.tenant_id,
            model_name=model_name,
            risk_tier=tier,
            compliance_score=score,
            issued_at=issued_at
        )

        return ComplianceReport(
            id=str(uuid.uuid4()),
            report_number=report_number,
            tenant_id=assessment_result.tenant_id,
            assessment_id=assessment_result.assessment_id,
            model_name=model_name,
            risk_tier=assessment_result.risk_tier,
            compliance_score=score,
            verification_hash=verification_hash,
            executive_summary=exec_summary,
            remediation_roadmap=remediation_items,
            issued_at=issued_at
        )

    @classmethod
    def render_printable_html(cls, report: ComplianceReport, company_name: str) -> str:
        """Renders an executive, pixel-perfect printable HTML audit report."""
        roadmap_rows = "".join([
            f"""<tr>
                <td style="padding: 10px; border-bottom: 1px solid #e4e4e7; font-weight: 600; font-size: 13px;">{html.escape(str(item['item_id']))}</td>
                <td style="padding: 10px; border-bottom: 1px solid #e4e4e7; font-size: 13px; color: #27272a;">{html.escape(str(item['action']))}</td>
                <td style="padding: 10px; border-bottom: 1px solid #e4e4e7; font-size: 12px; color: #15803d; font-weight: 600;">{item['status']}</td>
            </tr>"""
            for item in report.remediation_roadmap
        ])

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>ComplyGuard AI - Assessment Dossier #{html.escape(report.report_number)}</title>
    <style>
        @page {{ size: A4; margin: 20mm; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #09090b; background: #ffffff; line-height: 1.5; margin: 0; padding: 24px; }}
        .header {{ display: flex; justify-content: space-between; border-bottom: 2px solid #18181b; padding-bottom: 16px; margin-bottom: 24px; }}
        .badge {{ display: inline-block; padding: 4px 12px; border-radius: 6px; font-weight: 700; font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; }}
        .badge-HIGH_RISK {{ background: #fef2f2; color: #dc2626; border: 1px solid #fecaca; }}
        .badge-LIMITED_RISK {{ background: #fffbeb; color: #d97706; border: 1px solid #fef3c7; }}
        .badge-MINIMAL_RISK {{ background: #f0fdf4; color: #16a34a; border: 1px solid #bbf7d0; }}
        .badge-UNACCEPTABLE {{ background: #450a0a; color: #fecaca; }}
        .score-box {{ background: #f4f4f5; border: 1px solid #e4e4e7; border-radius: 8px; padding: 16px; text-align: center; }}
        .score-val {{ font-size: 38px; font-weight: 800; color: #09090b; line-height: 1; }}
        table {{ width: 100%; border-collapse: collapse; text-align: left; margin-top: 12px; }}
        th {{ background: #f4f4f5; padding: 10px; font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: #52525b; border-bottom: 2px solid #e4e4e7; }}
        .verification-footer {{ margin-top: 40px; padding: 16px; background: #fafafa; border: 1px dashed #d4d4d8; border-radius: 8px; font-family: monospace; font-size: 11px; color: #52525b; word-break: break-all; }}
    </style>
</head>
<body>
    <div class="header">
        <div>
            <h1 style="margin: 0; font-size: 24px; font-weight: 800; letter-spacing: -0.02em;">COMPLYGUARD AI</h1>
            <p style="margin: 4px 0 0 0; color: #71717a; font-size: 13px;">AI Governance Assessment · EU AI Act framework output · Not a certification or legal opinion</p>
        </div>
        <div style="text-align: right;">
            <div style="font-weight: 700; font-size: 14px;">Dossier #{html.escape(report.report_number)}</div>
            <div style="font-size: 12px; color: #71717a;">Issued: {report.issued_at[:10]} (UTC)</div>
        </div>
    </div>

    <div style="display: grid; grid-template-columns: 2fr 1fr; gap: 20px; margin-bottom: 24px;">
        <div style="background: #fafafa; border: 1px solid #e4e4e7; border-radius: 8px; padding: 16px;">
            <div style="font-size: 12px; color: #71717a; text-transform: uppercase; font-weight: 700;">Entity & AI System</div>
            <h2 style="margin: 6px 0 2px 0; font-size: 20px;">{html.escape(report.model_name)}</h2>
            <p style="margin: 0; font-size: 14px; color: #52525b;">Workspace: <strong>{html.escape(company_name)}</strong></p>
            <div style="margin-top: 12px;">
                <span class="badge badge-{html.escape(report.risk_tier.value)}">{html.escape(report.risk_tier.value.replace('_', ' '))}</span>
                <span style="font-size: 12px; color: #71717a; margin-left: 10px;">Regulation (EU) 2024/1689</span>
            </div>
        </div>
        <div class="score-box">
            <div style="font-size: 12px; color: #71717a; text-transform: uppercase; font-weight: 700; margin-bottom: 8px;">Questionnaire Score</div>
            <div class="score-val">{report.compliance_score:.1f}<span style="font-size: 20px; color: #71717a;">/100</span></div>
            <div style="font-size: 12px; color: #71717a; font-weight: 600; margin-top: 6px;">Weighted answers to configured control questions; not a legal compliance rating</div>
        </div>
    </div>

    <div style="margin-bottom: 24px;">
        <h3 style="font-size: 15px; font-weight: 700; border-bottom: 1px solid #e4e4e7; padding-bottom: 6px; margin-bottom: 10px;">1. Questionnaire Result</h3>
        <p style="font-size: 14px; line-height: 1.6; color: #3f3f46;">{html.escape(report.executive_summary)}</p>
    </div>

    <div style="margin-bottom: 24px;">
        <h3 style="font-size: 15px; font-weight: 700; border-bottom: 1px solid #e4e4e7; padding-bottom: 6px; margin-bottom: 10px;">2. Suggested next steps for review</h3>
        <table>
            <thead>
                <tr>
                    <th style="width: 10%;">ID</th>
                    <th style="width: 75%;">Suggested Next Step</th>
                    <th style="width: 15%;">Status</th>
                </tr>
            </thead>
            <tbody>
                {roadmap_rows}
            </tbody>
        </table>
    </div>

    <div class="verification-footer">
        <strong>CRYPTOGRAPHIC TAMPER-EVIDENT VERIFICATION</strong><br>
        SHA-256 Digest: {html.escape(report.verification_hash)}<br>
        Digest generated by this demo service. It does not certify regulatory compliance or SOC 2 status.
    </div>
</body>
</html>"""
