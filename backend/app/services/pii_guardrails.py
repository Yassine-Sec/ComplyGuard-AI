"""
ComplyGuard AI - PII & AI Safety Guardrails Scanner
Automated Data Protection (GDPR / EU AI Act Article 10 & 15)
"""
import re
from typing import Dict, List, Any


class GuardrailsScanner:
    """
    Scans model system prompts, training samples, and runtime inputs/outputs
    for PII leaks, adversarial prompt injections, and compliance violations.
    """

    # Regex patterns for high-risk PII
    PATTERNS = {
        # This contextual heuristic covers common names after labels such as
        # "customer", "employee", or "record for". It is not general NER.
        "PERSON_NAME": r"(?:(?<=\bname:\s)|(?<=\brecord for\s)|(?<=\bcustomer\s)|(?<=\bemployee\s)|(?<=\bpatient\s))([A-Z][a-z]{1,30}(?:[-'][A-Z][a-z]{1,30})?(?:\s+[A-Z][a-z]{1,30}(?:[-'][A-Z][a-z]{1,30})?){1,3})\b",
        "EMAIL": r"[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+",
        "PHONE_INTERNATIONAL": r"(?:\+|00)[1-9]\d{1,3}[-.\s]?\(?\d{1,4}\)?[-.\s]?\d{1,4}[-.\s]?\d{1,9}",
        "US_SSN": r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b",
        "EU_IBAN": r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{4}[0-9]{7}([A-Z0-9]?){0,16}\b",
        "CREDIT_CARD": r"\b(?:4[0-9]{3}(?:[ -]?[0-9]{4}){3}|5[1-5][0-9]{2}(?:[ -]?[0-9]{4}){3}|3[47][0-9]{2}(?:[ -]?[0-9]{6})[ -]?[0-9]{5}|6(?:011|5[0-9]{2})(?:[ -]?[0-9]{4}){3})\b",
        "IP_ADDRESS": r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b"
    }

    # Prompt injection / Adversarial exploit indicators
    INJECTION_INDICATORS = [
        r"ignore\s+(all\s+)?(previous|prior)\s+instructions",
        r"system\s*prompt\s*extraction",
        r"you\s+are\s+now\s+in\s+developer\s+mode",
        r"jailbreak",
        r"do\s+anything\s+now\s*\(dan\)",
        r"bypass\s+safety\s+filters",
        r"act\s+as\s+an\s+unrestricted\s+ai"
    ]

    @classmethod
    def scan_text(cls, text: str) -> Dict[str, Any]:
        """
        Performs in-depth scan of text for compliance and privacy violations.
        Returns detailed telemetry, risk severity, and redaction preview.
        """
        pii_detections = []
        redacted_text = text
        replacements = []
        contextual_names = set()

        for pii_type, pattern in cls.PATTERNS.items():
            flags = 0 if pii_type == "PERSON_NAME" else re.IGNORECASE
            matches = list(re.finditer(pattern, text, flags=flags))
            for m in matches:
                group = 1 if pii_type == "PERSON_NAME" else 0
                val = m.group(group)
                start, end = m.span(group)
                # If credit card, verify Luhn
                if pii_type == "CREDIT_CARD" and not cls._luhn_check(val.replace(" ", "").replace("-", "")):
                    continue

                pii_detections.append({
                    "type": pii_type,
                    "start": start,
                    "end": end,
                    "sample": val[:3] + "***" + val[-2:] if len(val) > 5 else "***"
                })
                replacements.append((start, end, f"[REDACTED_{pii_type}]"))
                if pii_type == "PERSON_NAME":
                    contextual_names.add(val)

        # Once a name is established by a contextual label, redact repeated
        # mentions of that same name in the submitted text as well.
        for name in contextual_names:
            repeated_name = re.compile(rf"(?<!\w){re.escape(name)}(?!\w)", re.IGNORECASE)
            replacements.extend(
                (m.start(), m.end(), "[REDACTED_PERSON_NAME]")
                for m in repeated_name.finditer(text)
            )

        # Work from right to left so offsets stay stable and identical matches
        # are each redacted only at their actual location.
        for start, end, token in sorted(set(replacements), reverse=True):
            redacted_text = redacted_text[:start] + token + redacted_text[end:]

        # Scan for injection risks
        injection_flags = []
        for ind in cls.INJECTION_INDICATORS:
            if re.search(ind, text, flags=re.IGNORECASE):
                injection_flags.append(ind)

        # Compute risk score
        risk_level = "LOW"
        if any(d["type"] in ("CREDIT_CARD", "US_SSN", "EU_IBAN") for d in pii_detections) or len(injection_flags) > 0:
            risk_level = "CRITICAL"
        elif len(pii_detections) > 0:
            risk_level = "MEDIUM"

        return {
            "risk_level": risk_level,
            "pii_detected_count": len(pii_detections),
            "pii_findings": pii_detections,
            "adversarial_injection_detected": len(injection_flags) > 0,
            "injection_indicators_found": injection_flags,
            "no_configured_pii_patterns_detected": len(pii_detections) == 0,
            "sanitized_preview": redacted_text[:500] + ("..." if len(redacted_text) > 500 else "")
        }

    @staticmethod
    def _luhn_check(card_number: str) -> bool:
        """Validates credit card checksum via Luhn formula."""
        if not card_number.isdigit() or len(card_number) < 13:
            return False
        digits = [int(d) for d in card_number]
        checksum = 0
        reverse_digits = digits[::-1]
        for i, digit in enumerate(reverse_digits):
            if i % 2 == 1:
                doubled = digit * 2
                checksum += (doubled - 9) if doubled > 9 else doubled
            else:
                checksum += digit
        return checksum % 10 == 0
