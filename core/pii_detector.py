"""
PII Detection Engine for the AI Governance Control Plane.

Scans LLM output for personally identifiable information and returns
both a findings report and a redacted version of the text.

GOVERNANCE NOTE: PII detection runs on every LLM response *before* the
output is returned to the caller. This satisfies:
  - NIST AI RMF MEASURE-2.5 (privacy risk measurement)
  - ISO 42001 A.8.4 (personal data in AI systems)
  - GLBA Safeguards Rule (financial services PII handling)
  - GDPR Art. 25 (data protection by design)

In production, replace the regex patterns with a dedicated NER model
(e.g., spaCy, AWS Comprehend, Azure AI Language) for higher recall.
The interface contract remains identical — swap the _scan_* methods.
"""

from __future__ import annotations

import re
import time
import uuid
from datetime import datetime

from core.models import PIIDetectionResult, PIIFinding


# ---------------------------------------------------------------------------
# Compiled regex patterns for common financial-services PII types.
# Each pattern is intentionally conservative — false positives are safer
# than false negatives in a governance context.
# ---------------------------------------------------------------------------

_PII_PATTERNS: list[tuple[str, str, re.Pattern]] = [
    (
        "SSN",
        r"\b\d{3}-\d{2}-\d{4}\b",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    ),
    (
        "EMAIL",
        r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}",
        re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}"),
    ),
    (
        "PHONE",
        r"\b(\+?1[\s\-.]?)?\(?\d{3}\)?[\s\-.]?\d{3}[\s\-.]?\d{4}\b",
        re.compile(r"\b(\+?1[\s\-.]?)?\(?\d{3}\)?[\s\-.]?\d{3}[\s\-.]?\d{4}\b"),
    ),
    (
        "CREDIT_CARD",
        r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6011[0-9]{12})\b",
        re.compile(r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|6011[0-9]{12})\b"),
    ),
    (
        "ACCOUNT_NUMBER",
        r"\b(?:account|acct|acc)[\s#:]*\d{6,12}\b",
        re.compile(r"\b(?:account|acct|acc)[\s#:]*\d{6,12}\b", re.IGNORECASE),
    ),
    (
        "ROUTING_NUMBER",
        r"\brouting[\s#:]*\d{9}\b",
        re.compile(r"\brouting[\s#:]*\d{9}\b", re.IGNORECASE),
    ),
    (
        "DATE_OF_BIRTH",
        r"\b(?:dob|date of birth|born on|born:?)[\s:]*\d{1,2}[/\-]\d{1,2}[/\-]\d{2,4}\b",
        re.compile(
            r"\b(?:dob|date of birth|born on|born:?)[\s:]*\d{1,2}[/\-]\d{1,2}[/\-]\d{2,4}\b",
            re.IGNORECASE,
        ),
    ),
    (
        "PERSON_NAME",
        r"\b(?:Mr\.|Mrs\.|Ms\.|Dr\.)\s[A-Z][a-z]+(?:\s[A-Z][a-z]+){1,2}\b",
        re.compile(r"\b(?:Mr\.|Mrs\.|Ms\.|Dr\.)\s[A-Z][a-z]+(?:\s[A-Z][a-z]+){1,2}\b"),
    ),
    (
        "IP_ADDRESS",
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    ),
]


class PIIDetector:
    """
    Scans text for PII using regex patterns.

    Designed as a drop-in intercept layer — the same interface supports
    both the regex backend (default, no dependencies) and a production
    NER backend (override _scan_with_ner).
    """

    def __init__(self, redaction_char: str = "█"):
        self.redaction_char = redaction_char

    def scan(self, request_id: str, text: str) -> PIIDetectionResult:
        """
        Scan `text` for PII entities. Returns findings and a redacted copy.

        GOVERNANCE NOTE: The redacted_text field — not the original — is
        what the calling application receives. The original is retained
        only in the audit log (access-controlled).
        """
        start = time.time()
        findings: list[PIIFinding] = []

        for entity_type, _, pattern in _PII_PATTERNS:
            for match in pattern.finditer(text):
                findings.append(
                    PIIFinding(
                        entity_type=entity_type,
                        value=match.group(),  # stored in audit; redacted in output
                        start=match.start(),
                        end=match.end(),
                        confidence=0.90,     # regex match = high confidence
                    )
                )

        redacted_text = self._redact(text, findings)
        duration_ms = (time.time() - start) * 1000

        return PIIDetectionResult(
            request_id=request_id,
            findings=findings,
            redacted_text=redacted_text,
            pii_detected=len(findings) > 0,
            scan_duration_ms=round(duration_ms, 2),
            timestamp=datetime.utcnow(),
        )

    def _redact(self, text: str, findings: list[PIIFinding]) -> str:
        """
        Replace detected PII spans with [ENTITY_TYPE] markers.
        Processes in reverse order to preserve span offsets.
        """
        # Sort by start position descending to preserve offsets during replacement
        sorted_findings = sorted(findings, key=lambda f: f.start, reverse=True)
        result = text
        for finding in sorted_findings:
            replacement = f"[{finding.entity_type}]"
            result = result[: finding.start] + replacement + result[finding.end :]
        return result
