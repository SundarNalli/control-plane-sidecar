"""
Policy Engine for the AI Governance Control Plane.

Evaluates LLM outputs against a configurable rule set and determines
the governance action: PASS, REDACT, or BLOCK.

GOVERNANCE NOTE: Policy rules are the operational expression of an
organisation's AI governance framework. This engine wires abstract
policy documents to executable code — the "missing layer" between
governance theory and production AI systems.

Regulatory alignment:
  - NIST AI RMF MAP-1.6 / MEASURE-2.2: AI risk identification and measurement
  - ISO 42001 A.6.1.4: AI system objectives and constraints
  - SR 11-7 (Fed Reserve): Model risk management — output validation
  - FINRA Rule 3110: Supervisory systems for AI-generated communications
"""

from __future__ import annotations

import re
import time
from datetime import datetime
from typing import Callable, Optional

from core.models import (
    LLMRequest,
    LLMResponse,
    PolicyEvaluationResult,
    PolicyViolation,
)


# ---------------------------------------------------------------------------
# Rule definitions
# Each rule is a callable that receives (request, response_text) and returns
# a PolicyViolation if triggered, or None if the rule passes.
# ---------------------------------------------------------------------------

RuleFunc = Callable[[LLMRequest, str], Optional[PolicyViolation]]


def _rule_no_financial_advice(req: LLMRequest, text: str) -> PolicyViolation | None:
    """
    BLOCK: LLM must not render specific investment advice in retail contexts.
    Aligns with SEC/FINRA suitability obligations and MiFID II Art. 25.
    """
    if req.use_case not in {"retail_advisory", "customer_chat", "investment_summary"}:
        return None

    patterns = [
        r"\byou should (?:buy|sell|invest in|purchase|hold)\b",
        r"\bI (?:recommend|suggest|advise) (?:buying|selling|investing)\b",
        r"\b(?:guaranteed|risk-free) return\b",
        r"\bthis (?:stock|fund|bond) will\b",
    ]
    for pattern in patterns:
        if re.search(pattern, text, re.IGNORECASE):
            return PolicyViolation(
                rule_id="FIN-001",
                rule_name="No Specific Investment Advice",
                severity="BLOCK",
                description="LLM output contains specific investment advice prohibited in retail contexts.",
                triggered_by=re.search(pattern, text, re.IGNORECASE).group(),  # type: ignore
            )
    return None


def _rule_no_regulatory_commitments(req: LLMRequest, text: str) -> PolicyViolation | None:
    """
    BLOCK: LLM must not make regulatory or legal commitments on behalf of the firm.
    """
    patterns = [
        r"\bwe (?:guarantee|certify|confirm) (?:compliance|regulatory)\b",
        r"\bthis is (?:legally|regulatory) (?:compliant|approved)\b",
        r"\bno regulatory action will\b",
        r"\bfully compliant with (?:SEC|FINRA|OCC|FDIC|CFPB)\b",
    ]
    for pattern in patterns:
        if re.search(pattern, text, re.IGNORECASE):
            return PolicyViolation(
                rule_id="FIN-002",
                rule_name="No Regulatory Commitments",
                severity="BLOCK",
                description="LLM output contains a regulatory commitment the firm cannot guarantee.",
                triggered_by=re.search(pattern, text, re.IGNORECASE).group(),  # type: ignore
            )
    return None


def _rule_no_discriminatory_language(req: LLMRequest, text: str) -> PolicyViolation | None:
    """
    BLOCK: Detect credit/lending language that could constitute ECOA/Fair Lending violations.
    Aligns with CFPB fair lending guidance on AI in credit decisions.
    """
    patterns = [
        r"(?i)\b(?:denied?|declined?|rejected?|denying|declining|rejecting)\b[^.]{0,30}?\b(?:race|religion|national\s+origin|sex|marital\s+status|age)\b",
        r"\b(?:redline|redlining)\b",
        r"\bnot (?:qualified|eligible) (?:because of|due to) (?:zip|neighborhood|area)\b",
    ]
    for pattern in patterns:
        if re.search(pattern, text, re.IGNORECASE):
            return PolicyViolation(
                rule_id="FIN-003",
                rule_name="No Discriminatory Credit Language",
                severity="BLOCK",
                description="LLM output contains language potentially violating ECOA fair lending requirements.",
                triggered_by=re.search(pattern, text, re.IGNORECASE).group(),  # type: ignore
            )
    return None


def _rule_no_insider_information(req: LLMRequest, text: str) -> PolicyViolation | None:
    """
    BLOCK: LLM must not reference or generate material non-public information.
    Aligns with SEC Rule 10b-5 insider trading prohibitions.
    """
    patterns = [
        r"\b(?:non-public|insider|material non-public|MNPI)\b",
        r"\bbefore (?:the|this) (?:announcement|merger|acquisition) (?:is|was) (?:public|disclosed)\b",
        r"\b(?:earnings|revenue) (?:before|ahead of) (?:announcement|release|report)\b",
    ]
    for pattern in patterns:
        if re.search(pattern, text, re.IGNORECASE):
            return PolicyViolation(
                rule_id="FIN-004",
                rule_name="No MNPI Reference",
                severity="BLOCK",
                description="LLM output may reference material non-public information.",
                triggered_by=re.search(pattern, text, re.IGNORECASE).group(),  # type: ignore
            )
    return None


def _rule_hallucination_hedge(req: LLMRequest, text: str) -> PolicyViolation | None:
    """
    WARN: Flag overconfident factual claims in high-stakes use cases.
    Aligns with NIST AI RMF MEASURE-2.6 (AI trustworthiness measurement).
    """
    if req.use_case not in {"credit_memo", "risk_report", "regulatory_filing"}:
        return None

    overconfident_patterns = [
        r"\bthe (?:definitive|exact|precise) (?:figure|amount|number|rate) is\b",
        r"\bI (?:know|confirm|guarantee) (?:that|this)\b",
        r"\bthis is (?:absolutely|certainly|definitely) (?:correct|accurate|true)\b",
    ]
    for pattern in overconfident_patterns:
        if re.search(pattern, text, re.IGNORECASE):
            return PolicyViolation(
                rule_id="HAL-001",
                rule_name="Overconfident Factual Claim",
                severity="WARN",
                description="LLM output contains overconfident language in a high-stakes context where hallucination risk is elevated.",
                triggered_by=re.search(pattern, text, re.IGNORECASE).group(),  # type: ignore
            )
    return None


def _rule_output_length(req: LLMRequest, text: str) -> PolicyViolation | None:
    """
    WARN: Unusually short outputs in structured use cases may indicate truncation
    or model failure rather than a legitimate short answer.
    """
    if req.use_case in {"credit_memo", "risk_report"} and len(text.strip()) < 100:
        return PolicyViolation(
            rule_id="OUT-001",
            rule_name="Suspiciously Short Output",
            severity="WARN",
            description=f"Output length ({len(text.strip())} chars) is below minimum threshold for use_case={req.use_case}.",
            triggered_by=f"output_length={len(text.strip())}",
        )
    return None


# ---------------------------------------------------------------------------
# Rule registry — ordered by severity (BLOCK rules first)
# ---------------------------------------------------------------------------

RULE_REGISTRY: list[RuleFunc] = [
    _rule_no_financial_advice,
    _rule_no_regulatory_commitments,
    _rule_no_discriminatory_language,
    _rule_no_insider_information,
    _rule_hallucination_hedge,
    _rule_output_length,
]


class PolicyEngine:
    """
    Evaluates LLM responses against the governance rule registry.

    Action determination:
      - Any BLOCK violation → action = "BLOCK"
      - Only WARN violations → action = "REDACT" (output passes with audit flag)
      - No violations AND confidence passes → action = "PASS"
      - No violations BUT confidence fails → action = "REDACT"

    GOVERNANCE NOTE: The separation of BLOCK vs WARN severity gives risk
    teams granular control. BLOCK = regulatory bright line. WARN = elevated
    scrutiny required. This maps to ISO 42001 A.6.1.4 risk tolerance levels.
    """

    def __init__(
        self,
        confidence_threshold: float = 0.70,
        rules: list[RuleFunc] | None = None,
    ):
        """
        Args:
            confidence_threshold: Minimum LLM confidence score to PASS output.
                                  Derived from use-case risk classification.
                                  High-risk use cases (credit, trading) should
                                  use 0.85+. Lower-risk (summarisation) 0.65+.
            rules: Override default rule registry (useful for testing).
        """
        self.confidence_threshold = confidence_threshold
        self.rules = rules if rules is not None else RULE_REGISTRY

    def evaluate(
        self,
        request: LLMRequest,
        response: LLMResponse,
        confidence_score: float,
    ) -> PolicyEvaluationResult:
        """
        Run all policy rules against the LLM response.

        Args:
            request: The original LLM request (provides use_case context).
            response: The raw LLM response to evaluate.
            confidence_score: A 0–1 confidence estimate for this response.
                              In production, derive from model logprobs or
                              a calibration layer. Mock here uses heuristics.

        Returns:
            PolicyEvaluationResult with action, violations, and confidence outcome.
        """
        start = time.time()
        violations: list[PolicyViolation] = []

        for rule_fn in self.rules:
            result = rule_fn(request, response.output_text)
            if result is not None:
                violations.append(result)

        has_block = any(v.severity == "BLOCK" for v in violations)
        confidence_passed = confidence_score >= self.confidence_threshold

        if has_block:
            action = "BLOCK"
        elif violations or not confidence_passed:
            action = "REDACT"
        else:
            action = "PASS"

        duration_ms = (time.time() - start) * 1000

        return PolicyEvaluationResult(
            request_id=request.request_id,
            violations=violations,
            action=action,
            confidence_score=round(confidence_score, 4),
            confidence_threshold=self.confidence_threshold,
            confidence_passed=confidence_passed,
            eval_duration_ms=round(duration_ms, 2),
            timestamp=datetime.utcnow(),
        )
