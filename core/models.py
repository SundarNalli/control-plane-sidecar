"""
Core data models for the AI Governance Control Plane.

All data transfer objects are defined here as dataclasses, ensuring
type safety and a single source of truth across the sidecar pipeline.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional


@dataclass
class LLMRequest:
    """Represents an inbound LLM call intercepted by the governance gateway."""
    request_id: str
    model: str
    prompt: str
    system_prompt: Optional[str]
    temperature: float
    max_tokens: int
    caller_id: str          # service/user originating the call
    use_case: str           # e.g. "customer_summary", "credit_memo", "trade_rationale"
    timestamp: datetime = field(default_factory=datetime.utcnow)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class LLMResponse:
    """Raw response from the upstream LLM provider."""
    request_id: str
    model: str
    output_text: str
    finish_reason: str      # "stop", "length", "content_filter"
    prompt_tokens: int
    completion_tokens: int
    latency_ms: float
    timestamp: datetime = field(default_factory=datetime.utcnow)


@dataclass
class PIIFinding:
    """A single PII entity detected in LLM output."""
    entity_type: str        # "PERSON", "EMAIL", "PHONE", "SSN", "ACCOUNT_NUMBER", "ADDRESS"
    value: str              # the detected value (redacted in logs)
    start: int
    end: int
    confidence: float


@dataclass
class PIIDetectionResult:
    """Aggregate PII scan result for an LLM output."""
    request_id: str
    findings: list[PIIFinding]
    redacted_text: str      # output with PII replaced by [ENTITY_TYPE]
    pii_detected: bool
    scan_duration_ms: float
    timestamp: datetime = field(default_factory=datetime.utcnow)


@dataclass
class PolicyViolation:
    """A single policy rule violation."""
    rule_id: str
    rule_name: str
    severity: str           # "BLOCK", "WARN", "LOG"
    description: str
    triggered_by: str       # snippet or signal that triggered the rule


@dataclass
class PolicyEvaluationResult:
    """Result of running all policy rules against an LLM response."""
    request_id: str
    violations: list[PolicyViolation]
    action: str             # "PASS", "REDACT", "BLOCK"
    confidence_score: float
    confidence_threshold: float
    confidence_passed: bool
    eval_duration_ms: float
    timestamp: datetime = field(default_factory=datetime.utcnow)

    @property
    def blocked(self) -> bool:
        return self.action == "BLOCK"

    @property
    def has_violations(self) -> bool:
        return len(self.violations) > 0


@dataclass
class GovernedResponse:
    """
    Final output from the governance sidecar — the response the calling
    application actually receives, post-policy enforcement.
    """
    request_id: str
    original_request: LLMRequest
    llm_response: LLMResponse
    pii_result: PIIDetectionResult
    policy_result: PolicyEvaluationResult
    final_output: str       # redacted/blocked text or pass-through
    governance_action: str  # "PASS", "REDACT", "BLOCK"
    total_latency_ms: float
    timestamp: datetime = field(default_factory=datetime.utcnow)


@dataclass
class GovernanceMetrics:
    """Snapshot metrics emitted after each governed call."""
    request_id: str
    use_case: str
    caller_id: str
    model: str
    governance_action: str
    pii_detected: bool
    pii_entity_count: int
    policy_violations: int
    confidence_score: float
    confidence_passed: bool
    total_latency_ms: float
    timestamp: datetime = field(default_factory=datetime.utcnow)
