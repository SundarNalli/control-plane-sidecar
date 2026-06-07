"""
Governance Gateway — the central intercept point of the AI Control Plane.

The gateway is a sidecar: it wraps every LLM call with a governance pipeline
without the calling application needing to know governance exists.

Pipeline (executed synchronously per call):
  1. Receive LLM request from calling application
  2. Forward to LLM provider (mock in this implementation)
  3. Run PII detector on raw output
  4. Run policy engine on raw output + request context
  5. Determine final governance action (PASS / REDACT / BLOCK)
  6. Write four audit events to immutable audit store
  7. Emit governance metrics
  8. Return governed response to caller

GOVERNANCE NOTE: The sidecar pattern is architecturally significant.
It means governance is:
  (a) Centralised — one rule set, consistently applied
  (b) Non-bypassable — calling apps cannot route around it
  (c) Independently deployable — governance updates don't require LLM changes
  (d) Observable — every call generates an audit trail and metrics

This satisfies NIST AI RMF GOVERN-1.7 (accountability structures) and
ISO 42001 A.6.2.1 (AI system design controls).
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime

from audit.audit_store import AuditStore
from core.models import GovernedResponse, LLMRequest
from core.pii_detector import PIIDetector
from core.policy_engine import PolicyEngine
from gateway.llm_client import MockLLMClient
from metrics.metrics_emitter import MetricsEmitter


# ---------------------------------------------------------------------------
# Blocked response templates
# ---------------------------------------------------------------------------

_BLOCKED_MESSAGE = (
    "[GOVERNANCE BLOCK] This response has been blocked by the AI Governance Control Plane. "
    "The LLM output violated one or more policy rules. "
    "Reference your request ID for the audit trail: {request_id}"
)

_REDACTED_MESSAGE_SUFFIX = (
    "\n\n[GOVERNANCE NOTE] Portions of this response were redacted by the AI Governance "
    "Control Plane. PII or low-confidence content has been removed."
)


class GovernanceGateway:
    """
    AI Governance Control Plane — the sidecar that operationalises governance.

    Usage:
        gateway = GovernanceGateway()
        result = gateway.call(request)
        print(result.final_output)    # governed, safe output
        print(result.governance_action)  # PASS / REDACT / BLOCK
    """

    def __init__(
        self,
        llm_client: MockLLMClient | None = None,
        pii_detector: PIIDetector | None = None,
        policy_engine: PolicyEngine | None = None,
        audit_store: AuditStore | None = None,
        metrics_emitter: MetricsEmitter | None = None,
    ):
        """
        All components are injectable for testability.
        In production, wire these to your infrastructure via a DI container.
        """
        self.llm_client = llm_client or MockLLMClient()
        self.pii_detector = pii_detector or PIIDetector()
        self.policy_engine = policy_engine or PolicyEngine()
        self.audit_store = audit_store or AuditStore()
        self.metrics_emitter = metrics_emitter or MetricsEmitter()

    def call(self, request: LLMRequest) -> GovernedResponse:
        """
        Execute a governed LLM call through the full governance pipeline.

        Args:
            request: The LLM request from the calling application.

        Returns:
            GovernedResponse with final_output and full governance context.
            Calling applications should use final_output — never the raw
            LLM response directly.
        """
        pipeline_start = time.time()

        # ----------------------------------------------------------------
        # Step 1: Call the LLM provider
        # ----------------------------------------------------------------
        llm_response = self.llm_client.call(request)

        # ----------------------------------------------------------------
        # Step 2: Estimate confidence
        # ----------------------------------------------------------------
        confidence_score = self.llm_client.estimate_confidence(
            llm_response, request.use_case
        )

        # ----------------------------------------------------------------
        # Step 3: PII Detection
        # GOVERNANCE NOTE: PII is scanned BEFORE policy evaluation so that
        # the policy engine always sees the raw text — some policy rules
        # need the original content (e.g., detecting financial advice that
        # references a specific customer's name). The redacted text is what
        # leaves the sidecar, not the raw text.
        # ----------------------------------------------------------------
        pii_result = self.pii_detector.scan(request.request_id, llm_response.output_text)

        # ----------------------------------------------------------------
        # Step 4: Policy Evaluation (runs on original text for full signal)
        # ----------------------------------------------------------------
        policy_result = self.policy_engine.evaluate(
            request=request,
            response=llm_response,
            confidence_score=confidence_score,
        )

        # ----------------------------------------------------------------
        # Step 5: Determine final output
        # ----------------------------------------------------------------
        if policy_result.action == "BLOCK":
            final_output = _BLOCKED_MESSAGE.format(request_id=request.request_id)
            governance_action = "BLOCK"
        elif policy_result.action == "REDACT" or pii_result.pii_detected:
            # Use PII-redacted text; append governance note if policy-triggered
            final_output = pii_result.redacted_text
            if policy_result.action == "REDACT":
                final_output += _REDACTED_MESSAGE_SUFFIX
            governance_action = "REDACT"
        else:
            # PASS: no PII, no violations, confidence met
            final_output = llm_response.output_text
            governance_action = "PASS"

        total_latency_ms = (time.time() - pipeline_start) * 1000

        governed = GovernedResponse(
            request_id=request.request_id,
            original_request=request,
            llm_response=llm_response,
            pii_result=pii_result,
            policy_result=policy_result,
            final_output=final_output,
            governance_action=governance_action,
            total_latency_ms=round(total_latency_ms, 2),
            timestamp=datetime.utcnow(),
        )

        # ----------------------------------------------------------------
        # Step 6: Audit — write all events (non-blocking in production,
        # synchronous here for simplicity)
        # ----------------------------------------------------------------
        try:
            self.audit_store.log_governed_call(governed)
        except Exception as e:
            # GOVERNANCE NOTE: Audit failures must never silently suppress
            # the response — the call is returned with a degraded audit
            # state, which itself gets logged as a SIDECAR_ERROR.
            self.audit_store.log_error(
                request.request_id, f"Audit write failed: {e}", {"step": "log_governed_call"}
            )

        # ----------------------------------------------------------------
        # Step 7: Emit metrics
        # ----------------------------------------------------------------
        try:
            self.metrics_emitter.emit(governed)
        except Exception as e:
            self.audit_store.log_error(
                request.request_id, f"Metrics emit failed: {e}", {"step": "metrics_emit"}
            )

        return governed

    def make_request(
        self,
        prompt: str,
        use_case: str,
        caller_id: str,
        model: str = "gpt-4o",
        system_prompt: str | None = None,
        temperature: float = 0.3,
        max_tokens: int = 1024,
        metadata: dict | None = None,
    ) -> GovernedResponse:
        """
        Convenience constructor — build an LLMRequest and call the gateway.

        This is the primary entry point for applications integrating the sidecar.
        """
        request = LLMRequest(
            request_id=str(uuid.uuid4())[:8].upper(),
            model=model,
            prompt=prompt,
            system_prompt=system_prompt,
            temperature=temperature,
            max_tokens=max_tokens,
            caller_id=caller_id,
            use_case=use_case,
            metadata=metadata or {},
        )
        return self.call(request)
