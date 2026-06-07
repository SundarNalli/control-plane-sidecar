"""
Immutable Audit Store for the AI Governance Control Plane.

Every LLM call — request, policy evaluation, PII scan, final action —
is recorded as a structured JSONL event. The store is append-only by design.

GOVERNANCE NOTE: Immutable audit logging is not optional in regulated AI.
It satisfies:
  - NIST AI RMF MANAGE-4.2: Logging for accountability and traceability
  - ISO 42001 A.9.1: Records and evidence for AI system oversight
  - EU AI Act Art. 12: Automatic logging for high-risk AI systems
  - SR 11-7: Model risk management audit trail requirements
  - FINRA Rule 4370: Business continuity and record-keeping

DO NOT add update or delete methods to this class. Immutability is a
regulatory requirement, not a design preference.
"""

from __future__ import annotations

import json
import os
import time
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from core.models import GovernedResponse


# ---------------------------------------------------------------------------
# Audit event types — mirrors NIST AI RMF documentation taxonomy
# ---------------------------------------------------------------------------
class EventType:
    LLM_REQUEST = "LLM_REQUEST"
    PII_SCAN = "PII_SCAN"
    POLICY_EVALUATION = "POLICY_EVALUATION"
    GOVERNANCE_ACTION = "GOVERNANCE_ACTION"
    METRICS_EMITTED = "METRICS_EMITTED"
    SIDECAR_ERROR = "SIDECAR_ERROR"


SCHEMA_VERSION = "1.0"
MAX_LOG_SIZE_BYTES = 10 * 1024 * 1024  # 10 MB rotation threshold


class AuditStore:
    """
    Append-only JSONL audit store.

    Each event is a single JSON line with a standardised envelope.
    File rotation occurs at MAX_LOG_SIZE_BYTES.
    """

    def __init__(self, log_dir: str | None = None):
        self.log_dir = Path(log_dir or os.getenv("LOG_DIR", "logs"))
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.log_file = self.log_dir / os.getenv("AUDIT_LOG_FILE", "audit_log.jsonl")

    # ------------------------------------------------------------------
    # Public write interface
    # ------------------------------------------------------------------

    def log_request(self, governed: GovernedResponse) -> None:
        """Log the inbound LLM request (prompt redacted for PII)."""
        self._write(
            event_type=EventType.LLM_REQUEST,
            claim_id=governed.request_id,
            payload={
                "model": governed.original_request.model,
                "use_case": governed.original_request.use_case,
                "caller_id": governed.original_request.caller_id,
                "prompt_length": len(governed.original_request.prompt),
                "temperature": governed.original_request.temperature,
                # GOVERNANCE NOTE: Full prompt is not stored by default — only
                # metadata. Storing raw prompts may itself be a PII risk.
                # Enable STORE_FULL_PROMPT=true only under a DLP-cleared policy.
                "prompt_stored": os.getenv("STORE_FULL_PROMPT", "false").lower() == "true",
            },
        )

    def log_pii_scan(self, governed: GovernedResponse) -> None:
        """Log PII scan results. Detected values are NOT stored — only entity types."""
        pii = governed.pii_result
        self._write(
            event_type=EventType.PII_SCAN,
            claim_id=governed.request_id,
            payload={
                "pii_detected": pii.pii_detected,
                "entity_count": len(pii.findings),
                # Store entity types only — never the actual PII values
                "entity_types": [f.entity_type for f in pii.findings],
                "scan_duration_ms": pii.scan_duration_ms,
            },
        )

    def log_policy_evaluation(self, governed: GovernedResponse) -> None:
        """Log policy evaluation outcome."""
        pol = governed.policy_result
        self._write(
            event_type=EventType.POLICY_EVALUATION,
            claim_id=governed.request_id,
            payload={
                "action": pol.action,
                "confidence_score": pol.confidence_score,
                "confidence_threshold": pol.confidence_threshold,
                "confidence_passed": pol.confidence_passed,
                "violation_count": len(pol.violations),
                "violations": [
                    {
                        "rule_id": v.rule_id,
                        "rule_name": v.rule_name,
                        "severity": v.severity,
                        "description": v.description,
                        # triggered_by is logged for audit — NOT returned to caller
                    }
                    for v in pol.violations
                ],
                "eval_duration_ms": pol.eval_duration_ms,
            },
        )

    def log_governance_action(self, governed: GovernedResponse) -> None:
        """Log the final governance action and response metadata."""
        self._write(
            event_type=EventType.GOVERNANCE_ACTION,
            claim_id=governed.request_id,
            payload={
                "governance_action": governed.governance_action,
                "model": governed.llm_response.model,
                "finish_reason": governed.llm_response.finish_reason,
                "prompt_tokens": governed.llm_response.prompt_tokens,
                "completion_tokens": governed.llm_response.completion_tokens,
                "total_latency_ms": governed.total_latency_ms,
                "use_case": governed.original_request.use_case,
                "caller_id": governed.original_request.caller_id,
            },
        )

    def log_error(self, request_id: str, error: str, context: dict[str, Any] | None = None) -> None:
        """Log sidecar errors without interrupting the audit stream."""
        self._write(
            event_type=EventType.SIDECAR_ERROR,
            claim_id=request_id,
            payload={
                "error": error,
                "context": context or {},
            },
        )

    def log_governed_call(self, governed: GovernedResponse) -> None:
        """Convenience: log all four audit events for a single governed call."""
        self.log_request(governed)
        self.log_pii_scan(governed)
        self.log_policy_evaluation(governed)
        self.log_governance_action(governed)

    # ------------------------------------------------------------------
    # Query interface
    # ------------------------------------------------------------------

    def get_audit_trail(self, request_id: str) -> list[dict[str, Any]]:
        """Return all audit events for a given request_id, chronological order."""
        events: list[dict[str, Any]] = []
        if not self.log_file.exists():
            return events
        with self.log_file.open("r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                    if event.get("request_id") == request_id:
                        events.append(event)
                except json.JSONDecodeError:
                    continue
        return sorted(events, key=lambda e: e.get("timestamp", ""))

    def get_recent_events(self, n: int = 50) -> list[dict[str, Any]]:
        """Return the last N audit events (all request IDs)."""
        events: list[dict[str, Any]] = []
        if not self.log_file.exists():
            return events
        with self.log_file.open("r") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return events[-n:]

    # ------------------------------------------------------------------
    # Internal write mechanics
    # ------------------------------------------------------------------

    def _write(self, event_type: str, claim_id: str, payload: dict[str, Any]) -> None:
        """Write a single audit event as a JSON line. Rotates file if needed."""
        self._rotate_if_needed()

        envelope = {
            "event_id": str(uuid.uuid4()),
            "event_type": event_type,
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "request_id": claim_id,
            "payload": payload,
            "schema_version": SCHEMA_VERSION,
        }

        # O_APPEND ensures atomicity on POSIX — each write is atomic up to PIPE_BUF
        with self.log_file.open("a") as f:
            f.write(json.dumps(envelope) + "\n")

    def _rotate_if_needed(self) -> None:
        """Rotate log file when it exceeds MAX_LOG_SIZE_BYTES."""
        if self.log_file.exists() and self.log_file.stat().st_size >= MAX_LOG_SIZE_BYTES:
            ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
            rotated = self.log_dir / f"audit_log_{ts}.jsonl"
            self.log_file.rename(rotated)
