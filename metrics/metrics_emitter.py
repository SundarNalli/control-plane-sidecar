"""
Governance Metrics Emitter for the AI Governance Control Plane.

Emits structured governance metrics after every LLM call. These metrics
feed observability dashboards, drift alerting, and regulatory reporting.

GOVERNANCE NOTE: Operational metrics are the bridge between governance
policy and continuous assurance. Without them, governance is a point-in-time
audit rather than a continuous control.

Metrics wiring to governance frameworks:
  - NIST AI RMF MAP-5.2 / MEASURE-1.1: AI risk monitoring and measurement
  - ISO 42001 A.10.1: Monitoring and measurement of AI system performance
  - SR 11-7: Ongoing model performance monitoring
  - EU AI Act Art. 9(7): Post-market monitoring for high-risk AI

In production, swap the FileMetricsBackend for:
  - Prometheus PushGateway (operational monitoring)
  - Datadog / Grafana (dashboarding)
  - AWS CloudWatch / Azure Monitor (cloud-native)
  - Splunk (SIEM integration for compliance teams)
"""

from __future__ import annotations

import json
import os
import uuid
from collections import defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

from core.models import GovernanceMetrics, GovernedResponse


class MetricsEmitter:
    """
    Emits governance metrics to a JSONL metrics store and maintains
    an in-memory rolling window for real-time reporting.

    Metrics exposed:
      - governance_action_rate: breakdown of PASS / REDACT / BLOCK
      - pii_detection_rate: fraction of calls with PII detected
      - confidence_pass_rate: fraction meeting confidence threshold
      - policy_violation_rate: fraction with ≥1 policy violation
      - avg_latency_ms: mean end-to-end sidecar latency
      - block_rate_by_use_case: BLOCK rate per use_case
    """

    def __init__(self, metrics_dir: str | None = None, window_size: int = 1000):
        self.metrics_dir = Path(metrics_dir or os.getenv("LOG_DIR", "logs"))
        self.metrics_dir.mkdir(parents=True, exist_ok=True)
        self.metrics_file = self.metrics_dir / "governance_metrics.jsonl"
        self.window_size = window_size

        # Rolling window — capped at window_size entries
        self._window: list[GovernanceMetrics] = []

    # ------------------------------------------------------------------
    # Emit
    # ------------------------------------------------------------------

    def emit(self, governed: GovernedResponse) -> GovernanceMetrics:
        """
        Derive and emit metrics from a governed LLM call.

        Called by the gateway after every call completes — regardless of
        governance_action outcome. This ensures the metrics stream is
        complete and not biased by blocked calls being excluded.
        """
        metrics = GovernanceMetrics(
            request_id=governed.request_id,
            use_case=governed.original_request.use_case,
            caller_id=governed.original_request.caller_id,
            model=governed.llm_response.model,
            governance_action=governed.governance_action,
            pii_detected=governed.pii_result.pii_detected,
            pii_entity_count=len(governed.pii_result.findings),
            policy_violations=len(governed.policy_result.violations),
            confidence_score=governed.policy_result.confidence_score,
            confidence_passed=governed.policy_result.confidence_passed,
            total_latency_ms=governed.total_latency_ms,
            timestamp=datetime.utcnow(),
        )

        self._append_to_window(metrics)
        self._write_to_file(metrics)

        return metrics

    # ------------------------------------------------------------------
    # Aggregate reporting
    # ------------------------------------------------------------------

    def summary(self) -> dict[str, Any]:
        """
        Compute aggregate governance metrics over the rolling window.

        Returns a dict suitable for dashboard rendering or alert evaluation.
        """
        if not self._window:
            return {"error": "No metrics in window"}

        n = len(self._window)
        actions = defaultdict(int)
        pii_count = 0
        confidence_pass = 0
        violation_count = 0
        latencies = []
        block_by_use_case: dict[str, int] = defaultdict(int)
        calls_by_use_case: dict[str, int] = defaultdict(int)

        for m in self._window:
            actions[m.governance_action] += 1
            if m.pii_detected:
                pii_count += 1
            if m.confidence_passed:
                confidence_pass += 1
            if m.policy_violations > 0:
                violation_count += 1
            latencies.append(m.total_latency_ms)
            calls_by_use_case[m.use_case] += 1
            if m.governance_action == "BLOCK":
                block_by_use_case[m.use_case] += 1

        block_rate_by_use_case = {
            uc: round(block_by_use_case[uc] / calls_by_use_case[uc], 4)
            for uc in calls_by_use_case
        }

        return {
            "window_size": n,
            "governance_action_counts": dict(actions),
            "block_rate": round(actions["BLOCK"] / n, 4),
            "redact_rate": round(actions["REDACT"] / n, 4),
            "pass_rate": round(actions["PASS"] / n, 4),
            "pii_detection_rate": round(pii_count / n, 4),
            "confidence_pass_rate": round(confidence_pass / n, 4),
            "policy_violation_rate": round(violation_count / n, 4),
            "avg_latency_ms": round(sum(latencies) / n, 2),
            "p95_latency_ms": round(sorted(latencies)[int(n * 0.95)], 2) if n >= 20 else None,
            "block_rate_by_use_case": block_rate_by_use_case,
            "computed_at": datetime.utcnow().isoformat() + "Z",
        }

    def alert_on_block_rate(self, threshold: float = 0.10) -> bool:
        """
        Returns True if block rate exceeds threshold.

        GOVERNANCE NOTE: A rising block rate is a leading indicator that
        either (a) the LLM is drifting toward policy-violating outputs,
        or (b) the policy rules are misconfigured. Both require immediate
        investigation. Aligns with NIST AI RMF IMPROVE-1.1.
        """
        s = self.summary()
        if "error" in s:
            return False
        return s["block_rate"] > threshold

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    def _append_to_window(self, metrics: GovernanceMetrics) -> None:
        self._window.append(metrics)
        if len(self._window) > self.window_size:
            self._window.pop(0)

    def _write_to_file(self, metrics: GovernanceMetrics) -> None:
        record = {
            "metric_id": str(uuid.uuid4()),
            "request_id": metrics.request_id,
            "use_case": metrics.use_case,
            "caller_id": metrics.caller_id,
            "model": metrics.model,
            "governance_action": metrics.governance_action,
            "pii_detected": metrics.pii_detected,
            "pii_entity_count": metrics.pii_entity_count,
            "policy_violations": metrics.policy_violations,
            "confidence_score": metrics.confidence_score,
            "confidence_passed": metrics.confidence_passed,
            "total_latency_ms": metrics.total_latency_ms,
            "timestamp": metrics.timestamp.isoformat() + "Z",
        }
        with self.metrics_file.open("a") as f:
            f.write(json.dumps(record) + "\n")
