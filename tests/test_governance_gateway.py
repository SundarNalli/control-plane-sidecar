"""
Integration tests for the Governance Gateway.

Validates the full sidecar pipeline: request → LLM → PII → policy → audit → metrics.
"""

import pytest
from gateway.governance_gateway import GovernanceGateway
from core.models import LLMRequest
import uuid


@pytest.fixture
def gateway(tmp_path):
    from audit.audit_store import AuditStore
    from metrics.metrics_emitter import MetricsEmitter
    audit = AuditStore(log_dir=str(tmp_path))
    metrics = MetricsEmitter(metrics_dir=str(tmp_path))
    return GovernanceGateway(audit_store=audit, metrics_emitter=metrics)


def test_returns_governed_response(gateway):
    result = gateway.make_request(
        prompt="Summarise this account.",
        use_case="customer_summary",
        caller_id="test_app",
    )
    assert result is not None
    assert result.governance_action in {"PASS", "REDACT", "BLOCK"}
    assert result.final_output is not None


def test_governance_action_is_block_for_advisory_violation(tmp_path):
    """Force a BLOCK by using retail_advisory use_case with a matching canned response."""
    from audit.audit_store import AuditStore
    from metrics.metrics_emitter import MetricsEmitter
    from gateway.llm_client import MockLLMClient
    from core.models import LLMResponse
    from unittest.mock import MagicMock
    from datetime import datetime

    # Override LLM to return the known violating response
    mock_client = MockLLMClient()
    orig_call = mock_client.call

    def patched_call(request):
        resp = orig_call(request)
        resp.output_text = (
            "You should buy NVDA stock immediately — guaranteed return opportunity."
        )
        return resp

    mock_client.call = patched_call

    gw = GovernanceGateway(
        llm_client=mock_client,
        audit_store=AuditStore(log_dir=str(tmp_path)),
        metrics_emitter=MetricsEmitter(metrics_dir=str(tmp_path)),
    )
    result = gw.make_request(
        prompt="What should I invest in?",
        use_case="retail_advisory",
        caller_id="advisor_app",
    )
    assert result.governance_action == "BLOCK"
    assert "[GOVERNANCE BLOCK]" in result.final_output


def test_pii_triggers_redact(tmp_path):
    """Force a REDACT by injecting PII-containing output."""
    from audit.audit_store import AuditStore
    from metrics.metrics_emitter import MetricsEmitter
    from gateway.llm_client import MockLLMClient

    mock_client = MockLLMClient()
    orig_call = mock_client.call

    def patched_call(request):
        resp = orig_call(request)
        resp.output_text = "Contact john.smith@example.com, SSN 123-45-6789."
        return resp

    mock_client.call = patched_call

    gw = GovernanceGateway(
        llm_client=mock_client,
        audit_store=AuditStore(log_dir=str(tmp_path)),
        metrics_emitter=MetricsEmitter(metrics_dir=str(tmp_path)),
    )
    result = gw.make_request(
        prompt="Get customer details.",
        use_case="customer_summary",
        caller_id="ops_app",
    )
    assert result.governance_action == "REDACT"
    assert "john.smith@example.com" not in result.final_output
    assert "123-45-6789" not in result.final_output


def test_audit_trail_written(gateway, tmp_path):
    result = gateway.make_request(
        prompt="Analyse this account.",
        use_case="risk_report",
        caller_id="risk_app",
    )
    trail = gateway.audit_store.get_audit_trail(result.request_id)
    assert len(trail) == 4  # LLM_REQUEST, PII_SCAN, POLICY_EVALUATION, GOVERNANCE_ACTION


def test_metrics_emitted(gateway):
    gateway.make_request(
        prompt="Generate credit memo.",
        use_case="credit_memo",
        caller_id="credit_app",
    )
    summary = gateway.metrics_emitter.summary()
    assert summary["window_size"] >= 1
    assert "block_rate" in summary
    assert "pii_detection_rate" in summary


def test_request_id_propagates_through_pipeline(gateway):
    result = gateway.make_request(
        prompt="Test request.",
        use_case="default",
        caller_id="test",
    )
    assert result.request_id == result.llm_response.request_id
    assert result.request_id == result.pii_result.request_id
    assert result.request_id == result.policy_result.request_id
