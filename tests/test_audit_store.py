"""
Tests for the Audit Store.

Validates append-only semantics, envelope structure, and audit trail retrieval.
"""

import json
import pytest
from datetime import datetime
from pathlib import Path

from audit.audit_store import AuditStore, SCHEMA_VERSION
from core.models import (
    GovernedResponse, LLMRequest, LLMResponse,
    PIIDetectionResult, PolicyEvaluationResult, GovernanceMetrics
)


def make_governed_response(request_id: str = "TEST-AUDIT-001") -> GovernedResponse:
    req = LLMRequest(
        request_id=request_id,
        model="gpt-4o",
        prompt="Summarise account",
        system_prompt=None,
        temperature=0.3,
        max_tokens=512,
        caller_id="test_service",
        use_case="customer_summary",
    )
    resp = LLMResponse(
        request_id=request_id,
        model="gpt-4o",
        output_text="Account in good standing.",
        finish_reason="stop",
        prompt_tokens=20,
        completion_tokens=10,
        latency_ms=150.0,
    )
    pii = PIIDetectionResult(
        request_id=request_id,
        findings=[],
        redacted_text="Account in good standing.",
        pii_detected=False,
        scan_duration_ms=1.5,
    )
    policy = PolicyEvaluationResult(
        request_id=request_id,
        violations=[],
        action="PASS",
        confidence_score=0.82,
        confidence_threshold=0.70,
        confidence_passed=True,
        eval_duration_ms=0.5,
    )
    return GovernedResponse(
        request_id=request_id,
        original_request=req,
        llm_response=resp,
        pii_result=pii,
        policy_result=policy,
        final_output="Account in good standing.",
        governance_action="PASS",
        total_latency_ms=200.0,
    )


@pytest.fixture
def store(tmp_path):
    return AuditStore(log_dir=str(tmp_path))


def test_log_event_writes_valid_json(store, tmp_path):
    governed = make_governed_response("REQ-001")
    store.log_governance_action(governed)

    log_file = tmp_path / "audit_log.jsonl"
    assert log_file.exists()
    lines = log_file.read_text().strip().split("\n")
    assert len(lines) == 1
    event = json.loads(lines[0])
    assert event["event_type"] == "GOVERNANCE_ACTION"


def test_envelope_has_required_fields(store):
    governed = make_governed_response("REQ-002")
    store.log_governance_action(governed)
    events = store.get_audit_trail("REQ-002")
    assert len(events) == 1
    event = events[0]
    for field in ["event_id", "event_type", "timestamp", "request_id", "schema_version", "payload"]:
        assert field in event, f"Missing required field: {field}"


def test_schema_version_correct(store):
    governed = make_governed_response("REQ-003")
    store.log_governance_action(governed)
    events = store.get_audit_trail("REQ-003")
    assert events[0]["schema_version"] == SCHEMA_VERSION


def test_append_only_multiple_writes(store, tmp_path):
    governed = make_governed_response("REQ-004")
    store.log_governed_call(governed)  # writes 4 events

    log_file = tmp_path / "audit_log.jsonl"
    lines = log_file.read_text().strip().split("\n")
    assert len(lines) == 4, f"Expected 4 events, got {len(lines)}"


def test_audit_trail_filters_by_request_id(store):
    g1 = make_governed_response("REQ-005")
    g2 = make_governed_response("REQ-006")
    store.log_governed_call(g1)
    store.log_governed_call(g2)

    trail = store.get_audit_trail("REQ-005")
    assert all(e["request_id"] == "REQ-005" for e in trail)
    assert len(trail) == 4


def test_audit_trail_chronological_order(store):
    governed = make_governed_response("REQ-007")
    store.log_governed_call(governed)
    trail = store.get_audit_trail("REQ-007")
    timestamps = [e["timestamp"] for e in trail]
    assert timestamps == sorted(timestamps)


def test_no_overwrite_on_second_write(store, tmp_path):
    g1 = make_governed_response("REQ-008")
    store.log_governance_action(g1)
    store.log_governance_action(g1)  # second write

    log_file = tmp_path / "audit_log.jsonl"
    lines = [l for l in log_file.read_text().strip().split("\n") if l]
    assert len(lines) == 2  # both events present, not overwritten


def test_get_recent_events(store):
    for i in range(5):
        g = make_governed_response(f"REQ-{i:03d}")
        store.log_governance_action(g)

    recent = store.get_recent_events(n=3)
    assert len(recent) == 3


def test_empty_trail_for_unknown_id(store):
    trail = store.get_audit_trail("REQ-NONEXISTENT")
    assert trail == []
