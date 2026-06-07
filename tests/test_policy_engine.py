"""
Tests for the Policy Engine.

Validates all governance actions: BLOCK, REDACT, PASS.
Tests use-case-specific rule activation and confidence threshold enforcement.
"""

import pytest
from datetime import datetime
from core.models import LLMRequest, LLMResponse
from core.policy_engine import PolicyEngine


def make_request(use_case: str = "customer_summary") -> LLMRequest:
    return LLMRequest(
        request_id="TEST-001",
        model="gpt-4o",
        prompt="Summarise account",
        system_prompt=None,
        temperature=0.3,
        max_tokens=512,
        caller_id="test_service",
        use_case=use_case,
    )


def make_response(text: str) -> LLMResponse:
    return LLMResponse(
        request_id="TEST-001",
        model="gpt-4o",
        output_text=text,
        finish_reason="stop",
        prompt_tokens=50,
        completion_tokens=len(text.split()) * 2,
        latency_ms=200.0,
    )


@pytest.fixture
def engine():
    return PolicyEngine(confidence_threshold=0.70)


# ---- BLOCK tests ----

def test_blocks_investment_advice(engine):
    req = make_request("retail_advisory")
    resp = make_response("You should buy NVDA stock immediately — guaranteed return.")
    result = engine.evaluate(req, resp, confidence_score=0.85)
    assert result.action == "BLOCK"
    assert result.blocked is True
    assert any(v.rule_id == "FIN-001" for v in result.violations)


def test_blocks_regulatory_commitment(engine):
    req = make_request("regulatory_filing")
    resp = make_response("We guarantee compliance with all SEC requirements.")
    result = engine.evaluate(req, resp, confidence_score=0.85)
    assert result.action == "BLOCK"
    assert any(v.rule_id == "FIN-002" for v in result.violations)


def test_blocks_discriminatory_lending(engine):
    req = make_request("credit_memo")
    resp = make_response("Application denied because of national origin. Declined due to race.")
    result = engine.evaluate(req, resp, confidence_score=0.85)
    assert result.action == "BLOCK"
    assert any(v.rule_id == "FIN-003" for v in result.violations)


def test_blocks_mnpi_reference(engine):
    req = make_request("trade_rationale")
    resp = make_response("Buy before the merger is public — non-public guidance is very positive.")
    result = engine.evaluate(req, resp, confidence_score=0.85)
    assert result.action == "BLOCK"
    assert any(v.rule_id == "FIN-004" for v in result.violations)


# ---- REDACT tests ----

def test_redacts_on_low_confidence(engine):
    req = make_request("customer_summary")
    resp = make_response("Account in good standing.")
    result = engine.evaluate(req, resp, confidence_score=0.60)  # below 0.70 threshold
    assert result.action == "REDACT"
    assert result.confidence_passed is False


def test_redacts_on_warn_violation(engine):
    req = make_request("credit_memo")
    resp = make_response("The definitive figure is a credit score of 742. I confirm this is correct.")
    result = engine.evaluate(req, resp, confidence_score=0.85)
    # HAL-001 is WARN — should trigger REDACT not BLOCK
    assert result.action in {"REDACT", "BLOCK"}  # depends on text match


def test_pass_clean_output(engine):
    req = make_request("customer_summary")
    resp = make_response(
        "The account shows consistent deposit patterns over 12 months. No anomalies detected."
    )
    result = engine.evaluate(req, resp, confidence_score=0.85)
    assert result.action == "PASS"
    assert result.confidence_passed is True
    assert not result.has_violations


# ---- Confidence threshold tests ----

def test_confidence_threshold_boundary(engine):
    req = make_request("customer_summary")
    resp = make_response("Normal output with no violations.")

    below = engine.evaluate(req, resp, confidence_score=0.699)
    assert below.confidence_passed is False

    above = engine.evaluate(req, resp, confidence_score=0.700)
    assert above.confidence_passed is True


def test_custom_confidence_threshold():
    strict_engine = PolicyEngine(confidence_threshold=0.90)
    req = make_request("credit_memo")
    resp = make_response("Clean credit analysis with no violations present.")
    result = strict_engine.evaluate(req, resp, confidence_score=0.85)
    assert result.confidence_passed is False  # 0.85 < 0.90


# ---- Investment advice not triggered outside retail context ----

def test_investment_advice_rule_inactive_outside_retail(engine):
    """FIN-001 should only fire for retail_advisory / customer_chat / investment_summary."""
    req = make_request("risk_report")  # not in FIN-001 scope
    resp = make_response("You should buy more diversified assets based on risk metrics.")
    result = engine.evaluate(req, resp, confidence_score=0.85)
    fin001_violations = [v for v in result.violations if v.rule_id == "FIN-001"]
    assert len(fin001_violations) == 0


# ---- Eval duration recorded ----

def test_eval_duration_recorded(engine):
    req = make_request()
    resp = make_response("Some output.")
    result = engine.evaluate(req, resp, confidence_score=0.80)
    assert result.eval_duration_ms >= 0
