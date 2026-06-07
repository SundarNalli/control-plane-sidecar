"""
Tests for PII Detector.

Validates detection accuracy, redaction correctness, and that PII
values are not leaked into the findings summary.
"""

import pytest
from core.pii_detector import PIIDetector


@pytest.fixture
def detector():
    return PIIDetector()


def test_detects_ssn(detector):
    text = "Customer SSN is 123-45-6789 on file."
    result = detector.scan("REQ-001", text)
    assert result.pii_detected is True
    entity_types = [f.entity_type for f in result.findings]
    assert "SSN" in entity_types


def test_detects_email(detector):
    text = "Please reach out to john.doe@example.com for details."
    result = detector.scan("REQ-002", text)
    assert result.pii_detected is True
    assert any(f.entity_type == "EMAIL" for f in result.findings)


def test_detects_phone(detector):
    text = "Call us at 555-867-5309 to speak with a representative."
    result = detector.scan("REQ-003", text)
    assert result.pii_detected is True
    assert any(f.entity_type == "PHONE" for f in result.findings)


def test_detects_credit_card(detector):
    text = "Card ending in 4111111111111111 was charged."
    result = detector.scan("REQ-004", text)
    assert result.pii_detected is True
    assert any(f.entity_type == "CREDIT_CARD" for f in result.findings)


def test_redaction_replaces_pii(detector):
    text = "Email john@example.com for info."
    result = detector.scan("REQ-005", text)
    assert "john@example.com" not in result.redacted_text
    assert "[EMAIL]" in result.redacted_text


def test_no_pii_clean_text(detector):
    text = "The quarterly earnings report shows revenue growth of 12% YoY."
    result = detector.scan("REQ-006", text)
    assert result.pii_detected is False
    assert len(result.findings) == 0
    assert result.redacted_text == text


def test_multiple_pii_entities(detector):
    text = "Mr. John Smith, SSN 987-65-4321, email: jsmith@bank.com, phone: 212-555-1234"
    result = detector.scan("REQ-007", text)
    assert result.pii_detected is True
    assert len(result.findings) >= 3


def test_redacted_text_has_no_original_pii(detector):
    ssn = "987-65-4321"
    email = "jsmith@bank.com"
    text = f"SSN: {ssn}, email: {email}"
    result = detector.scan("REQ-008", text)
    assert ssn not in result.redacted_text
    assert email not in result.redacted_text


def test_scan_duration_recorded(detector):
    text = "Some generic text."
    result = detector.scan("REQ-009", text)
    assert result.scan_duration_ms >= 0


def test_request_id_propagated(detector):
    text = "Hello world."
    result = detector.scan("REQ-UNIQUE-123", text)
    assert result.request_id == "REQ-UNIQUE-123"
