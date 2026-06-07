# Architecture: AI Governance Control Plane

**Author:** Sundar Nalli · Enterprise AI Governance Architect  
**Version:** 1.0 · June 2026

---

## System Overview

The AI Governance Control Plane is a lightweight Python sidecar that intercepts every LLM call made by an application, applies a governance pipeline, and returns a controlled response. The calling application is unaware of governance internals — it sends a request and receives a governed output.

The sidecar pattern is architecturally significant: it centralises governance logic so that no individual application team can bypass, forget, or inconsistently implement policy. Governance becomes infrastructure, not convention.

---

## Component Responsibilities

**GovernanceGateway** is the entry point and orchestrator. It receives LLM requests from calling applications, routes them through the pipeline, and returns a `GovernedResponse`. It holds references to all other components and is the only component with knowledge of the full pipeline sequence. It is intentionally thin — it orchestrates but contains no governance logic itself.

**MockLLMClient** represents the upstream LLM provider (Anthropic, OpenAI, Azure OpenAI, Bedrock, etc.). In production this is replaced with a real API client. The client is deliberately policy-free — it simply executes the request and returns the raw response. This separation ensures governance is never delegated to or dependent on the LLM provider.

**PIIDetector** scans every LLM output for personally identifiable information using regex patterns (extensible to NER models). It returns both a findings report and a redacted copy of the output. PII values are logged to the audit store but never returned to the calling application. Scans run on every response regardless of use case.

**PolicyEngine** evaluates LLM responses against a configurable rule registry. Each rule is a function that inspects the request context and response text and returns a `PolicyViolation` if triggered. Rules are use-case-aware: a financial advice rule only fires on retail advisory use cases. The engine determines a governance action (PASS, REDACT, BLOCK) based on violation severity and confidence score.

**AuditStore** writes all governance events to an append-only JSONL file. It receives four events per call: LLM_REQUEST, PII_SCAN, POLICY_EVALUATION, and GOVERNANCE_ACTION. The store never exposes update or delete methods. File rotation occurs at 10MB. In production, the backend is replaced with a write-once object store (S3 with Object Lock, Azure Immutable Blob Storage) or a compliance-grade logging service.

**MetricsEmitter** derives governance metrics from each governed call and writes them to a JSONL metrics store while maintaining an in-memory rolling window for real-time reporting. It exposes `summary()` and `alert_on_block_rate()` for dashboard and alerting integration.

**GovernanceDashboard** is a Streamlit application that consumes the audit and metrics logs to provide real-time governance observability for risk and compliance teams. It displays KPIs, action distributions, policy violation breakdowns, and per-call audit trails.

---

## Data Flow

1. A calling application constructs an `LLMRequest` specifying the prompt, model, use_case, and caller_id.
2. The `GovernanceGateway.call()` method receives the request and starts the pipeline timer.
3. The gateway forwards the request to `MockLLMClient.call()`, which returns a raw `LLMResponse`.
4. `MockLLMClient.estimate_confidence()` derives a confidence score from response characteristics (in production: logprob calibration).
5. `PIIDetector.scan()` runs on the raw output text, returning a `PIIDetectionResult` with findings and a redacted copy.
6. `PolicyEngine.evaluate()` runs all applicable policy rules against the original (unredacted) output, returning a `PolicyEvaluationResult` with violations and an action.
7. The gateway determines `final_output`: blocked message if BLOCK, PII-redacted text if REDACT or PII detected, raw text if PASS.
8. A `GovernedResponse` is assembled with all pipeline artifacts.
9. `AuditStore.log_governed_call()` writes four JSONL events to the audit log.
10. `MetricsEmitter.emit()` writes governance metrics and updates the rolling window.
11. The `GovernedResponse` is returned to the calling application.

---

## The Sidecar Principle

The most important architectural decision is that governance lives in a sidecar, not in the LLM client or in individual application code. This means:

- **Centralised rules** — one policy registry, enforced on every call.
- **Non-bypassable** — applications cannot route around governance without removing the sidecar entirely (a detectable infrastructure change).
- **Provider-agnostic** — switching from GPT-4o to Claude or Llama does not require reimplementing governance.
- **Independently deployable** — governance rules can be updated without touching LLM integration code.
- **Observable** — every call produces an audit record and a metric.

Without the sidecar pattern, governance is an audit artefact (a policy document) rather than a runtime control. This is the gap most financial services AI programmes have not yet closed.

---

## Audit Log Schema

Every audit event has the following envelope structure:

```json
{
  "event_id": "<uuid4>",
  "event_type": "LLM_REQUEST | PII_SCAN | POLICY_EVALUATION | GOVERNANCE_ACTION | SIDECAR_ERROR",
  "timestamp": "<ISO8601>Z",
  "request_id": "<request identifier>",
  "schema_version": "1.0",
  "payload": {
    // event-type-specific fields
  }
}
```

`POLICY_EVALUATION` payload includes `action`, `confidence_score`, `confidence_threshold`, `confidence_passed`, `violation_count`, and a `violations` array with `rule_id`, `rule_name`, and `severity` per violation. The `triggered_by` field (the actual text that triggered the rule) is retained in the full audit record but never returned to the caller.

`PII_SCAN` payload includes `pii_detected`, `entity_count`, and `entity_types` (a list of entity type strings). Actual PII values are never stored — only their types and positions.

---

## Extension Points

**Replace mock LLM with real provider:** Subclass or replace `MockLLMClient` with a client that calls the Anthropic, OpenAI, or Azure OpenAI API. The `call()` method signature (`LLMRequest → LLMResponse`) is the only contract. Inject the real client into `GovernanceGateway.__init__()`.

**Replace regex PII with NER model:** Subclass `PIIDetector` and override `_scan_with_ner()`. Wire to spaCy, AWS Comprehend, or Azure AI Language. The `scan()` interface (`request_id, text → PIIDetectionResult`) does not change.

**Add policy rules:** Append a new `RuleFunc` to `RULE_REGISTRY` in `core/policy_engine.py`. Rules are stateless functions — they receive `(LLMRequest, response_text)` and return a `PolicyViolation | None`. New rules take effect on the next gateway call.

**Replace file audit store with cloud-native store:** Subclass `AuditStore` and override `_write()` to publish to an S3 bucket with Object Lock, an Azure Immutable Blob container, or a Kafka topic for SIEM ingestion. The public interface (`log_governed_call()`, `get_audit_trail()`) does not change.

**Replace in-memory metrics with Prometheus:** Replace `_write_to_file()` in `MetricsEmitter` with a `prometheus_client.Counter` / `Gauge` push. The `summary()` and `alert_on_block_rate()` interfaces remain unchanged for internal consumers.

**Add async support:** Wrap `GovernanceGateway.call()` in `asyncio.gather()` to run PII detection and policy evaluation concurrently, reducing sidecar latency overhead from ~serial to ~max(pii_latency, policy_latency).
