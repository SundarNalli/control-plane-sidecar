# Regulatory Mapping: AI Governance Control Plane

**Author:** Sundar Nalli · Enterprise AI Governance Architect  
**Version:** 1.0 · June 2026

This document maps each system component to specific regulatory controls across NIST AI RMF, ISO 42001, EU AI Act, SR 11-7, and financial services regulations.

---

## Component → Control Mapping

| Component | Control | NIST AI RMF | ISO 42001 | EU AI Act | Financial Services |
|---|---|---|---|---|---|
| GovernanceGateway (sidecar intercept) | Centralised AI accountability | GOVERN-1.7 | A.6.2.1 | Art. 9(1) | SR 11-7 §IV |
| PolicyEngine (output filtering) | AI output risk identification | MAP-1.6, MEASURE-2.2 | A.6.1.4 | Art. 9(2) | FINRA Rule 3110 |
| PolicyEngine (confidence threshold) | AI trustworthiness measurement | MEASURE-2.6 | A.8.1 | Art. 9(6) | SR 11-7 §V.C |
| PIIDetector (PII scan + redact) | Privacy risk measurement | MEASURE-2.5 | A.8.4 | Art. 10(5), GDPR Art. 25 | GLBA Safeguards Rule |
| AuditStore (immutable logging) | Logging and traceability | MANAGE-4.2 | A.9.1 | Art. 12 | SR 11-7 §V.D |
| MetricsEmitter (governance metrics) | AI risk monitoring | MAP-5.2, MEASURE-1.1 | A.10.1 | Art. 9(7) | SR 11-7 §V.E |
| MetricsEmitter (block rate alert) | Drift detection / IMPROVE | IMPROVE-1.1 | A.10.2 | Art. 9(7) | OCC 2011-12 |
| PolicyEngine (FIN-001: no investment advice) | Suitability and fair dealing | MEASURE-2.2 | A.6.1.4 | Art. 13 | FINRA Rule 2111, MiFID II Art. 25 |
| PolicyEngine (FIN-003: fair lending) | Non-discrimination in AI | MAP-1.5 | A.6.1.2 | Art. 5(1)(f) | ECOA, CFPB Fair Lending Guidance |
| PolicyEngine (FIN-004: MNPI) | Market integrity | GOVERN-6.2 | A.6.1.4 | — | SEC Rule 10b-5 |

---

## Narrative Annotations

### GovernanceGateway — GOVERN-1.7 / ISO 42001 A.6.2.1

NIST AI RMF GOVERN-1.7 requires that organisations establish accountability structures for AI systems. The sidecar pattern operationalises this: governance is a runtime infrastructure control, not a policy document. ISO 42001 A.6.2.1 requires that AI system design incorporate controls to achieve AI objectives — the gateway ensures every LLM call is subject to the same control set regardless of which application team originated the request.

### PolicyEngine — MAP-1.6, MEASURE-2.2 / EU AI Act Art. 9(2)

NIST AI RMF MAP-1.6 requires that AI risks be identified and documented with sufficient specificity to enable mitigation. MEASURE-2.2 requires that identified risks be measured. The rule registry operationalises both: each rule encodes a specific risk category (financial advice, discrimination, MNPI) and produces a measurable signal (violation count, BLOCK rate). EU AI Act Art. 9(2) requires that high-risk AI systems implement risk management measures appropriate to their risk profile. The PolicyEngine's BLOCK/WARN/REDACT severity tiers provide a graded response proportional to risk.

### PIIDetector — MEASURE-2.5 / ISO 42001 A.8.4 / GDPR Art. 25

NIST AI RMF MEASURE-2.5 requires privacy risk measurement for AI systems handling personal data. ISO 42001 A.8.4 requires controls on personal data processed by AI systems. GDPR Art. 25 mandates data protection by design — the PIIDetector is an architectural implementation of this principle: PII is removed from LLM output before it reaches the calling application, and PII values are never written to the audit store (only entity types). The GLBA Safeguards Rule requires financial institutions to safeguard customer information; the PIIDetector ensures LLM outputs cannot inadvertently leak that information.

### AuditStore — MANAGE-4.2 / ISO 42001 A.9.1 / EU AI Act Art. 12

NIST AI RMF MANAGE-4.2 requires that AI system activities be logged to support accountability and post-incident analysis. ISO 42001 A.9.1 requires that records be maintained as evidence of conformity to AI management system requirements. EU AI Act Art. 12 mandates automatic logging for high-risk AI systems, with logs retained for at least six months. The AuditStore satisfies all three: append-only JSONL, standardised envelope schema, no delete methods, and file rotation that preserves all historical records. SR 11-7 §V.D requires that model risk management maintain documentation sufficient to support validation, audit, and supervisory review.

### MetricsEmitter — MAP-5.2, IMPROVE-1.1 / ISO 42001 A.10.1–A.10.2

NIST AI RMF MAP-5.2 requires that AI risk metrics be tracked over time. IMPROVE-1.1 requires that AI systems be improved based on performance data. The MetricsEmitter's rolling window, block rate alerting, and per-use-case breakdown provide the operational data needed to detect degradation and trigger model review. ISO 42001 A.10.1 requires monitoring and measurement of AI system performance; A.10.2 requires continual improvement processes. A rising block rate is the primary signal that either the LLM is drifting or policy rules require calibration.

### FIN-001 (No Investment Advice) — FINRA Rule 2111 / MiFID II Art. 25

FINRA Rule 2111 requires that investment recommendations be suitable for the customer. An LLM that generates specific buy/sell recommendations bypasses the suitability analysis a registered advisor would perform. MiFID II Art. 25 similarly requires that investment advice be appropriate to the client's knowledge, experience, and risk tolerance. The FIN-001 rule blocks outputs containing specific investment recommendations in retail advisory contexts, preventing the firm from inadvertently rendering unsupervised AI-generated advice.

### FIN-003 (Fair Lending) — ECOA / CFPB Fair Lending Guidance

The Equal Credit Opportunity Act prohibits credit decisions based on protected characteristics. The CFPB has issued specific guidance on AI in credit decisions, noting that fair lending violations can occur through proxy discrimination even when protected characteristics are not explicitly referenced. The FIN-003 rule blocks explicit discriminatory language and provides a starting point for more sophisticated proxy discrimination detection.

### FIN-004 (MNPI) — SEC Rule 10b-5

SEC Rule 10b-5 prohibits trading on material non-public information. An LLM trained on or prompted with MNPI could generate outputs referencing that information. The FIN-004 rule blocks outputs that explicitly reference MNPI, providing a first-line safeguard pending more comprehensive information barrier controls.

---

## Mapping Gaps and Recommendations

The current implementation addresses output controls but does not yet implement:

**Input filtering** (prompt injection, data exfiltration via prompt): Consider adding an input policy layer that scans prompts before LLM submission. Relevant to NIST AI RMF MAP-2.2 and ISO 42001 A.8.3.

**Model card and inventory**: ISO 42001 A.5.4 requires maintaining an AI system inventory. Pair this codebase with a model registry (MLflow, SageMaker Model Registry) that stores the model card in `docs/model-card.md`.

**Human-in-the-loop for BLOCK actions**: High-stakes BLOCK events should route to a human reviewer rather than silently returning an error message. Relevant to EU AI Act Art. 14 (human oversight) and NIST AI RMF GOVERN-6.2.

**Consent and purpose limitation**: For customer-facing use cases, verify that data subjects have consented to AI processing and that the use_case aligns with declared processing purposes. Relevant to GDPR Art. 6 and ISO 42001 A.8.5.
