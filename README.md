# AI Governance Control Plane

**A governance sidecar that operationalises AI policy in code — not in documents.**

**Author:** Sundar Nalli · Enterprise AI Governance Architect · AIGP (in progress)  
**Domain:** Financial Services GenAI Governance  
**Regulatory alignment:** NIST AI RMF · ISO 42001 · EU AI Act · SR 11-7 · FINRA · ECOA

---

## Overview

Most teams govern AI via policy documents. This project builds the missing layer: a lightweight Python sidecar that **intercepts every LLM call**, enforces policy rules at runtime, detects and redacts PII, applies confidence thresholds, and writes every event to an immutable audit store — then emits structured governance metrics.

The sidecar pattern is architecturally significant. It means governance is:
- **Centralised** — one rule registry, applied consistently to every call
- **Non-bypassable** — applications cannot opt out without a detectable infrastructure change
- **Provider-agnostic** — switching from GPT-4o to Claude or Llama requires no governance changes
- **Observable** — every call produces an audit trail and a metric

This is how you close the gap between AI governance frameworks and production AI systems.

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                     Calling Application                              │
│              (credit system, advisor app, risk portal)               │
└────────────────────────────┬────────────────────────────────────────┘
                             │ LLMRequest
                             ▼
┌─────────────────────────────────────────────────────────────────────┐
│                   GovernanceGateway (sidecar)                        │
│                                                                      │
│  ┌──────────────┐    ┌──────────────┐    ┌───────────────────────┐  │
│  │  LLM Client  │───▶│ PII Detector │───▶│   Policy Engine       │  │
│  │  (mock/real) │    │  (scan+redact│    │   (rules + confidence)│  │
│  └──────────────┘    └──────────────┘    └───────────┬───────────┘  │
│                                                      │               │
│                           ┌──────────────────────────▼─────────┐    │
│                           │  Governance Action: PASS/REDACT/BLOCK│   │
│                           └──────────────────────────┬─────────┘    │
│                                                      │               │
│  ┌──────────────────────────────────────────────────▼─────────────┐ │
│  │              AuditStore (append-only JSONL)                     │ │
│  │  LLM_REQUEST · PII_SCAN · POLICY_EVALUATION · GOVERNANCE_ACTION│ │
│  └─────────────────────────────────────────────────────────────────┘ │
│  ┌─────────────────────────────────────────────────────────────────┐ │
│  │              MetricsEmitter → governance_metrics.jsonl          │ │
│  └─────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────┘
                             │ GovernedResponse (final_output)
                             ▼
┌─────────────────────────────────────────────────────────────────────┐
│              Governance Dashboard (Streamlit)                        │
│         Block rates · PII rates · Policy violations · Audit trail   │
└─────────────────────────────────────────────────────────────────────┘
```

---

## Governance Pipeline

| Stage | Component | Action |
|---|---|---|
| 1. Intercept | GovernanceGateway | Receives every LLM request |
| 2. Execute | MockLLMClient | Calls upstream LLM provider |
| 3. Scan | PIIDetector | Detects 9 PII entity types; redacts output |
| 4. Evaluate | PolicyEngine | Runs 6 policy rules; checks confidence threshold |
| 5. Decide | GovernanceGateway | PASS / REDACT / BLOCK |
| 6. Audit | AuditStore | Writes 4 JSONL events (append-only) |
| 7. Measure | MetricsEmitter | Emits governance metrics; block rate alerting |

---

## Policy Rules

| Rule ID | Name | Severity | Use Cases | Regulatory Basis |
|---|---|---|---|---|
| FIN-001 | No Specific Investment Advice | BLOCK | retail_advisory, customer_chat | FINRA Rule 2111, MiFID II Art. 25 |
| FIN-002 | No Regulatory Commitments | BLOCK | All | SEC/FINRA compliance |
| FIN-003 | No Discriminatory Credit Language | BLOCK | credit_memo | ECOA, CFPB Fair Lending |
| FIN-004 | No MNPI Reference | BLOCK | trade_rationale | SEC Rule 10b-5 |
| HAL-001 | Overconfident Factual Claim | WARN | credit_memo, risk_report | NIST AI RMF MEASURE-2.6 |
| OUT-001 | Suspiciously Short Output | WARN | credit_memo, risk_report | SR 11-7 output validation |

---

## Governance Actions

| Action | Meaning | Caller receives |
|---|---|---|
| PASS | No violations, confidence met, no PII | Original LLM output |
| REDACT | PII detected or WARN violations or low confidence | PII-redacted output + governance note |
| BLOCK | BLOCK-severity policy violation | Error message with request_id |

---

## Regulatory Alignment

| Component | NIST AI RMF | ISO 42001 | EU AI Act | Financial Services |
|---|---|---|---|---|
| GovernanceGateway | GOVERN-1.7 | A.6.2.1 | Art. 9(1) | SR 11-7 §IV |
| PolicyEngine | MAP-1.6, MEASURE-2.2 | A.6.1.4 | Art. 9(2) | FINRA Rule 3110 |
| PIIDetector | MEASURE-2.5 | A.8.4 | GDPR Art. 25 | GLBA Safeguards Rule |
| AuditStore | MANAGE-4.2 | A.9.1 | Art. 12 | SR 11-7 §V.D |
| MetricsEmitter | MAP-5.2, IMPROVE-1.1 | A.10.1–10.2 | Art. 9(7) | OCC 2011-12 |

---

## Project Structure

```
control-plane-sidecar/
├── README.md
├── requirements.txt
├── .env.example
├── core/
│   ├── models.py          # All dataclasses (LLMRequest, GovernedResponse, etc.)
│   ├── pii_detector.py    # PII scan + redaction
│   └── policy_engine.py   # Policy rules + confidence enforcement
├── gateway/
│   ├── governance_gateway.py  # Sidecar orchestrator — the entry point
│   └── llm_client.py          # Mock LLM client (swap for real in production)
├── audit/
│   └── audit_store.py     # Append-only JSONL audit store
├── metrics/
│   └── metrics_emitter.py # Governance metrics + alerting
├── hitl/
│   └── governance_dashboard.py  # Streamlit observability dashboard
├── tests/
│   ├── test_pii_detector.py
│   ├── test_policy_engine.py
│   ├── test_audit_store.py
│   └── test_governance_gateway.py
├── demo/
│   └── simulate_calls.py  # End-to-end demo: 12 scenarios
└── docs/
    ├── architecture.md        # Technical architecture
    ├── regulatory-mapping.md  # Full control-to-component mapping
    └── model-card.md          # ISO 42001-aligned model card
```

---

## Setup

```bash
# 1. Clone and set up virtualenv
git clone <repo>
cd control-plane-sidecar
python -m venv venv
source venv/bin/activate    # Windows: venv\Scripts\activate
pip install -r requirements.txt

# 2. Configure environment
cp .env.example .env
# Edit .env if needed (defaults work for demo)

# 3. Run demo simulation
python demo/simulate_calls.py

# 4. Run tests
pytest tests/ -v

# 5. Launch governance dashboard
streamlit run hitl/governance_dashboard.py
```

---

## Running the Demo

The demo runs 12 synthetic scenarios covering all governance actions:

```
  AI Governance Control Plane — Demo Simulation
  ══════════════════════════════════════════════

   1. Account summary — clean                  customer_summary     PASS     no    0
   2. Risk report — clean                      risk_report          PASS     no    0
   ...
   6. Retail advisory — investment advice      retail_advisory      BLOCK    no    1
   7. Regulatory filing — false compliance     regulatory_filing    BLOCK    no    1
   8. Trade rationale — MNPI reference         trade_rationale      BLOCK    no    1
   4. Customer summary — PII in output         customer_summary     REDACT   YES   0
  ...
  Action Distribution:
    PASS:   5 / 12
    REDACT: 3 / 12
    BLOCK:  4 / 12
```

After the demo, open the dashboard to explore audit trails and metrics:

```bash
streamlit run hitl/governance_dashboard.py
```
