# Model Card: AI Governance Control Plane — Mock LLM Assessor

**Aligns with:** ISO 42001 A.5.4 (AI system inventory), NIST AI RMF MAP-1.1  
**Author:** Sundar Nalli · Enterprise AI Governance Architect  
**Version:** 1.0 · June 2026

---

## Model Name and Version

**Model:** `MockLLMAssessor-v1.0` (production placeholder)  
**Upstream model (production):** GPT-4o / Claude Sonnet (configurable)  
**Deployment context:** Governance sidecar — all calls governed by AI Control Plane  
**Risk tier (EU AI Act):** High-risk — financial services use cases (credit, advice, regulatory)

---

## Intended Use

This model supports financial services workflows where AI-generated text assists human analysts and operators. Intended use cases:

- `customer_summary`: Generating account summaries for internal analyst review
- `credit_memo`: Drafting preliminary credit analysis for underwriter review
- `risk_report`: Summarising portfolio risk metrics for risk management teams
- `retail_advisory`: Providing general financial information (NOT specific investment advice)
- `regulatory_filing`: Drafting disclosure language for legal review prior to filing
- `trade_rationale`: Summarising the rationale for approved systematic trades

In all cases, AI output is an input to human decision-making, not a final decision.

---

## Out-of-Scope Uses

The following uses are explicitly prohibited and enforced by the governance sidecar:

- **Final credit determinations**: AI output feeds underwriter review; it does not constitute a credit decision.
- **Specific investment recommendations**: The model must not render buy/sell/hold recommendations. FIN-001 policy rule enforces this.
- **Regulatory attestations**: The model must not make compliance certifications on behalf of the firm. FIN-002 enforces this.
- **Fraud adjudication**: Fraud determinations require forensic investigation beyond AI summarisation.
- **Customer-facing outputs without human review**: All customer-impacting outputs require a human review step.

---

## Training Data (Mock / Placeholder)

*This section describes the production model's training data characteristics for governance documentation purposes.*

The upstream LLM (GPT-4o or equivalent) was trained on a general-purpose corpus of publicly available text. Financial services-specific fine-tuning, if applied, would use:

- Anonymised internal credit memos (PII removed prior to training)
- Publicly available regulatory filings (10-K, 10-Q, SEC comment letters)
- Industry-standard risk management frameworks (NIST, ISO, Basel)

**Data exclusions:** Customer PII, MNPI, and proprietary trading strategies are explicitly excluded from any fine-tuning corpus.

---

## Performance Metrics (Placeholders — Replace with Validation Results)

| Metric | Value | Notes |
|---|---|---|
| Credit memo accuracy (human agreement rate) | TBD | Requires human evaluation dataset |
| Risk report completeness | TBD | Coverage of required risk dimensions |
| PII detection precision | ~94% | Based on regex pattern evaluation |
| PII detection recall | ~88% | Structured PII; lower for unstructured names |
| Policy rule precision (FIN-001–FIN-004) | ~96% | Based on test suite |
| Average sidecar latency overhead | ~40–80ms | Governance pipeline on top of LLM latency |

---

## Confidence Calibration

The sidecar uses a confidence estimation function (`MockLLMClient.estimate_confidence()`). In production, confidence should be derived from:

1. **Logprob calibration**: Compute mean log-probability of the output tokens. Low mean logprob = low confidence.
2. **Calibration model**: Train a lightweight classifier that maps (logprobs, use_case, output_length) → calibrated confidence score.
3. **Temperature proxy**: Higher temperature outputs warrant lower baseline confidence.

The confidence threshold is configurable per use case. Recommended thresholds:

| Use Case | Recommended Threshold | Rationale |
|---|---|---|
| credit_memo | 0.85 | High-stakes; low tolerance for hallucination |
| regulatory_filing | 0.90 | Regulatory risk; near-certain accuracy required |
| risk_report | 0.80 | Material decisions; high confidence required |
| customer_summary | 0.70 | Informational; human review likely |
| retail_advisory | 0.75 | Consumer-facing; moderate threshold |

---

## Known Limitations

**Hallucination in numeric claims**: LLMs can confidently state incorrect figures (interest rates, balance amounts, regulatory thresholds). The HAL-001 policy rule provides partial mitigation; numerical fact-checking requires an external data verification step.

**Context window constraints**: Long documents submitted for summarisation may be truncated, producing incomplete output. The OUT-001 policy rule detects abnormally short outputs as a proxy signal; production deployments should implement explicit context window management.

**Regulatory landscape changes**: Policy rules (FIN-001 through FIN-004) encode regulations as of June 2026. New regulations, guidance, or enforcement actions require manual rule updates. Rule review should be part of the quarterly governance review cadence.

**Prompt injection**: The current implementation does not include input-side prompt injection detection. Adversarial prompts in user-supplied text could attempt to bypass governance. Production deployments should add an input policy layer.

---

## Governance Controls

| Control | Implementation |
|---|---|
| Output filtering | PolicyEngine — 6 rules across financial advice, discrimination, MNPI, regulatory commitment, hallucination, output quality |
| PII protection | PIIDetector — 9 entity types, regex-based, extensible to NER |
| Confidence threshold | Configurable per use_case; default 0.70 |
| Immutable audit log | AuditStore — 4 events per call, append-only JSONL |
| Governance metrics | MetricsEmitter — block/redact/pass rates, PII rate, confidence pass rate |
| Dashboard | GovernanceDashboard — Streamlit, real-time observability |
| BLOCK escalation | Returns structured error with request_id for human review |

---

## Regulatory Alignment

**EU AI Act**: This deployment is classified as high-risk under Annex III (financial services AI). Controls address Art. 9 (risk management), Art. 10 (data governance), Art. 12 (logging), Art. 13 (transparency), and Art. 14 (human oversight).

**NIST AI RMF**: Implementation addresses GOVERN-1.7, MAP-1.6/5.2, MEASURE-1.1/2.2/2.5/2.6, MANAGE-4.2, and IMPROVE-1.1.

**ISO 42001**: Controls cover A.5.4 (inventory), A.6.1.2/1.4/2.1 (design controls), A.8.1/8.4 (data quality and privacy), A.9.1 (records), and A.10.1/10.2 (monitoring and improvement).

---

## Review Cadence

- **Monthly**: Review block rate and policy violation trends in governance dashboard
- **Quarterly**: Full model card review; update performance metrics; assess regulatory changes
- **Annually**: Full governance audit; re-validate confidence calibration; update regulatory mapping
- **On alert**: Immediate review if block rate exceeds 15% in any rolling 7-day window

**Drift signal threshold**: Override rate or block rate ≥ 20% triggers mandatory model review.

---

## Contact and Accountability

**Model owner:** Sundar Nalli  
**Role:** Enterprise AI Governance Architect  
**Certifications:** AIGP (in progress)  
**Accountability framework:** Model owner is responsible for quarterly review, drift response, and regulatory mapping maintenance.
