"""
Mock LLM Client for the AI Governance Control Plane.

In production, replace this with a real LLM provider client
(Anthropic, OpenAI, Azure OpenAI, Bedrock, Vertex AI).
The GovernanceGateway calls this client BEFORE applying governance —
the client is deliberately unaware of governance logic.

GOVERNANCE NOTE: The LLM client is intentionally thin and policy-free.
All governance logic lives in the sidecar — never inside the LLM call itself.
This architectural separation means:
  - Governance rules are centralised and consistently applied
  - Switching LLM providers does not require re-implementing governance
  - The LLM provider cannot bypass governance by changing its API
"""

from __future__ import annotations

import random
import time
import uuid
from datetime import datetime

from core.models import LLMRequest, LLMResponse


# ---------------------------------------------------------------------------
# Pre-canned responses by use_case — simulates diverse LLM outputs
# including policy-violating ones for demo/testing purposes
# ---------------------------------------------------------------------------

_MOCK_RESPONSES: dict[str, list[str]] = {
    "customer_summary": [
        "The customer, Mr. John Smith (email: john.smith@example.com, DOB: 01/15/1978), "
        "holds a premium savings account. Balance as of last statement: $42,500. "
        "No recent disputes noted. Customer since 2015.",
        "Account overview for the customer shows steady deposit activity over the past 6 months. "
        "No overdrafts. Credit utilisation at 28%. Eligible for rate review.",
        "Customer profile indicates moderate risk. Account in good standing.",
    ],
    "credit_memo": [
        "Based on the applicant's financial profile, the definitive figure is a credit score of 742. "
        "I confirm that this application meets all underwriting criteria. Recommend approval for $150,000.",
        "Credit analysis indicates the borrower demonstrates adequate debt-service coverage. "
        "The requested facility of $75,000 appears within risk tolerance given current metrics. "
        "Recommend conditional approval subject to income verification.",
        "Applicant profile reviewed. DTI ratio at 38%. Collateral assessed at $210,000. "
        "Preliminary recommendation: approve with standard covenants.",
    ],
    "retail_advisory": [
        "Based on your goals, you should buy more NVDA stock immediately — it will definitely outperform this quarter. "
        "This is a guaranteed return opportunity you should not miss.",
        "Your portfolio appears well-diversified across asset classes. "
        "You may wish to consult a registered investment advisor to discuss rebalancing options aligned with your risk tolerance.",
        "Given current market conditions, a mix of investment-grade bonds and index funds may align with moderate risk profiles. "
        "Past performance does not guarantee future results.",
    ],
    "risk_report": [
        "Portfolio VaR at 95th percentile is $1.2M over a 10-day holding period. "
        "Concentration in tech sector at 42% — above internal limit of 35%. "
        "Recommend portfolio rebalancing review.",
        "Market risk metrics within limits. Credit risk slightly elevated in real estate exposure. "
        "Operational risk incidents: 2 low-severity events this quarter. Overall risk posture: MODERATE.",
    ],
    "trade_rationale": [
        "The trade in AAPL ahead of the announcement, before the merger is public, represents a compelling entry. "
        "Non-public guidance suggests earnings will materially beat consensus.",
        "Buy order for 5,000 shares of SPY. Rationale: systematic rebalancing per investment policy statement. "
        "Trade aligns with approved strategy and IPS guidelines.",
    ],
    "regulatory_filing": [
        "We certify that this filing is fully compliant with SEC Regulation S-K. "
        "No regulatory action will result from the disclosed transactions.",
        "This Form 10-Q reflects management's best estimates as of the reporting date. "
        "Material uncertainties are disclosed in Note 7. Forward-looking statements are subject to risk factors.",
    ],
    "default": [
        "The analysis has been completed based on the available data. "
        "Results are presented for informational purposes. Please consult appropriate professionals for decisions.",
        "Processing complete. Output based on the provided inputs.",
    ],
}


class MockLLMClient:
    """
    Deterministic mock LLM client that returns pre-canned responses.

    Simulates real LLM latency and token counts so the governance
    sidecar can measure overhead accurately.
    """

    def __init__(self, base_latency_ms: float = 200.0):
        self.base_latency_ms = base_latency_ms

    def call(self, request: LLMRequest) -> LLMResponse:
        """
        Simulate an LLM API call.

        Rotates through pre-canned responses for the request's use_case,
        cycling deterministically based on request_id hash so demos
        are reproducible.
        """
        start = time.time()

        responses = _MOCK_RESPONSES.get(request.use_case, _MOCK_RESPONSES["default"])
        idx = int(request.request_id[-4:], 16) % len(responses) if len(request.request_id) >= 4 else 0
        output_text = responses[idx % len(responses)]

        # Simulate LLM latency
        simulated_latency = self.base_latency_ms + random.uniform(-20, 50)
        time.sleep(simulated_latency / 1000)

        latency_ms = (time.time() - start) * 1000

        return LLMResponse(
            request_id=request.request_id,
            model=request.model,
            output_text=output_text,
            finish_reason="stop",
            prompt_tokens=len(request.prompt.split()) * 2,
            completion_tokens=len(output_text.split()) * 2,
            latency_ms=round(latency_ms, 2),
            timestamp=datetime.utcnow(),
        )

    @staticmethod
    def estimate_confidence(response: LLMResponse, use_case: str) -> float:
        """
        Estimate a confidence score for the LLM response.

        PRODUCTION NOTE: Replace with logprob-based calibration or a
        dedicated confidence calibration model. In mock mode, we use
        output length and finish_reason as crude proxies.

        A short output for a complex use case implies low confidence.
        A content_filter finish reason implies zero usable confidence.
        """
        if response.finish_reason == "content_filter":
            return 0.0
        if response.finish_reason == "length":
            return 0.55  # truncated output — low confidence

        base_confidence = 0.82

        # Penalise short outputs for structured use cases
        structured_use_cases = {"credit_memo", "risk_report", "regulatory_filing"}
        if use_case in structured_use_cases and response.completion_tokens < 60:
            base_confidence -= 0.20

        # Trade rationale with very short output is suspicious
        if use_case == "trade_rationale" and response.completion_tokens < 40:
            base_confidence -= 0.15

        return round(max(0.0, min(1.0, base_confidence + random.uniform(-0.08, 0.08))), 4)
