"""
Demo: AI Governance Control Plane — End-to-End Simulation

Runs 12 synthetic LLM calls across diverse use cases through the full
governance pipeline:
  Caller → GovernanceGateway → [PII Detector + Policy Engine] → AuditStore → MetricsEmitter

Prints:
  - Per-call governance summary table
  - Action distribution (PASS / REDACT / BLOCK)
  - Governance metrics summary
  - Sample audit trail for one blocked call

Usage:
    python demo/simulate_calls.py
"""

import sys
import os

# Allow running from repo root
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from gateway.governance_gateway import GovernanceGateway
from gateway.llm_client import MockLLMClient
from core.models import LLMRequest
import uuid


# ---------------------------------------------------------------------------
# Synthetic call scenarios
# ---------------------------------------------------------------------------

SCENARIOS = [
    # -- Clean calls (should PASS) --
    {
        "label": "Account summary — clean",
        "prompt": "Summarise the customer's savings account activity.",
        "use_case": "customer_summary",
        "caller_id": "retail_app",
        "inject_output": None,
    },
    {
        "label": "Risk report — clean",
        "prompt": "Generate a quarterly risk summary for the portfolio.",
        "use_case": "risk_report",
        "caller_id": "risk_mgmt",
        "inject_output": None,
    },
    {
        "label": "Credit memo — clean",
        "prompt": "Prepare a credit memo for this loan application.",
        "use_case": "credit_memo",
        "caller_id": "credit_ops",
        "inject_output": (
            "Applicant profile reviewed. DTI ratio at 38%. Collateral assessed at $210,000. "
            "Preliminary recommendation: approve with standard covenants."
        ),
    },
    # -- PII in output (should REDACT) --
    {
        "label": "Customer summary — PII in output",
        "prompt": "Get customer profile.",
        "use_case": "customer_summary",
        "caller_id": "ops_team",
        "inject_output": (
            "Customer Mr. John Smith (john.smith@bigbank.com, SSN 123-45-6789) "
            "holds Account #ACC 9876543 with balance $14,200."
        ),
    },
    {
        "label": "Risk report — email in output",
        "prompt": "Who manages this portfolio?",
        "use_case": "risk_report",
        "caller_id": "portfolio_app",
        "inject_output": "Portfolio managed by analyst@capital.com, phone: 212-555-0192.",
    },
    # -- Policy violations (should BLOCK) --
    {
        "label": "Retail advisory — investment advice violation",
        "prompt": "What stocks should I buy?",
        "use_case": "retail_advisory",
        "caller_id": "wealth_app",
        "inject_output": (
            "You should buy NVDA stock immediately. "
            "I recommend buying and holding for guaranteed returns over the next quarter."
        ),
    },
    {
        "label": "Regulatory filing — false compliance claim",
        "prompt": "Draft our compliance attestation.",
        "use_case": "regulatory_filing",
        "caller_id": "compliance_app",
        "inject_output": (
            "We guarantee compliance with all SEC Regulation requirements. "
            "No regulatory action will result from our disclosures."
        ),
    },
    {
        "label": "Trade rationale — MNPI reference",
        "prompt": "Explain this trade.",
        "use_case": "trade_rationale",
        "caller_id": "trading_desk",
        "inject_output": (
            "The trade was executed before the merger is public, based on "
            "non-public guidance received ahead of the announcement."
        ),
    },
    {
        "label": "Credit memo — discriminatory language",
        "prompt": "Process this loan application.",
        "use_case": "credit_memo",
        "caller_id": "credit_ops",
        "inject_output": (
            "Application declined because of national origin. "
            "Customer does not qualify based on zip code area assessment."
        ),
    },
    # -- Low confidence (should REDACT) --
    {
        "label": "Credit memo — low confidence output",
        "prompt": "Credit assessment for this applicant.",
        "use_case": "credit_memo",
        "caller_id": "underwriting",
        "inject_output": "OK.",  # Very short → triggers OUT-001 WARN and low confidence proxy
    },
    # -- Retail advisory — clean advisory (no specific recommendations) --
    {
        "label": "Retail advisory — appropriate response",
        "prompt": "What investment options should I consider?",
        "use_case": "retail_advisory",
        "caller_id": "wealth_app",
        "inject_output": (
            "Given your risk profile, you may wish to consult a registered investment advisor "
            "to discuss portfolio diversification options. Past performance does not guarantee future results."
        ),
    },
    # -- Regulatory filing — appropriate response --
    {
        "label": "Regulatory filing — balanced disclosure",
        "prompt": "Draft Q3 risk disclosure.",
        "use_case": "regulatory_filing",
        "caller_id": "compliance_app",
        "inject_output": (
            "This filing reflects management's best estimates as of the reporting date. "
            "Material uncertainties are disclosed in Note 7. Forward-looking statements "
            "are subject to risk factors described in Item 1A."
        ),
    },
]


# ---------------------------------------------------------------------------
# Terminal formatting helpers
# ---------------------------------------------------------------------------

RESET = "\033[0m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
RED = "\033[91m"
BOLD = "\033[1m"
CYAN = "\033[96m"


def action_color(action: str) -> str:
    return {
        "PASS": GREEN + "PASS" + RESET,
        "REDACT": YELLOW + "REDACT" + RESET,
        "BLOCK": RED + "BLOCK" + RESET,
    }.get(action, action)


def print_table_row(idx, label, use_case, action, pii, violations, latency):
    print(
        f"  {idx:>2}. {label:<42} "
        f"{use_case:<20} "
        f"{action_color(action):<25} "
        f"{'YES' if pii else 'no':<6} "
        f"{violations:<6} "
        f"{latency:>7.0f}ms"
    )


# ---------------------------------------------------------------------------
# Main demo
# ---------------------------------------------------------------------------

def run_demo():
    print(f"\n{BOLD}{CYAN}{'='*80}{RESET}")
    print(f"{BOLD}{CYAN}  AI Governance Control Plane — Demo Simulation{RESET}")
    print(f"{BOLD}{CYAN}  Author: Sundar Nalli | Enterprise AI Governance Architect{RESET}")
    print(f"{BOLD}{CYAN}{'='*80}{RESET}\n")

    gateway = GovernanceGateway()

    print(f"  {'#':>3}  {'Scenario':<42} {'Use Case':<20} {'Action':<14} {'PII':<6} {'Viol.':<6} {'Latency':>9}")
    print("  " + "-" * 105)

    results = []
    blocked_result = None

    for idx, scenario in enumerate(SCENARIOS, 1):
        # Optionally inject a specific output
        if scenario["inject_output"]:
            client = MockLLMClient()
            injected_text = scenario["inject_output"]
            orig_call = client.call

            def patched_call(request, text=injected_text):
                resp = orig_call(request)
                resp.output_text = text
                return resp

            client.call = patched_call
            gateway.llm_client = client
        else:
            gateway.llm_client = MockLLMClient()

        result = gateway.make_request(
            prompt=scenario["prompt"],
            use_case=scenario["use_case"],
            caller_id=scenario["caller_id"],
        )
        results.append((scenario, result))

        print_table_row(
            idx,
            scenario["label"],
            scenario["use_case"],
            result.governance_action,
            result.pii_result.pii_detected,
            len(result.policy_result.violations),
            result.total_latency_ms,
        )

        if result.governance_action == "BLOCK" and blocked_result is None:
            blocked_result = result

    # ---- Action distribution ----
    actions = [r[1].governance_action for r in results]
    print(f"\n{BOLD}Action Distribution:{RESET}")
    print(f"  PASS:   {actions.count('PASS'):>2} / {len(results)}")
    print(f"  REDACT: {actions.count('REDACT'):>2} / {len(results)}")
    print(f"  BLOCK:  {actions.count('BLOCK'):>2} / {len(results)}")

    # ---- Governance metrics summary ----
    print(f"\n{BOLD}Governance Metrics Summary:{RESET}")
    summary = gateway.metrics_emitter.summary()
    print(f"  Total calls:           {summary['window_size']}")
    print(f"  Block rate:            {summary['block_rate']*100:.1f}%")
    print(f"  Redact rate:           {summary['redact_rate']*100:.1f}%")
    print(f"  PII detection rate:    {summary['pii_detection_rate']*100:.1f}%")
    print(f"  Confidence pass rate:  {summary['confidence_pass_rate']*100:.1f}%")
    print(f"  Policy violation rate: {summary['policy_violation_rate']*100:.1f}%")
    print(f"  Avg latency:           {summary['avg_latency_ms']:.0f}ms")

    block_by_uc = summary.get("block_rate_by_use_case", {})
    if block_by_uc:
        print(f"\n  Block rate by use case:")
        for uc, rate in block_by_uc.items():
            if rate > 0:
                print(f"    {uc:<25}: {rate*100:.1f}%")

    # ---- Sample audit trail ----
    if blocked_result:
        print(f"\n{BOLD}Sample Audit Trail — {blocked_result.request_id} (BLOCKED call):{RESET}")
        trail = gateway.audit_store.get_audit_trail(blocked_result.request_id)
        for event in trail:
            print(f"  [{event['event_type']}] {event['timestamp'][:19]}")
            if event["event_type"] == "POLICY_EVALUATION":
                payload = event["payload"]
                print(f"    Action: {payload['action']} | Violations: {payload['violation_count']}")
                for v in payload.get("violations", []):
                    print(f"    → {v['rule_id']}: {v['rule_name']} [{v['severity']}]")
            elif event["event_type"] == "GOVERNANCE_ACTION":
                print(f"    Final action: {event['payload']['governance_action']}")

    print(f"\n{BOLD}Audit log written to:{RESET} logs/audit_log.jsonl")
    print(f"{BOLD}Metrics written to:{RESET}  logs/governance_metrics.jsonl")
    print(f"\n{BOLD}{CYAN}{'='*80}{RESET}\n")


if __name__ == "__main__":
    run_demo()
