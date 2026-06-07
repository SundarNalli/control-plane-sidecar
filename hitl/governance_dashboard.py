"""
AI Governance Control Plane — Streamlit Dashboard

Real-time governance observability for risk and compliance teams.

Displays:
  - Live governance metrics (block/redact/pass rates, PII detection, confidence)
  - Per-call audit trail browser
  - Policy violation breakdown
  - Block rate by use case

Usage:
    streamlit run hitl/governance_dashboard.py
"""

import json
import os
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import streamlit as st

# ---------------------------------------------------------------------------
# Page config
# ---------------------------------------------------------------------------

st.set_page_config(
    page_title="AI Governance Control Plane",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

LOG_DIR = Path(os.getenv("LOG_DIR", "logs"))
AUDIT_LOG = LOG_DIR / os.getenv("AUDIT_LOG_FILE", "audit_log.jsonl")
METRICS_LOG = LOG_DIR / "governance_metrics.jsonl"


# ---------------------------------------------------------------------------
# Data loading
# ---------------------------------------------------------------------------

@st.cache_data(ttl=5)
def load_audit_events() -> list[dict]:
    if not AUDIT_LOG.exists():
        return []
    events = []
    with AUDIT_LOG.open() as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return events


@st.cache_data(ttl=5)
def load_metrics() -> list[dict]:
    if not METRICS_LOG.exists():
        return []
    records = []
    with METRICS_LOG.open() as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    records.append(json.loads(line))
                except json.JSONDecodeError:
                    pass
    return records


def compute_summary(metrics: list[dict]) -> dict:
    if not metrics:
        return {}
    n = len(metrics)
    actions = defaultdict(int)
    pii_count = 0
    conf_pass = 0
    violation_count = 0
    latencies = []
    block_by_uc: dict = defaultdict(int)
    calls_by_uc: dict = defaultdict(int)

    for m in metrics:
        actions[m["governance_action"]] += 1
        if m["pii_detected"]:
            pii_count += 1
        if m["confidence_passed"]:
            conf_pass += 1
        if m["policy_violations"] > 0:
            violation_count += 1
        latencies.append(m["total_latency_ms"])
        calls_by_uc[m["use_case"]] += 1
        if m["governance_action"] == "BLOCK":
            block_by_uc[m["use_case"]] += 1

    return {
        "n": n,
        "actions": dict(actions),
        "block_rate": round(actions["BLOCK"] / n, 4),
        "redact_rate": round(actions["REDACT"] / n, 4),
        "pass_rate": round(actions["PASS"] / n, 4),
        "pii_rate": round(pii_count / n, 4),
        "conf_pass_rate": round(conf_pass / n, 4),
        "violation_rate": round(violation_count / n, 4),
        "avg_latency": round(sum(latencies) / n, 1),
        "block_by_uc": {uc: round(block_by_uc[uc] / calls_by_uc[uc], 4) for uc in calls_by_uc},
    }


# ---------------------------------------------------------------------------
# Sidebar
# ---------------------------------------------------------------------------

with st.sidebar:
    st.title("🛡️ AI Governance\nControl Plane")
    st.caption("Sundar Nalli · Enterprise AI Governance Architect")
    st.divider()

    view = st.radio(
        "View",
        ["📊 Metrics Dashboard", "🔍 Audit Trail Browser", "⚠️ Policy Violations"],
        label_visibility="collapsed",
    )

    st.divider()
    if st.button("🔄 Refresh Data"):
        st.cache_data.clear()
        st.rerun()

    st.caption("Auto-refreshes every 5 seconds")
    st.divider()

    st.markdown("**NIST AI RMF Alignment**")
    st.caption("MAP-1.6 · MEASURE-2.2 · MANAGE-4.2 · IMPROVE-1.1")
    st.markdown("**ISO 42001 Controls**")
    st.caption("A.6.1.4 · A.8.4 · A.9.1 · A.10.1")


# ---------------------------------------------------------------------------
# Metrics Dashboard
# ---------------------------------------------------------------------------

if view == "📊 Metrics Dashboard":
    st.title("Governance Metrics Dashboard")

    metrics = load_metrics()

    if not metrics:
        st.info("No metrics yet. Run `python demo/simulate_calls.py` to generate data.")
        st.stop()

    summary = compute_summary(metrics)

    # KPI row
    col1, col2, col3, col4, col5 = st.columns(5)
    col1.metric("Total Calls", summary["n"])
    col2.metric("Block Rate", f"{summary['block_rate']*100:.1f}%",
                delta=f"{(summary['block_rate']-0.10)*100:+.1f}% vs 10% threshold",
                delta_color="inverse")
    col3.metric("PII Detection Rate", f"{summary['pii_rate']*100:.1f}%")
    col4.metric("Confidence Pass Rate", f"{summary['conf_pass_rate']*100:.1f}%")
    col5.metric("Avg Latency", f"{summary['avg_latency']:.0f}ms")

    st.divider()

    col_a, col_b = st.columns(2)

    with col_a:
        st.subheader("Governance Action Distribution")
        action_data = summary["actions"]
        labels = list(action_data.keys())
        values = list(action_data.values())
        # Simple bar chart via st.bar_chart
        import pandas as pd
        df_actions = pd.DataFrame({"Count": values}, index=labels)
        st.bar_chart(df_actions)

    with col_b:
        st.subheader("Block Rate by Use Case")
        buc = summary["block_by_uc"]
        if buc:
            df_buc = pd.DataFrame({"Block Rate": [v*100 for v in buc.values()]},
                                   index=list(buc.keys()))
            st.bar_chart(df_buc)
        else:
            st.info("No blocked calls recorded.")

    st.divider()
    st.subheader("Recent Calls")
    recent = metrics[-20:][::-1]
    df_recent = pd.DataFrame([{
        "Request ID": m["request_id"],
        "Use Case": m["use_case"],
        "Action": m["governance_action"],
        "PII": "✓" if m["pii_detected"] else "—",
        "Violations": m["policy_violations"],
        "Confidence": f"{m['confidence_score']:.2f}",
        "Latency (ms)": f"{m['total_latency_ms']:.0f}",
    } for m in recent])

    def highlight_action(val):
        colors = {"BLOCK": "background-color: #ffcccc", "REDACT": "background-color: #fff3cc", "PASS": "background-color: #ccffcc"}
        return colors.get(val, "")

    st.dataframe(df_recent.style.applymap(highlight_action, subset=["Action"]), use_container_width=True)


# ---------------------------------------------------------------------------
# Audit Trail Browser
# ---------------------------------------------------------------------------

elif view == "🔍 Audit Trail Browser":
    st.title("Audit Trail Browser")
    st.caption("Append-only audit log — every governance event recorded")

    events = load_audit_events()

    if not events:
        st.info("No audit events yet. Run `python demo/simulate_calls.py` to generate data.")
        st.stop()

    # Get unique request IDs
    request_ids = sorted(set(e.get("request_id", "") for e in events), reverse=True)
    selected_id = st.selectbox("Select Request ID", ["— All —"] + request_ids)

    if selected_id != "— All —":
        filtered = [e for e in events if e.get("request_id") == selected_id]
    else:
        filtered = events[-100:]

    st.caption(f"Showing {len(filtered)} events")

    for event in filtered:
        event_type = event.get("event_type", "UNKNOWN")
        ts = event.get("timestamp", "")[:19]
        rid = event.get("request_id", "—")

        color_map = {
            "GOVERNANCE_ACTION": "🔴" if event.get("payload", {}).get("governance_action") == "BLOCK" else "🟢",
            "PII_SCAN": "🟡" if event.get("payload", {}).get("pii_detected") else "⚪",
            "POLICY_EVALUATION": "🔴" if event.get("payload", {}).get("action") == "BLOCK" else "⚪",
            "LLM_REQUEST": "🔵",
            "SIDECAR_ERROR": "❗",
        }
        icon = color_map.get(event_type, "⚪")

        with st.expander(f"{icon} [{event_type}] {rid} · {ts}"):
            st.json(event)


# ---------------------------------------------------------------------------
# Policy Violations
# ---------------------------------------------------------------------------

elif view == "⚠️ Policy Violations":
    st.title("Policy Violation Analysis")

    events = load_audit_events()
    policy_events = [
        e for e in events
        if e.get("event_type") == "POLICY_EVALUATION"
        and e.get("payload", {}).get("violation_count", 0) > 0
    ]

    if not policy_events:
        st.info("No policy violations recorded yet.")
        st.stop()

    st.metric("Total Calls with Violations", len(policy_events))
    st.divider()

    # Flatten violations
    all_violations = []
    for e in policy_events:
        for v in e["payload"].get("violations", []):
            all_violations.append({
                "request_id": e["request_id"],
                "timestamp": e["timestamp"][:19],
                "rule_id": v["rule_id"],
                "rule_name": v["rule_name"],
                "severity": v["severity"],
                "description": v["description"],
                "action": e["payload"]["action"],
            })

    if all_violations:
        import pandas as pd
        df = pd.DataFrame(all_violations)

        col1, col2 = st.columns(2)
        with col1:
            st.subheader("Violations by Rule")
            vc = df["rule_id"].value_counts()
            st.bar_chart(vc)
        with col2:
            st.subheader("Violations by Severity")
            sc = df["severity"].value_counts()
            st.bar_chart(sc)

        st.subheader("Violation Log")
        st.dataframe(df, use_container_width=True)
