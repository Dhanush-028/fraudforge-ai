"""
FraudForge AI -- single-file Streamlit dashboard.

Five sections, each unlocking after the previous one runs, driven by
st.session_state so re-running the script on every widget interaction
(normal Streamlit behavior) doesn't lose progress:

1. Attack demo         -- attack generated, run through rules, bypass shown
2. Weakness + Defense   -- LLM explanation + proposed new rule
3. Human approval       -- approve/reject button
4. Replay results       -- before vs after
5. Scorecard            -- detection rate, false positives, fraud loss

Keep everything in one file for the 3-day MVP. Split into
frontend/pages/ later only if this file becomes unmanageable.
"""

import os
import sys

# Allow `streamlit run frontend/app.py` to resolve `backend.*` imports
# without needing the project installed as a package.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import streamlit as st

from backend.agents.red_team_agent import generate_attack, DEMO_BASE_TIME
from backend.agents.weakness_analyzer import analyze_weakness
from backend.agents.defense_agent import propose_defense
from backend.approval.approval_store import submit_proposal, approve_and_apply, reject_proposal
from backend.engine.replay_engine import replay
from backend.engine.scorecard import compute_scorecard
from backend.rules.rule_engine import evaluate, load_rules
from backend.testing.false_positive_test import build_genuine_transactions

st.set_page_config(page_title="FraudForge AI", layout="wide")
st.title("\U0001F6E1\uFE0F FraudForge AI")
st.caption("Forging stronger fraud defenses through AI-driven adversarial testing")

# ---------------------------------------------------------------------------
# Session state
# ---------------------------------------------------------------------------
defaults = {
    "attack_txns": None,
    "attack_name": None,
    "attack_reasoning": None,
    "attack_results": None,
    "rules_before": None,
    "weakness_explanation": None,
    "proposal": None,
    "approval_status": None,  # None | "APPROVED" | "REJECTED"
    "rules_after": None,
    "replay_result": None,
    "scorecard": None,
}
for key, value in defaults.items():
    if key not in st.session_state:
        st.session_state[key] = value


def money(amount):
    return f"Rs.{amount:,.0f}"


# ---------------------------------------------------------------------------
# Section 1 -- Attack demo
# ---------------------------------------------------------------------------
st.header("1. \U0001F977 Attack")
st.write(
    "The Red-Team Agent generates a synthetic adversarial transaction scenario "
    "designed to bypass the currently active fraud rules -- fully synthetic, no "
    "real accounts or payment data."
)

if st.button("Generate Attack", type="primary"):
    all_rules = load_rules()
    active_rules = [r for r in all_rules if r.get("active", False)]

    transactions, attack_name, reasoning = generate_attack(active_rules, base_time=DEMO_BASE_TIME)
    results = evaluate(transactions, active_rules)

    st.session_state.attack_txns = transactions
    st.session_state.attack_name = attack_name
    st.session_state.attack_reasoning = reasoning
    st.session_state.attack_results = results
    st.session_state.rules_before = active_rules
    # Clear anything downstream so re-running the attack resets the flow.
    for key in ("weakness_explanation", "proposal", "approval_status", "rules_after", "replay_result", "scorecard"):
        st.session_state[key] = None

if st.session_state.attack_txns is not None:
    st.markdown(f"**Attack:** `{st.session_state.attack_name}`")
    st.markdown(f"**Red-Team's reasoning:** {st.session_state.attack_reasoning}")

    total_amount = sum(t.amount for t in st.session_state.attack_txns)
    bypassed = all(r["status"] == "ALLOWED" for r in st.session_state.attack_results)

    table_rows = [
        {
            "transaction_id": t.transaction_id,
            "account_id": t.account_id,
            "device_id": t.device_id,
            "ip_address": t.ip_address,
            "amount": t.amount,
            "status": r["status"],
            "triggered_rules": ", ".join(r["triggered_rules"]) or "none",
        }
        for t, r in zip(st.session_state.attack_txns, st.session_state.attack_results)
    ]
    st.dataframe(table_rows, width='stretch', hide_index=True)

    st.metric("Total moved", money(total_amount))
    if bypassed:
        st.error("\U0001F6A8 Attack BYPASSED existing rules -- every transaction was ALLOWED.")
    else:
        st.success("Attack was caught by existing rules.")

st.divider()

# ---------------------------------------------------------------------------
# Section 2 -- Weakness + Defense
# ---------------------------------------------------------------------------
st.header("2. \U0001F50D Weakness + Defense")

section2_ready = st.session_state.attack_txns is not None and all(
    r["status"] == "ALLOWED" for r in st.session_state.attack_results
)

if not section2_ready:
    st.info("Generate an attack that bypasses the rules first.")
else:
    if st.button("Analyze Weakness & Propose Defense"):
        active_rule_ids = [r["id"] for r in st.session_state.rules_before]
        explanation = analyze_weakness(
            st.session_state.attack_txns, active_rule_ids, st.session_state.attack_name
        )
        proposal = propose_defense(explanation, st.session_state.attack_txns, st.session_state.attack_name)

        st.session_state.weakness_explanation = explanation
        st.session_state.proposal = proposal
        st.session_state.approval_status = None
        st.session_state.rules_after = None
        st.session_state.replay_result = None
        st.session_state.scorecard = None

    if st.session_state.weakness_explanation:
        st.markdown("**Weakness Analyzer:**")
        st.write(st.session_state.weakness_explanation)

        st.markdown("**\U0001F6E1\uFE0F Defense Agent's proposed rule:**")
        st.json(st.session_state.proposal)

st.divider()

# ---------------------------------------------------------------------------
# Section 3 -- Human approval
# ---------------------------------------------------------------------------
st.header("3. \U0001F464 Human Approval")

section3_ready = st.session_state.proposal is not None

if not section3_ready:
    st.info("Propose a defense first.")
else:
    if st.session_state.approval_status is None:
        col1, col2 = st.columns(2)
        with col1:
            if st.button("\u2705 Approve", type="primary"):
                record = submit_proposal(
                    st.session_state.proposal,
                    st.session_state.weakness_explanation,
                    st.session_state.attack_name,
                )
                approve_and_apply(st.session_state.proposal["id"])
                st.session_state.approval_status = "APPROVED"
                st.rerun()
        with col2:
            if st.button("\u274C Reject"):
                record = submit_proposal(
                    st.session_state.proposal,
                    st.session_state.weakness_explanation,
                    st.session_state.attack_name,
                )
                reject_proposal(st.session_state.proposal["id"])
                st.session_state.approval_status = "REJECTED"
                st.rerun()
    elif st.session_state.approval_status == "APPROVED":
        st.success(f"Rule '{st.session_state.proposal['id']}' approved and now active in rules_config.json.")
    else:
        st.warning("Proposal rejected. rules_config.json left untouched -- Replay and Scorecard stay locked.")

st.divider()

# ---------------------------------------------------------------------------
# Section 4 -- Replay
# ---------------------------------------------------------------------------
st.header("4. \U0001F504 Replay")

section4_ready = st.session_state.approval_status == "APPROVED"

if not section4_ready:
    st.info("Approve a defense rule first.")
else:
    if st.button("Replay Attack"):
        all_rules_after = load_rules()
        rules_after = [r for r in all_rules_after if r.get("active", False)]
        st.session_state.rules_after = rules_after

        result = replay(st.session_state.attack_txns, st.session_state.rules_before, rules_after)
        st.session_state.replay_result = result

    if st.session_state.replay_result:
        result = st.session_state.replay_result
        col1, col2 = st.columns(2)
        with col1:
            st.metric(
                "BEFORE fix -- bypassed",
                f"{result['before']['bypassed']}/{result['total_transactions']}",
            )
        with col2:
            st.metric(
                "AFTER fix -- bypassed",
                f"{result['after']['bypassed']}/{result['total_transactions']}",
            )

        if result["improved"]:
            st.success("\u2705 Defense improved detection -- same attack, now caught.")
        else:
            st.error("Defense did not improve detection.")

st.divider()

# ---------------------------------------------------------------------------
# Section 5 -- Scorecard
# ---------------------------------------------------------------------------
st.header("5. \U0001F4CA Scorecard")

section5_ready = st.session_state.replay_result is not None

if not section5_ready:
    st.info("Run a replay first.")
else:
 if st.button("Compute Scorecard"):
    from backend.testing.false_positive_test import run as run_fp_test

    fp_output = run_fp_test()

    scorecard = compute_scorecard(
        st.session_state.attack_txns,
        st.session_state.rules_before,
        st.session_state.rules_after,
        fp_output,
    )

    st.session_state.scorecard = scorecard

    if st.session_state.scorecard:
        sc = st.session_state.scorecard
        col1, col2, col3, col4 = st.columns(4)
        with col1:
            st.metric(
                "Attack detection",
                f"{sc['attack']['after']['detection_rate_pct']:.0f}%",
                delta=f"from {sc['attack']['before']['detection_rate_pct']:.0f}%",
            )
        with col2:
            st.metric("Fraud loss prevented", money(sc["headline"]["fraud_loss_prevented"]))
        with col3:
            st.metric("False positive rate", f"{sc['false_positives']['false_positive_rate_pct']:.1f}%")
        with col4:
            st.metric("Decision time", f"{sc['decision_time']['avg_ms_per_transaction']:.4f} ms/txn")

        st.caption(
            "Decision time is pure deterministic Python (rule_engine.evaluate) -- "
            "the LLM never sits in the live payment path."
        )
