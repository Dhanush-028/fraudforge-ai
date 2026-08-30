"""
FraudForge AI -- single-file Streamlit dashboard.

Sections (use st.tabs or sequential headers):
1. Attack demo        -- attack generated, run through rules, bypass shown
2. Weakness + Defense  -- LLM explanation + proposed new rule
3. Human approval      -- approve/reject button
4. Replay results      -- before vs after
5. Scorecard           -- detection rate, false positives, fraud loss

Keep everything in one file for the 3-day MVP. Split into
frontend/pages/ later only if this file becomes unmanageable.
"""

import streamlit as st

st.set_page_config(page_title="FraudForge AI", layout="wide")
st.title("🛡️ FraudForge AI")
st.caption("Forging stronger fraud defenses through AI-driven adversarial testing")

# TODO: wire up backend calls here
