# 🛡️ FraudForge AI

**Forging stronger fraud defenses through AI-driven adversarial testing**

FraudForge AI is a sandboxed AI red-team-and-validation platform for payment-risk systems. Instead of only asking *"is this transaction fraudulent?"*, it asks *"can the existing fraud-defense system itself be defeated?"* — then proves whether a proposed fix actually works, without breaking real customers.

---

## The Problem

Traditional fraud-detection systems are built to catch known fraud patterns, but rarely test **themselves** for blind spots. Rules like "block transactions over ₹10,000" or "flag 5+ transactions in 10 minutes" can be bypassed by simple coordination — splitting amounts across multiple accounts, rotating devices, or spacing out timing. These gaps often go undiscovered until real fraud exploits them.

## How It Works

```
🥷 ATTACK
     ↓
💳 SIMULATE
     ↓
❌ BYPASS
     ↓
🔍 FIND WEAKNESS
     ↓
🛡️ RECOMMEND DEFENSE
     ↓
👤 HUMAN APPROVAL
     ↓
🔄 REPLAY
     ↓
📊 BEFORE vs AFTER
```

An AI Red-Team agent generates synthetic adversarial transaction patterns designed to bypass the current fraud rules, in a fully synthetic sandbox — no real accounts, credentials, or payment data involved. When an attack succeeds, a Weakness Analyzer explains why, and a Defense Agent proposes a new rule. A human reviews and approves the fix before it's applied. The same attack is then replayed against the updated rules, and a genuine-user test set is run through both rule sets to measure whether the fix improves detection **without** increasing false positives on real customers.

## What's Genuinely Novel Here

AI-driven adversarial testing of fraud/security models is an established area of security research. What FraudForge AI contributes is a **working, closed-loop implementation** of that idea specifically for payment-risk rule engines — one that goes attack → explain → propose → approve → replay → measure, end to end, with a live before/after scorecard including false-positive impact on legitimate users. Most red-team exercises stop at "we found a weakness"; FraudForge also proves the fix is safe to deploy.

## Tech Stack

- Python (FastAPI/Flask backend)
- Streamlit (dashboard/frontend)
- SQLite (storage)
- Pandas (data handling)
- LLM API (Anthropic/OpenAI) — used only for attack generation, weakness analysis, and defense recommendation reasoning
- **All numerical risk scoring, rule evaluation, and metrics are deterministic Python — never LLM-decided.**

## How to Run It Locally

```bash
git clone https://github.com/yourusername/fraudforge-ai.git
cd fraudforge-ai
pip install -r requirements.txt
cp .env.example .env   # add your LLM API key
streamlit run frontend/app.py
```

You should see the dashboard walk through: Attack → Bypass → Weakness → Defense → Approval → Replay → Scorecard.

## Demo

*(screenshot or GIF of the dashboard goes here)*

## Known Limitations

- All data (attacks, legitimate users, transactions) is synthetic, generated for this sandbox — not validated against real-world fraud data.
- The rule engine covers a small, illustrative set of fraud rules (amount limits, account/device/IP velocity), not a production-scale rule library.
- This is a proof-of-concept for the red-team/defense-validation *workflow*, not a production-ready fraud system.

## Team

*(your names / hackathon name here)*
