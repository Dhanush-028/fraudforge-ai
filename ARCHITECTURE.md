# FraudForge AI — Architecture

## Core Principle: LLM Reasons, Python Decides

- **LLM-powered (`backend/agents/`)**: attack scenario generation, weakness
  explanation, defense rule recommendation, human-readable reports.
- **Deterministic (`backend/simulator/`, `backend/rules/`, `backend/engine/`)**:
  transaction simulation, rule evaluation, risk scoring, replay, metrics,
  false-positive calculations.

The LLM never touches money math or makes a final block/allow decision.
It only proposes structured JSON that deterministic code validates and applies.

## Flow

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

## Module Map

| Module | Responsibility | Uses LLM? |
|---|---|---|
| `simulator/` | Generate synthetic users/accounts/transactions | No |
| `rules/` | Evaluate transactions against active rules | No |
| `agents/` | Generate attacks, explain weaknesses, propose defenses | Yes |
| `engine/` | Run attacks, replay, compute scorecard | No |
| `approval/` | Track human approve/reject decisions | No |
| `frontend/` | Streamlit dashboard | No |
