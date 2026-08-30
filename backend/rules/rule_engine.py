"""
Deterministic fraud rule engine.

Pure Python, no LLM calls here. Takes a list of transactions,
returns BLOCKED / ALLOWED + reason for each, based on active rules
loaded from rules_config.json.

TODO Day 1:
- Rule 1: single transaction amount > threshold -> BLOCK
- Rule 2: account velocity (>5 txns in 10 min) -> FLAG
- evaluate(transactions, rules) -> results
"""
