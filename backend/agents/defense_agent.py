"""
Defense Agent (LLM-powered).

Given the weakness analysis, prompts the LLM to propose a new
rule in structured JSON matching rules/rule_types.py, so it can
actually be applied by the deterministic rule engine.

Must NOT be auto-applied -- goes to approval/approval_store.py
for human review first.
"""
