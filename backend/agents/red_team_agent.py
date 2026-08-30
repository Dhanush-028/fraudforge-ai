"""
Red-Team Agent (LLM-powered).

Given the current active rules, prompts the LLM to generate a
structured JSON attack scenario designed to bypass them.

IMPORTANT: this file only calls the LLM and returns structured
JSON. It never decides risk scores or runs the attack itself --
that happens in engine/attack_runner.py using deterministic code.
"""
