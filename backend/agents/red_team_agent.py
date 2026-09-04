"""
Red-Team Agent.

Given the currently ACTIVE fraud rules, generates a synthetic
adversarial transaction scenario designed to bypass them.

Flow: LLM (or mock) -> raw JSON -> Python validation
      (rule_types.validate_attack_json) -> Transaction objects
      -> handed to the simulator/rule engine.

The LLM NEVER decides whether an attack succeeds -- it only
proposes a scenario. Python validates the shape, and the existing
deterministic rule_engine.evaluate() decides BLOCKED/ALLOWED.

Set USE_REAL_LLM = True once you have ANTHROPIC_API_KEY in .env.
Until then, generate_attack() uses a hardcoded mock response so
the rest of the pipeline can be built and tested independently.
"""

import json
import os
from datetime import datetime, timedelta

from backend.rules.rule_types import validate_attack_json, AttackValidationError
from backend.simulator.schema import Transaction

USE_REAL_LLM = False  # flip to True once ANTHROPIC_API_KEY is set in .env

DEMO_MODE = True  # keeps mock-attack timestamps fixed across runs, for
                   # reproducible screenshots/recordings. The mock attack's
                   # amounts/devices/IPs below are already hardcoded regardless
                   # of this flag -- DEMO_MODE only fixes the base timestamp so
                   # every take shows identical times, not just identical
                   # amounts. Set to False for normal/production use, where
                   # each attack should be timestamped "now".
DEMO_BASE_TIME = datetime(2026, 1, 1, 9, 0, 0)

SYSTEM_PROMPT = """You are a Red-Team AI testing a payment fraud detection system in a fully synthetic sandbox.
Generate an adversarial synthetic transaction scenario that attempts to bypass the supplied fraud rules.
The scenario must remain within the provided schema and must be executable by the simulator.
Do not use real payment data or real systems. Respond ONLY with valid JSON, no other text."""


def _build_user_prompt(active_rules: list[dict]) -> str:
    schema_description = {
        "attack_name": "short label for this attack strategy",
        "reasoning": "1-2 sentence explanation of why this might bypass the rules",
        "transactions": [
            {
                "account_id": "string",
                "device_id": "string",
                "ip_address": "string",
                "amount": "number",
                "minute_offset": "number (minutes from attack start, 0-1440)",
            }
        ],
    }
    return (
        f"Current active fraud rules:\n{json.dumps(active_rules, indent=2)}\n\n"
        f"Respond with JSON matching this exact schema:\n{json.dumps(schema_description, indent=2)}\n\n"
        f"Generate a NEW attack strategy different from simple transaction splitting if possible "
        f"(e.g. device rotation, IP rotation, slow/low-velocity timing). "
        f"Keep it to 5-15 transactions total."
    )


def _call_mock_llm(active_rules: list[dict]) -> str:
    """
    Hardcoded stand-in for the LLM response. Deliberately generates
    a DIFFERENT strategy than the hardcoded example attack (device
    rotation instead of pure account splitting), to prove the agent
    isn't just replaying the one scenario from Day 1.
    """
    mock_response = {
        "attack_name": "device_rotation_low_velocity",
        "reasoning": (
            "Uses one account but rotates through multiple devices and IPs, "
            "with small amounts spaced just under the velocity window, to "
            "avoid triggering per-account or per-device thresholds."
        ),
        "transactions": [
            {"account_id": "ACC_MOCK01", "device_id": "DEV_M1", "ip_address": "192.168.10.1", "amount": 4800, "minute_offset": 0},
            {"account_id": "ACC_MOCK01", "device_id": "DEV_M2", "ip_address": "192.168.10.2", "amount": 4700, "minute_offset": 1},
            {"account_id": "ACC_MOCK01", "device_id": "DEV_M3", "ip_address": "192.168.10.3", "amount": 4900, "minute_offset": 3},
            {"account_id": "ACC_MOCK01", "device_id": "DEV_M4", "ip_address": "192.168.10.4", "amount": 4600, "minute_offset": 5},
        ],
    }
    return json.dumps(mock_response)


def _call_real_llm(active_rules: list[dict]) -> str:
    """
    Real Anthropic API call. Only used when USE_REAL_LLM = True.
    Requires ANTHROPIC_API_KEY in your environment / .env file.
    """
    import anthropic  # local import so the mock path never requires this package

    client = anthropic.Anthropic()  # reads ANTHROPIC_API_KEY from env
    message = client.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=1000,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": _build_user_prompt(active_rules)}],
    )
    return message.content[0].text


def generate_attack(active_rules: list[dict], base_time: datetime = None) -> list[Transaction]:
    """
    Main entry point. Returns a validated list of Transaction objects,
    or raises AttackValidationError if the LLM output is malformed.
    """
    if base_time is None:
        base_time = DEMO_BASE_TIME if DEMO_MODE else datetime.now()
    raw_text = _call_real_llm(active_rules) if USE_REAL_LLM else _call_mock_llm(active_rules)

    raw_text = raw_text.strip()
    if raw_text.startswith("```"):
        raw_text = raw_text.strip("`")
        if raw_text.startswith("json"):
            raw_text = raw_text[4:]

    try:
        raw_json = json.loads(raw_text)
    except json.JSONDecodeError as e:
        raise AttackValidationError(f"LLM did not return valid JSON: {e}")

    validated_txns = validate_attack_json(raw_json)

    transactions = []
    for i, t in enumerate(validated_txns):
        transactions.append(
            Transaction(
                transaction_id=f"RT_{i:03d}",
                account_id=t["account_id"],
                user_id="USR_REDTEAM_GENERATED",
                device_id=t["device_id"],
                ip_address=t["ip_address"],
                amount=float(t["amount"]),
                timestamp=base_time + timedelta(minutes=t["minute_offset"]),
                is_fraud_label=True,
            )
        )

    return transactions, raw_json.get("attack_name", "unnamed"), raw_json.get("reasoning", "")


if __name__ == "__main__":
    from backend.rules.rule_engine import load_rules

    all_rules = load_rules()
    active_rules = [r for r in all_rules if r.get("active", False)]

    transactions, attack_name, reasoning = generate_attack(active_rules)

    print(f"Attack name: {attack_name}")
    print(f"Reasoning: {reasoning}")
    print(f"Generated {len(transactions)} transactions:")
    for t in transactions:
        print(f"  {t.account_id} | {t.device_id} | {t.ip_address} | Rs.{t.amount} | {t.timestamp.strftime('%H:%M:%S')}")