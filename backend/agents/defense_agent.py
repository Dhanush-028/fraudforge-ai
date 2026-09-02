"""
Defense Agent.

Given the weakness analysis + the attack that exposed it, proposes
ONE new fraud detection rule as structured JSON that the existing
rule engine can actually apply.

Flow: LLM (or mock) -> raw JSON -> Python validation
      (rule_types.validate_rule_proposal_json) -> handed to
      approval_store.py for human review. NEVER auto-applied.
"""

import json

from backend.rules.rule_types import validate_rule_proposal_json, AttackValidationError
from backend.simulator.schema import Transaction

USE_REAL_LLM = False

SYSTEM_PROMPT = """You are a Defense Agent proposing a new fraud detection rule for a payment-risk
system, in a fully synthetic sandbox. Given a weakness analysis explaining how an attack bypassed
the current rules, propose ONE new rule that would address it. Respond ONLY with valid JSON, no
other text. The rule's "type" must be one the rule engine already supports."""

SUPPORTED_RULE_TYPES_HELP = {
    "cross_account_velocity": {
        "fields": ["window_minutes", "combined_amount_threshold"],
        "catches": "coordinated activity across MULTIPLE accounts sharing a device/IP",
    },
    "device_rotation_detection": {
        "fields": ["window_minutes", "max_distinct_devices"],
        "catches": "a SINGLE account using an unusually high number of distinct devices/IPs",
    },
}


def _detect_attack_shape(transactions: list[Transaction]) -> str:
    accounts = {t.account_id for t in transactions}
    devices = {t.device_id for t in transactions}

    if len(accounts) == 1 and len(devices) > 1:
        return "device_rotation_detection"
    elif len(accounts) > 1:
        return "cross_account_velocity"
    else:
        return "device_rotation_detection"


def _call_mock_llm(weakness_explanation: str, transactions: list[Transaction], attack_name: str) -> str:
    rule_type = _detect_attack_shape(transactions)

    if rule_type == "device_rotation_detection":
        proposal = {
            "id": "device_rotation_detection",
            "type": "device_rotation_detection",
            "window_minutes": 10,
            "max_distinct_devices": 2,
            "action": "block",
            "explanation": (
                "Flags a single account that transacts from more than 2 distinct devices or IPs "
                "within a 10-minute window, since legitimate users rarely switch devices that "
                "quickly. Addresses the weakness where account-velocity and amount rules only "
                "look at ONE signal at a time and miss device/IP rotation."
            ),
            "affected_legitimate_users": (
                "Users who genuinely switch between phone, laptop, and browser rapidly (e.g. "
                "starting a payment on mobile, finishing on desktop) could be flagged -- worth "
                "validating against real usage patterns before deploying."
            ),
        }
    else:
        proposal = {
            "id": "cross_account_velocity",
            "type": "cross_account_velocity",
            "window_minutes": 10,
            "combined_amount_threshold": 10000,
            "action": "block",
            "explanation": (
                "Aggregates transaction amounts across DIFFERENT accounts that share the same "
                "device_id and ip_address within a 10-minute window. Addresses the weakness "
                "where each account is evaluated independently and split transactions slip "
                "under per-account thresholds."
            ),
            "affected_legitimate_users": (
                "Shared devices in households or shared networks (e.g. office Wi-Fi) with "
                "multiple real accounts transacting close together could be flagged -- worth "
                "validating against real usage patterns before deploying."
            ),
        }

    return json.dumps(proposal)


def _call_real_llm(weakness_explanation: str, transactions: list[Transaction], attack_name: str) -> str:
    import anthropic

    client = anthropic.Anthropic()
    user_prompt = (
        f"Weakness analysis:\n{weakness_explanation}\n\n"
        f"Attack name: {attack_name}\n\n"
        f"Rule types the engine supports and what they catch:\n"
        f"{json.dumps(SUPPORTED_RULE_TYPES_HELP, indent=2)}\n\n"
        f"Propose ONE rule as JSON with fields: id, type, action, plus the type's required fields, "
        f"plus 'explanation' and 'affected_legitimate_users'."
    )

    message = client.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=500,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": user_prompt}],
    )
    return message.content[0].text


def propose_defense(weakness_explanation: str, transactions: list[Transaction], attack_name: str) -> dict:
    raw_text = (
        _call_real_llm(weakness_explanation, transactions, attack_name)
        if USE_REAL_LLM
        else _call_mock_llm(weakness_explanation, transactions, attack_name)
    )

    raw_text = raw_text.strip()
    if raw_text.startswith("```"):
        raw_text = raw_text.strip("`")
        if raw_text.startswith("json"):
            raw_text = raw_text[4:]

    try:
        raw_json = json.loads(raw_text)
    except json.JSONDecodeError as e:
        raise AttackValidationError(f"Defense Agent did not return valid JSON: {e}")

    return validate_rule_proposal_json(raw_json)


if __name__ == "__main__":
    from backend.agents.red_team_agent import generate_attack
    from backend.agents.weakness_analyzer import analyze_weakness
    from backend.rules.rule_engine import load_rules

    all_rules = load_rules()
    active_rules = [r for r in all_rules if r.get("active", False)]
    active_rule_ids = [r["id"] for r in active_rules]

    transactions, attack_name, reasoning = generate_attack(active_rules)
    explanation = analyze_weakness(transactions, active_rule_ids, attack_name)
    proposal = propose_defense(explanation, transactions, attack_name)

    print(f"Attack: {attack_name}")
    print(f"Weakness: {explanation}\n")
    print("🛡️ Proposed Defense Rule:")
    print(json.dumps(proposal, indent=2))