"""
Schema/type definitions that ANY LLM output (Red-Team attacks or
Defense Agent rule proposals) must conform to, so raw JSON from the
LLM can be validated in plain Python before it ever touches the
simulator or rule engine.

No LLM calls live here -- just schema + validation logic.
"""

REQUIRED_ATTACK_TXN_FIELDS = {
    "account_id": str,
    "device_id": str,
    "ip_address": str,
    "amount": (int, float),
    "minute_offset": (int, float),  # minutes from attack start time
}

ALLOWED_RULE_TYPES = {
    "single_transaction_amount",
    "account_velocity",
    "cross_account_velocity",
    "device_rotation_detection",
}


class AttackValidationError(Exception):
    pass


def validate_attack_json(raw: dict) -> list[dict]:
    """
    Validates the Red-Team Agent's raw JSON output.

    Expected shape:
    {
        "attack_name": "short label",
        "reasoning": "1-2 sentence explanation of the strategy",
        "transactions": [
            {"account_id": "...", "device_id": "...", "ip_address": "...",
             "amount": 5000, "minute_offset": 0},
            ...
        ]
    }

    Returns the validated list of transaction dicts.
    Raises AttackValidationError on any problem -- caller must not
    proceed to the simulator/rule engine if this raises.
    """
    if not isinstance(raw, dict):
        raise AttackValidationError("Top-level response is not a JSON object.")

    if "transactions" not in raw or not isinstance(raw["transactions"], list):
        raise AttackValidationError("Missing or invalid 'transactions' list.")

    if len(raw["transactions"]) == 0:
        raise AttackValidationError("Attack must contain at least one transaction.")

    if len(raw["transactions"]) > 100:
        raise AttackValidationError("Attack exceeds max allowed transactions (100) -- refusing to run.")

    for i, txn in enumerate(raw["transactions"]):
        if not isinstance(txn, dict):
            raise AttackValidationError(f"Transaction {i} is not a JSON object.")

        for field_name, expected_type in REQUIRED_ATTACK_TXN_FIELDS.items():
            if field_name not in txn:
                raise AttackValidationError(f"Transaction {i} missing required field '{field_name}'.")
            if not isinstance(txn[field_name], expected_type):
                raise AttackValidationError(
                    f"Transaction {i} field '{field_name}' has wrong type "
                    f"(expected {expected_type}, got {type(txn[field_name])})."
                )

        if txn["amount"] <= 0:
            raise AttackValidationError(f"Transaction {i} amount must be positive.")

        if txn["amount"] > 10_000_000:
            raise AttackValidationError(f"Transaction {i} amount unrealistically large -- refusing to run.")

        if txn["minute_offset"] < 0 or txn["minute_offset"] > 1440:
            raise AttackValidationError(f"Transaction {i} minute_offset out of allowed range (0-1440).")

        if not txn["account_id"].strip() or not txn["device_id"].strip() or not txn["ip_address"].strip():
            raise AttackValidationError(f"Transaction {i} has an empty account_id/device_id/ip_address.")

    return raw["transactions"]


def validate_rule_proposal_json(raw: dict) -> dict:
    """
    Validates the Defense Agent's proposed new rule.

    Expected shape matches rules_config.json entries, e.g.:
    {
        "id": "cross_account_velocity",
        "type": "cross_account_velocity",
        "window_minutes": 10,
        "combined_amount_threshold": 10000,
        "action": "block",
        "explanation": "..."
    }
    """
    if not isinstance(raw, dict):
        raise AttackValidationError("Rule proposal is not a JSON object.")

    required = ["id", "type", "action"]
    for field_name in required:
        if field_name not in raw:
            raise AttackValidationError(f"Rule proposal missing required field '{field_name}'.")

    if raw["type"] not in ALLOWED_RULE_TYPES:
        raise AttackValidationError(
            f"Rule proposal type '{raw['type']}' is not a type the rule engine supports: {ALLOWED_RULE_TYPES}"
        )

    return raw