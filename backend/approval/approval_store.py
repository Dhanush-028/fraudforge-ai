"""
Human approval store.

Tracks defense rule proposals awaiting human review. Simple
JSON-file backed store -- no database needed for the 3-day MVP.

A proposal is NEVER applied to rules_config.json automatically.
Only approve_and_apply() writes it to the config, and only after
a human explicitly approves it.
"""

import json
import os
from datetime import datetime

STORE_PATH = os.path.join(os.path.dirname(__file__), "..", "..", "data", "approvals.json")
RULES_CONFIG_PATH = os.path.join(os.path.dirname(__file__), "..", "rules", "rules_config.json")


def _load_store() -> list[dict]:
    if not os.path.exists(STORE_PATH):
        return []
    with open(STORE_PATH, "r") as f:
        return json.load(f)


def _save_store(records: list[dict]):
    os.makedirs(os.path.dirname(STORE_PATH), exist_ok=True)
    with open(STORE_PATH, "w") as f:
        json.dump(records, f, indent=2)


def submit_proposal(proposal: dict, weakness_explanation: str, attack_name: str) -> dict:
    records = _load_store()
    record = {
        "proposal": proposal,
        "weakness_explanation": weakness_explanation,
        "attack_name": attack_name,
        "status": "PENDING",
        "submitted_at": datetime.now().isoformat(),
        "decided_at": None,
    }
    records.append(record)
    _save_store(records)
    return record


def approve_and_apply(proposal_id: str) -> bool:
    records = _load_store()
    target = None
    for r in records:
        if r["proposal"]["id"] == proposal_id and r["status"] == "PENDING":
            target = r
            break

    if target is None:
        return False

    target["status"] = "APPROVED"
    target["decided_at"] = datetime.now().isoformat()
    _save_store(records)

    _apply_rule_to_config(target["proposal"])
    return True


def reject_proposal(proposal_id: str) -> bool:
    records = _load_store()
    target = None
    for r in records:
        if r["proposal"]["id"] == proposal_id and r["status"] == "PENDING":
            target = r
            break

    if target is None:
        return False

    target["status"] = "REJECTED"
    target["decided_at"] = datetime.now().isoformat()
    _save_store(records)
    return True


def _apply_rule_to_config(proposal: dict):
    with open(RULES_CONFIG_PATH, "r") as f:
        config = json.load(f)

    proposal = dict(proposal)
    proposal["active"] = True

    existing_ids = [r["id"] for r in config["rules"]]
    if proposal["id"] in existing_ids:
        for i, r in enumerate(config["rules"]):
            if r["id"] == proposal["id"]:
                config["rules"][i] = {**r, **proposal}
    else:
        config["rules"].append(proposal)

    with open(RULES_CONFIG_PATH, "w") as f:
        json.dump(config, f, indent=2)


if __name__ == "__main__":
    from backend.agents.red_team_agent import generate_attack
    from backend.agents.weakness_analyzer import analyze_weakness
    from backend.agents.defense_agent import propose_defense
    from backend.rules.rule_engine import load_rules

    all_rules = load_rules()
    active_rules = [r for r in all_rules if r.get("active", False)]
    active_rule_ids = [r["id"] for r in active_rules]

    transactions, attack_name, reasoning = generate_attack(active_rules)
    explanation = analyze_weakness(transactions, active_rule_ids, attack_name)
    proposal = propose_defense(explanation, transactions, attack_name)

    record = submit_proposal(proposal, explanation, attack_name)
    print(f"Submitted proposal '{proposal['id']}' -- status: {record['status']}")

    approved = approve_and_apply(proposal["id"])
    print(f"Approved and applied: {approved}")

    updated_rules = load_rules()
    matching = [r for r in updated_rules if r["id"] == proposal["id"]]
    print(f"Rule in config now: {matching}")