"""
Replay engine.

Re-runs the SAME attack transactions against the rules BEFORE and
AFTER a defense fix, to prove the fix works. Pure deterministic
Python -- reuses rule_engine.evaluate(), no LLM.
"""

from backend.rules.rule_engine import evaluate


def replay(transactions, rules_before: list[dict], rules_after: list[dict]) -> dict:
    before_results = evaluate(transactions, rules_before)
    after_results = evaluate(transactions, rules_after)

    before_blocked = sum(1 for r in before_results if r["status"] in ("BLOCKED", "FLAGGED"))
    after_blocked = sum(1 for r in after_results if r["status"] in ("BLOCKED", "FLAGGED"))

    return {
        "total_transactions": len(transactions),
        "before": {
            "results": before_results,
            "blocked_or_flagged": before_blocked,
            "bypassed": len(transactions) - before_blocked,
        },
        "after": {
            "results": after_results,
            "blocked_or_flagged": after_blocked,
            "bypassed": len(transactions) - after_blocked,
        },
        "improved": after_blocked > before_blocked,
    }


if __name__ == "__main__":
    from backend.agents.red_team_agent import generate_attack
    from backend.agents.weakness_analyzer import analyze_weakness
    from backend.agents.defense_agent import propose_defense
    from backend.approval.approval_store import submit_proposal, approve_and_apply
    from backend.rules.rule_engine import load_rules

    print("=" * 60)
    print("FraudForge AI -- Full Loop: Attack -> Defense -> Replay")
    print("=" * 60)

    all_rules = load_rules()
    rules_before = [r for r in all_rules if r.get("active", False)]
    rule_ids_before = [r["id"] for r in rules_before]

    transactions, attack_name, reasoning = generate_attack(rules_before)
    print(f"\n1. Attack generated: {attack_name}")

    explanation = analyze_weakness(transactions, rule_ids_before, attack_name)
    print(f"\n2. Weakness identified:\n{explanation}")

    proposal = propose_defense(explanation, transactions, attack_name)
    print(f"\n3. Defense proposed: {proposal['id']}")

    submit_proposal(proposal, explanation, attack_name)
    approve_and_apply(proposal["id"])
    print(f"\n4. Human approved -- rule '{proposal['id']}' now active in config.")

    all_rules_after = load_rules()
    rules_after = [r for r in all_rules_after if r.get("active", False)]

    result = replay(transactions, rules_before, rules_after)

    print(f"\n5. Replay results:")
    print(f"   BEFORE fix -- bypassed: {result['before']['bypassed']}/{result['total_transactions']}")
    print(f"   AFTER fix  -- bypassed: {result['after']['bypassed']}/{result['total_transactions']}")
    print(f"\n>>> Defense improved detection: {result['improved']} <<<")