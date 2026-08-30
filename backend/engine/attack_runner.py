"""
Attack runner.

Two entrypoints:
1. main() -- Day 1 checkpoint: hardcoded example attack vs active rules.
2. run_red_team_pipeline() -- Day 2: AI-generated attack vs active rules.

Run from the project root with:
    python -m backend.engine.attack_runner              (Day 1)
    python -m backend.engine.attack_runner --red-team    (Day 2)
"""

from backend.simulator.data_generator import build_split_transaction_attack, generate_normal_transactions
from backend.rules.rule_engine import evaluate, load_rules


def run_active_rules_only(transactions, rules):
    active_rules = [r for r in rules if r.get("active", False)]
    return evaluate(transactions, active_rules), active_rules


def main():
    print("=" * 60)
    print("FraudForge AI -- Day 1 Checkpoint")
    print("=" * 60)

    all_rules = load_rules()

    attack_txns = build_split_transaction_attack()
    attack_results, active_rules = run_active_rules_only(attack_txns, all_rules)

    print(f"\nActive rules: {[r['id'] for r in active_rules]}")
    print(f"\nAttack: 3 accounts x 4 transactions of Rs.5000 each, same device/IP, "
          f"~8-minute window. Total moved: Rs.{sum(t.amount for t in attack_txns):,.0f}\n")

    for r in attack_results:
        print(f"  {r['transaction_id']}: {r['status']} (rules triggered: {r['triggered_rules'] or 'none'})")

    bypassed = all(r["status"] == "ALLOWED" for r in attack_results)
    print(f"\n>>> Attack bypassed existing rules: {bypassed} <<<")

    normal_txns = generate_normal_transactions(50)
    normal_results, _ = run_active_rules_only(normal_txns, all_rules)
    allowed_count = sum(1 for r in normal_results if r["status"] == "ALLOWED")
    print(f"\nBaseline check: {allowed_count}/{len(normal_results)} normal transactions allowed "
          f"(some may be flagged/blocked at random by chance -- expected with random test data).")


def run_red_team_pipeline():
    """
    The Day 2 success command:
    AI generates a valid attack -> simulator executes it ->
    rule engine determines BLOCKED/ALLOWED.
    """
    from backend.agents.red_team_agent import generate_attack
    from backend.rules.rule_types import AttackValidationError

    print("=" * 60)
    print("FraudForge AI -- Red-Team Agent Pipeline")
    print("=" * 60)

    all_rules = load_rules()
    active_rules = [r for r in all_rules if r.get("active", False)]
    print(f"\nActive rules given to Red-Team Agent: {[r['id'] for r in active_rules]}")

    try:
        transactions, attack_name, reasoning = generate_attack(active_rules)
    except AttackValidationError as e:
        print(f"\n>>> Red-Team Agent output FAILED validation: {e} <<<")
        print(">>> Refusing to run invalid attack against the simulator. <<<")
        return

    print(f"\nAttack name: {attack_name}")
    print(f"Reasoning: {reasoning}")
    print(f"Validated {len(transactions)} transactions -- passed schema check.\n")

    results = evaluate(transactions, active_rules)
    for r in results:
        print(f"  {r['transaction_id']}: {r['status']} (rules triggered: {r['triggered_rules'] or 'none'})")

    bypassed = all(r["status"] == "ALLOWED" for r in results)
    print(f"\n>>> AI-generated attack bypassed existing rules: {bypassed} <<<")

    if bypassed:
        from backend.agents.weakness_analyzer import analyze_weakness, WeaknessAnalysisError

        active_rule_ids = [r["id"] for r in active_rules]
        try:
            explanation = analyze_weakness(transactions, active_rule_ids, attack_name)
            print(f"\n🔍 Weakness Analysis:\n{explanation}")
        except WeaknessAnalysisError as e:
            print(f"\n>>> Weakness Analyzer failed: {e} <<<")


if __name__ == "__main__":
    import sys
    if "--red-team" in sys.argv:
        run_red_team_pipeline()
    else:
        main()