"""
Computes before/after metrics (deterministic, no LLM):
- Attack detection rate
- Attack success rate
- Estimated fraud loss
- False positive rate on genuine users
- Decision time

Outputs a scorecard dict/table for the dashboard.

Design note: compute_scorecard() takes explicit rules_before /
rules_after lists rather than reading "active" flags out of
rules_config.json. Once a proposal is approved via
approval_store.approve_and_apply(), it's written to disk
permanently -- so re-reading live config state on every run isn't
reproducible for a demo (there's no live "before" left once a rule
has been approved). Callers decide what "before" and "after" mean
for a given comparison and pass them in explicitly.
"""

import time

from backend.rules.rule_engine import evaluate


def _attack_metrics(attack_transactions, rules_before, rules_after):
    """
    Detection rate / success rate / estimated fraud loss, before vs
    after the proposed fix. "Loss" is the sum of attack-transaction
    amounts that were ALLOWED through -- i.e. money that would
    actually have moved.
    """
    before_results = {r["transaction_id"]: r for r in evaluate(attack_transactions, rules_before)}
    after_results = {r["transaction_id"]: r for r in evaluate(attack_transactions, rules_after)}

    def _summarize(results_by_id):
        total = len(attack_transactions)
        allowed_txns = [t for t in attack_transactions if results_by_id[t.transaction_id]["status"] == "ALLOWED"]
        detected = total - len(allowed_txns)
        loss = sum(t.amount for t in allowed_txns)
        return {
            "total_attack_transactions": total,
            "detected": detected,
            "bypassed": len(allowed_txns),
            "detection_rate_pct": round((detected / total * 100), 1) if total else 0.0,
            "estimated_fraud_loss": round(loss, 2),
        }

    return {
        "before": _summarize(before_results),
        "after": _summarize(after_results),
    }


def _false_positive_metrics(fp_test_output: dict):
    """
    Expects the dict returned by
    backend.testing.false_positive_test.run() -- reuse it rather
    than recompute, so the scorecard always matches the numbers
    shown in that test's own output.
    """
    return {
        "genuine_transactions_tested": fp_test_output["total_txns"],
        "genuine_transactions_blocked": fp_test_output["total_false_positives"],
        "false_positive_rate_pct": round(fp_test_output["false_positive_rate"], 1),
    }


def _decision_time_metrics(attack_transactions, rules_after, iterations=200):
    """
    Times the deterministic rule_engine.evaluate() call itself --
    NOT any LLM agent call. This is the number that matters for a
    real payment system: once a defense rule is approved, applying
    it to a live transaction is pure Python with no model in the
    loop, so approving a new rule adds zero latency to the live
    decision path. The LLM agents only ever run OFFLINE, to propose
    a rule for a human to review.
    """
    start = time.perf_counter()
    for _ in range(iterations):
        evaluate(attack_transactions, rules_after)
    elapsed = time.perf_counter() - start

    total_txns_evaluated = iterations * len(attack_transactions)
    avg_ms_per_batch = (elapsed / iterations) * 1000
    avg_ms_per_txn = (elapsed / total_txns_evaluated) * 1000 if total_txns_evaluated else 0.0

    return {
        "avg_ms_per_transaction": round(avg_ms_per_txn, 4),
        "avg_ms_per_batch_evaluation": round(avg_ms_per_batch, 4),
        "note": "Deterministic rule evaluation only -- LLM agents run offline to PROPOSE a rule, never in the live decision path.",
    }


def compute_scorecard(attack_transactions, rules_before, rules_after, fp_test_output: dict = None) -> dict:
    """
    Main entry point. Combines all four metric groups into one
    scorecard dict, ready to hand to the dashboard.

    fp_test_output: pass the dict returned by
    backend.testing.false_positive_test.run(). If omitted, that
    section of the scorecard is left as None so callers can skip the
    (slightly slower) false-positive suite when they don't need it.
    """
    scorecard = {
        "attack": _attack_metrics(attack_transactions, rules_before, rules_after),
        "decision_time": _decision_time_metrics(attack_transactions, rules_after),
        "false_positives": _false_positive_metrics(fp_test_output) if fp_test_output else None,
    }

    scorecard["headline"] = {
        "detection_rate_before_pct": scorecard["attack"]["before"]["detection_rate_pct"],
        "detection_rate_after_pct": scorecard["attack"]["after"]["detection_rate_pct"],
        "fraud_loss_prevented": round(
            scorecard["attack"]["before"]["estimated_fraud_loss"] - scorecard["attack"]["after"]["estimated_fraud_loss"], 2
        ),
        "false_positive_rate_pct": (
            scorecard["false_positives"]["false_positive_rate_pct"] if scorecard["false_positives"] else None
        ),
    }

    return scorecard


def print_scorecard(scorecard: dict):
    """Pretty-print for terminal / demo use, ahead of the dashboard existing."""
    a = scorecard["attack"]
    print("=" * 70)
    print("FRAUDFORGE SCORECARD")
    print("=" * 70)

    print("\nAttack Detection")
    print(f"  BEFORE fix: {a['before']['detected']}/{a['before']['total_attack_transactions']} detected "
          f"({a['before']['detection_rate_pct']}%), estimated loss Rs.{a['before']['estimated_fraud_loss']}")
    print(f"  AFTER  fix: {a['after']['detected']}/{a['after']['total_attack_transactions']} detected "
          f"({a['after']['detection_rate_pct']}%), estimated loss Rs.{a['after']['estimated_fraud_loss']}")
    print(f"  Fraud loss prevented: Rs.{scorecard['headline']['fraud_loss_prevented']}")

    dt = scorecard["decision_time"]
    print("\nDecision Time (deterministic rule evaluation)")
    print(f"  Avg per transaction: {dt['avg_ms_per_transaction']} ms")
    print(f"  {dt['note']}")

    if scorecard["false_positives"]:
        fp = scorecard["false_positives"]
        print("\nFalse Positives (genuine users)")
        print(f"  {fp['genuine_transactions_blocked']}/{fp['genuine_transactions_tested']} genuine transactions "
              f"incorrectly blocked ({fp['false_positive_rate_pct']}%)")
    else:
        print("\nFalse Positives: not computed (pass fp_test_output to compute_scorecard)")

    print("=" * 70)


if __name__ == "__main__":
    from backend.simulator.data_generator import build_split_transaction_attack
    from backend.rules.rule_engine import load_rules
    from backend.testing.false_positive_test import run as run_fp_test

    # Explicit before/after, independent of whatever's currently
    # "active" in rules_config.json -- keeps this demo reproducible
    # even after proposals have already been approved once.
    all_rules = {r["id"]: r for r in load_rules()}
    rules_before = [all_rules["amount_limit"], all_rules["account_velocity"]]
    rules_after = [
        all_rules["amount_limit"],
        all_rules["account_velocity"],
        all_rules["cross_account_velocity"],
        all_rules["device_rotation_detection"],
    ]

    attack_transactions = build_split_transaction_attack()

    fp_output = run_fp_test()
    scorecard = compute_scorecard(attack_transactions, rules_before, rules_after, fp_output)
    print_scorecard(scorecard)