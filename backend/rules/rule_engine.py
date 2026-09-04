"""
Deterministic fraud rule engine.

Pure Python, no LLM calls here. Takes a list of transactions,
evaluates them against the active rules loaded from
rules_config.json, and returns a per-transaction verdict.

Rules implemented for Day 1:
1. amount_limit        -- block a single transaction over a threshold
2. account_velocity     -- flag an account with too many txns in a window
3. cross_account_velocity (NEW rule, initially NOT active) -- flag
   coordinated activity across accounts sharing a device/IP within
   a time window. This is the rule the Defense Agent is meant to
   propose on Day 2 -- it's included here so replay_engine can turn
   it on later and prove the fix works.
"""

import json
import os
from collections import defaultdict
from datetime import timedelta

from backend.simulator.schema import Transaction

RULES_CONFIG_PATH = os.path.join(os.path.dirname(__file__), "rules_config.json")


def load_rules(path: str = RULES_CONFIG_PATH) -> list[dict]:
    with open(path, "r") as f:
        config = json.load(f)
    return config["rules"]


def evaluate(transactions: list[Transaction], rules: list[dict]) -> list[dict]:
    """
    Returns a list of result dicts, one per transaction:
    {
        "transaction_id": ...,
        "status": "BLOCKED" | "FLAGGED" | "ALLOWED",
        "triggered_rules": [...],
    }
    """
    results = {
        t.transaction_id: {"transaction_id": t.transaction_id, "status": "ALLOWED", "triggered_rules": []}
        for t in transactions
    }

    for rule in rules:
        rule_type = rule["type"]

        if rule_type == "single_transaction_amount":
            _apply_amount_limit(transactions, rule, results)

        elif rule_type == "account_velocity":
            _apply_account_velocity(transactions, rule, results)

        elif rule_type == "cross_account_velocity":
            _apply_cross_account_velocity(transactions, rule, results)

        elif rule_type == "device_rotation_detection":
           _apply_device_rotation_detection(transactions, rule, results)

    return list(results.values())


def _apply_amount_limit(transactions, rule, results):
    threshold = rule["threshold"]
    for t in transactions:
        if t.amount > threshold:
            _flag(results, t.transaction_id, rule, "BLOCKED")


def _apply_account_velocity(transactions, rule, results):
    max_txns = rule["max_transactions"]
    window = timedelta(minutes=rule["window_minutes"])

    by_account = defaultdict(list)
    for t in transactions:
        by_account[t.account_id].append(t)

    for account_id, txns in by_account.items():
        txns.sort(key=lambda t: t.timestamp)
        for i, t in enumerate(txns):
            window_txns = [x for x in txns if t.timestamp - window <= x.timestamp <= t.timestamp]
            if len(window_txns) > max_txns:
                _flag(results, t.transaction_id, rule, "FLAGGED")


def _apply_cross_account_velocity(transactions, rule, results):
    """
    Proposed defense rule (inactive by default):
    flags coordinated activity across DIFFERENT accounts that share
    the same device_id AND ip_address within a time window, if the
    combined amount exceeds a threshold.
    """
    window = timedelta(minutes=rule["window_minutes"])
    amount_threshold = rule["combined_amount_threshold"]

    by_device_ip = defaultdict(list)
    for t in transactions:
        by_device_ip[(t.device_id, t.ip_address)].append(t)

    for key, txns in by_device_ip.items():
        txns.sort(key=lambda t: t.timestamp)
        for t in txns:
            window_txns = [x for x in txns if t.timestamp - window <= x.timestamp <= t.timestamp]
            accounts_involved = {x.account_id for x in window_txns}
            combined_amount = sum(x.amount for x in window_txns)

            if len(accounts_involved) > 1 and combined_amount > amount_threshold:
                for x in window_txns:
                    _flag(results, x.transaction_id, rule, "BLOCKED")


def _apply_device_rotation_detection(transactions, rule, results):
    """
    Proposed defense rule (inactive by default):
    flags a single account that uses an unusually high number of
    DISTINCT devices OR DISTINCT IPs within a time window -- catches
    the device-rotation attack strategy, which cross_account_velocity
    does not (that rule only looks across MULTIPLE accounts).

    Device count and IP count are checked against SEPARATE thresholds
    (max_distinct_devices, max_distinct_ips). They are deliberately
    not the same number: device identity is a much stronger signal
    than IP address alone. Real users legitimately churn through
    several IPs in a short window (mobile tower handoff, wifi<->
    cellular switching) without their device or account changing at
    all -- see backend/testing/false_positive_test.py's
    "mobile_network_flap" scenario, which is what motivated splitting
    this into two thresholds instead of one shared one.
    max_distinct_ips falls back to max_distinct_devices if not present
    in the rule config, for backward compatibility with older configs.
    """
    window = timedelta(minutes=rule["window_minutes"])
    max_distinct_devices = rule["max_distinct_devices"]
    max_distinct_ips = rule.get("max_distinct_ips", max_distinct_devices)

    by_account = defaultdict(list)
    for t in transactions:
        by_account[t.account_id].append(t)

    for account_id, txns in by_account.items():
        txns.sort(key=lambda t: t.timestamp)
        for t in txns:
            window_txns = [x for x in txns if t.timestamp - window <= x.timestamp <= t.timestamp]
            distinct_devices = {x.device_id for x in window_txns}
            distinct_ips = {x.ip_address for x in window_txns}

            if len(distinct_devices) > max_distinct_devices or len(distinct_ips) > max_distinct_ips:
                for x in window_txns:
                    _flag(results, x.transaction_id, rule, "BLOCKED")

def _flag(results, transaction_id, rule, status):
    entry = results[transaction_id]
    # BLOCKED takes priority over FLAGGED
    if status == "BLOCKED" or entry["status"] == "ALLOWED":
        entry["status"] = status
    entry["triggered_rules"].append(rule["id"])


if __name__ == "__main__":
    from backend.simulator.data_generator import build_split_transaction_attack

    attack_txns = build_split_transaction_attack()
    active_rules = [r for r in load_rules() if r["id"] in ("amount_limit", "account_velocity")]

    results = evaluate(attack_txns, active_rules)

    bypassed = all(r["status"] == "ALLOWED" for r in results)
    print(f"Attack bypassed existing rules: {bypassed}")
    for r in results:
        print(r)