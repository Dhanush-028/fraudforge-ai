"""
Day 3 -- Genuine-user false-positive test.

Question this answers: do the two PROPOSED defense rules
(cross_account_velocity, device_rotation_detection) block real,
non-fraudulent behavior?

Each scenario below is a plausible legitimate usage pattern that sits
close to the attack's shape -- these are the tests that matter.
Trivial, unrelated normal traffic proves nothing, so it isn't here;
see backend/simulator/data_generator.py::generate_normal_transactions
for that baseline instead.

Run: python -m backend.testing.false_positive_test
"""

import random
from datetime import datetime, timedelta

from backend.simulator.schema import Transaction
from backend.simulator.data_generator import _random_id, _random_ip
from backend.rules.rule_engine import evaluate, load_rules

DEMO_SEED = 42  # re-applied at the top of run(), not just at import time -- a
                 # module-level random.seed() only fires once per process, so a
                 # second call within the same Streamlit session (or any long-
                 # running process) would silently drift to different amounts.


def _all_defense_rules():
    """
    All four rules, including the two still marked "active": false in
    rules_config.json. We're testing the PROPOSED fixes here -- what
    would happen to real users if they got approved -- not just what's
    currently live. evaluate() itself doesn't look at the "active"
    flag; it evaluates whatever rule list it's handed.
    """
    return load_rules()


# ---------------------------------------------------------------------
# Scenario builders -- each returns (name, explanation, list[Transaction])
# ---------------------------------------------------------------------

def scenario_shared_family_device(base_time):
    """
    3 family members share ONE physical device (e.g. a household
    tablet) and the same home IP, each making a small unrelated
    purchase within a few minutes. Combined spend can cross the
    10,000 cross-account threshold even though nothing fraudulent
    is happening.
    """
    device = _random_id("DEV")
    ip = _random_ip()
    accounts = [_random_id("ACC") for _ in range(3)]
    txns = []
    offset = 0
    for acc in accounts:
        txns.append(Transaction(
            transaction_id=_random_id("GEN"),
            account_id=acc,
            user_id=_random_id("USR"),
            device_id=device,
            ip_address=ip,
            amount=round(random.uniform(3000, 4500), 2),
            timestamp=base_time + timedelta(minutes=offset),
            is_fraud_label=False,
        ))
        offset += 2
    explanation = "Same device + IP, 3 accounts, unrelated purchases -- may cross the combined-amount threshold"
    return "Shared family device", explanation, txns


def scenario_office_shared_ip(base_time):
    """
    5 coworkers behind the same office NAT IP, each on their OWN
    device, making unrelated purchases. Same IP, different devices --
    should NOT match cross_account_velocity, which keys on
    (device_id, ip_address) together, not IP alone.
    """
    ip = _random_ip()
    txns = []
    offset = 0
    for _ in range(5):
        txns.append(Transaction(
            transaction_id=_random_id("GEN"),
            account_id=_random_id("ACC"),
            user_id=_random_id("USR"),
            device_id=_random_id("DEV"),
            ip_address=ip,
            amount=round(random.uniform(2000, 4000), 2),
            timestamp=base_time + timedelta(minutes=offset),
            is_fraud_label=False,
        ))
        offset += 1
    explanation = "Same IP (office NAT), 5 coworkers, 5 distinct devices -- tests the device+IP pairing, not IP alone"
    return "Office shared IP", explanation, txns


def scenario_checkout_device_handoff(base_time):
    """
    One genuine user starts checkout on a laptop, finishes on a
    phone a few minutes later (cart-abandonment recovery). 2
    distinct devices -- exactly at the max_distinct_devices boundary,
    so it should stay ALLOWED since the rule only fires when the
    count is strictly greater than 2.
    """
    account = _random_id("ACC")
    user = _random_id("USR")
    txns = [
        Transaction(
            transaction_id=_random_id("GEN"), account_id=account, user_id=user,
            device_id=_random_id("DEV"), ip_address=_random_ip(),
            amount=round(random.uniform(500, 2000), 2),
            timestamp=base_time, is_fraud_label=False,
        ),
        Transaction(
            transaction_id=_random_id("GEN"), account_id=account, user_id=user,
            device_id=_random_id("DEV"), ip_address=_random_ip(),
            amount=round(random.uniform(500, 2000), 2),
            timestamp=base_time + timedelta(minutes=4), is_fraud_label=False,
        ),
    ]
    explanation = "Same user, 2 devices within the window -- exactly at the max_distinct_devices boundary (2)"
    return "Cart-abandonment device handoff", explanation, txns


def scenario_mobile_network_flap(base_time):
    """
    One genuine user, ONE device, but their carrier/wifi reassigns
    their IP 3 times in quick succession (tower handoff, wifi<->
    cellular switch). Same device_id throughout, but 3 distinct IPs
    trips device_rotation_detection's IP-count check (> 2).
    """
    account = _random_id("ACC")
    user = _random_id("USR")
    device = _random_id("DEV")
    txns = []
    for i in range(3):
        txns.append(Transaction(
            transaction_id=_random_id("GEN"), account_id=account, user_id=user,
            device_id=device, ip_address=_random_ip(),
            amount=round(random.uniform(500, 3000), 2),
            timestamp=base_time + timedelta(minutes=i * 3),
            is_fraud_label=False,
        ))
    explanation = "Same device, 3 distinct IPs from network reassignment -- no device or account change at all"
    return "Mobile network IP flap", explanation, txns


def scenario_rapid_errands(base_time):
    """
    One genuine user runs errands: groceries, gas, coffee, pharmacy,
    parking, a snack -- 6 real, unrelated small purchases within 10
    minutes, same device/IP throughout. Tests whether
    account_velocity's max_transactions=5 is realistic for an
    active real-world user.
    """
    account = _random_id("ACC")
    user = _random_id("USR")
    device = _random_id("DEV")
    ip = _random_ip()
    txns = []
    for i in range(6):
        txns.append(Transaction(
            transaction_id=_random_id("GEN"), account_id=account, user_id=user,
            device_id=device, ip_address=ip,
            amount=round(random.uniform(50, 800), 2),
            timestamp=base_time + timedelta(minutes=i * 1.5),
            is_fraud_label=False,
        ))
    explanation = "Same user/device/IP, 6 small unrelated errands in 10 min -- tests the max_transactions=5 cap"
    return "Rapid errands", explanation, txns


def scenario_family_rent_split(base_time):
    """
    Hardest case: 3 roommates each pay their share of rent from
    their OWN accounts and OWN phones, but from the same shared
    apartment router (same IP). Different devices means
    cross_account_velocity won't match (it requires the SAME
    device_id too). Included to document a known blind spot: this
    is currently safe only because the rule keys on device+IP
    together -- an attacker rotating real devices behind one shared
    IP would slip through the same gap. Worth a callout in the
    writeup, not a rule change today.
    """
    ip = _random_ip()
    accounts = [_random_id("ACC") for _ in range(3)]
    txns = []
    offset = 0
    for acc in accounts:
        txns.append(Transaction(
            transaction_id=_random_id("GEN"), account_id=acc,
            user_id=_random_id("USR"), device_id=_random_id("DEV"),
            ip_address=ip,
            amount=round(random.uniform(3500, 4200), 2),
            timestamp=base_time + timedelta(minutes=offset),
            is_fraud_label=False,
        ))
        offset += 2
    explanation = "Roommates splitting rent: same IP, different devices/accounts -- documents a blind spot, not a bug"
    return "Roommate rent split", explanation, txns


# ---------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------

def run():
    random.seed(DEMO_SEED)
    rules = _all_defense_rules()
    base_time = datetime.now()

    scenarios = [
        scenario_shared_family_device(base_time),
        scenario_office_shared_ip(base_time),
        scenario_checkout_device_handoff(base_time),
        scenario_mobile_network_flap(base_time),
        scenario_rapid_errands(base_time),
        scenario_family_rent_split(base_time),
    ]

    total_txns = 0
    total_false_positives = 0
    scenario_results = []

    print("=" * 78)
    print("FALSE-POSITIVE TEST -- genuine users vs. proposed defense rules")
    print("=" * 78)

    for name, explanation, txns in scenarios:
        results = evaluate(txns, rules)
        flagged = [r for r in results if r["status"] != "ALLOWED"]
        total_txns += len(txns)
        total_false_positives += len(flagged)

        verdict = "FALSE POSITIVE" if flagged else "clean"
        print(f"\n[{verdict}] {name}")
        print(f"    {explanation}")
        print(f"    {len(txns)} txns -> {len(flagged)} incorrectly blocked/flagged")
        for r in flagged:
            print(f"      {r['transaction_id']}: {r['status']} (rules: {r['triggered_rules']})")

        scenario_results.append({
            "name": name,
            "total": len(txns),
            "false_positives": len(flagged),
        })

    print("\n" + "=" * 78)
    rate = (total_false_positives / total_txns * 100) if total_txns else 0
    print(f"TOTAL: {total_false_positives}/{total_txns} genuine transactions incorrectly blocked ({rate:.1f}%)")
    print("=" * 78)

    return {
        "total_txns": total_txns,
        "total_false_positives": total_false_positives,
        "false_positive_rate": rate,
        "scenarios": scenario_results,
    }

def build_genuine_transactions(base_time=None):
    """
    Flat list of every genuine-user transaction across all six
    scenarios, for callers (e.g. frontend/app.py's Scorecard step)
    that just need the raw transactions rather than run()'s printed
    report.
    """
    random.seed(DEMO_SEED)
    if base_time is None:
        base_time = datetime.now()

    scenarios = [
        scenario_shared_family_device(base_time),
        scenario_office_shared_ip(base_time),
        scenario_checkout_device_handoff(base_time),
        scenario_mobile_network_flap(base_time),
        scenario_rapid_errands(base_time),
        scenario_family_rent_split(base_time),
    ]

    txns = []
    for _, _, scenario_txns in scenarios:
        txns.extend(scenario_txns)
    return txns

if __name__ == "__main__":
    run()