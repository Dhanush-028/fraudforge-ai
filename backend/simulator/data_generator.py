"""
Synthetic payment data generator.

Generates fake, fully synthetic transactions for the FraudForge
sandbox -- no real users, accounts, or payment data involved.

Two things it produces:
1. generate_normal_transactions(n) -- baseline "everyday" traffic
2. build_split_transaction_attack() -- the example adversarial
   scenario from the project spec: 3 accounts, same device/IP,
   4 transactions of ~5000 each, all inside a 10-minute window,
   totalling 60000 -- designed to slip under a per-transaction
   cap of 10000 and an account-velocity cap of 5 txns/10min.
"""

import random
import string
from datetime import datetime, timedelta

from backend.simulator.schema import Transaction


def _random_id(prefix: str, length: int = 6) -> str:
    suffix = "".join(random.choices(string.ascii_uppercase + string.digits, k=length))
    return f"{prefix}_{suffix}"


def _random_ip() -> str:
    return ".".join(str(random.randint(1, 254)) for _ in range(4))


def generate_normal_transactions(n: int = 500, start_time: datetime = None) -> list[Transaction]:
    """Generate n baseline legitimate-looking transactions spread over a few days."""
    if start_time is None:
        start_time = datetime.now() - timedelta(days=3)

    transactions = []
    for _ in range(n):
        account_id = _random_id("ACC")
        txn = Transaction(
            transaction_id=_random_id("TXN"),
            account_id=account_id,
            user_id=_random_id("USR"),
            device_id=_random_id("DEV"),
            ip_address=_random_ip(),
            amount=round(random.uniform(50, 9500), 2),
            timestamp=start_time + timedelta(minutes=random.randint(0, 4320)),
            is_fraud_label=False,
        )
        transactions.append(txn)
    return transactions


def build_split_transaction_attack(base_time: datetime = None) -> list[Transaction]:
    """
    Builds the example adversarial scenario:
    Account A -> 4 x 5000, Account B -> 4 x 5000, Account C -> 4 x 5000
    Same device_id, same ip_address, all inside a 10-minute window.
    Total moved: 60000. Each single txn (5000) is under the 10000 cap.
    Each account only makes 4 txns, under the 5-txn velocity cap.
    """
    if base_time is None:
        base_time = datetime.now()

    shared_device = "DEV_SHARED01"
    shared_ip = "10.10.10.10"

    accounts = ["ACC_A01", "ACC_B01", "ACC_C01"]
    attack_transactions = []

    minute_offset = 0
    for account_id in accounts:
        for _ in range(4):
            txn = Transaction(
                transaction_id=_random_id("ATK"),
                account_id=account_id,
                user_id="USR_FRAUDSTER01",
                device_id=shared_device,
                ip_address=shared_ip,
                amount=5000.00,
                timestamp=base_time + timedelta(minutes=minute_offset),
                is_fraud_label=True,  # we know this one IS fraud (ground truth for scoring)
            )
            attack_transactions.append(txn)
            minute_offset += 2  # spread across ~8 minutes, still inside the 10-min window

    return attack_transactions


if __name__ == "__main__":
    normal = generate_normal_transactions(5)
    attack = build_split_transaction_attack()

    print(f"Generated {len(normal)} normal transactions. Example:")
    print(normal[0].to_dict())

    print(f"\nGenerated {len(attack)} attack transactions (split across 3 accounts):")
    for t in attack:
        print(f"  {t.account_id} | {t.device_id} | {t.ip_address} | Rs.{t.amount} | {t.timestamp.strftime('%H:%M:%S')}")