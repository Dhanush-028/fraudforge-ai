"""
Data schema for FraudForge AI.

Plain dataclasses (no external deps needed) shared by the
simulator, rule engine, and agents so everyone speaks the same
data shape.
"""

from dataclasses import dataclass, field
from datetime import datetime


@dataclass
class Transaction:
    transaction_id: str
    account_id: str
    user_id: str
    device_id: str
    ip_address: str
    amount: float
    timestamp: datetime
    is_fraud_label: bool = False  # ground-truth label, for scoring only

    def to_dict(self):
        d = self.__dict__.copy()
        d["timestamp"] = self.timestamp.isoformat()
        return d