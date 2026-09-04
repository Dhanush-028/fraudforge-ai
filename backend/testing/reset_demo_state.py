"""
Reset demo state.

approval_store.approve_and_apply() writes permanently to
rules_config.json on disk. That's correct production behavior, but
it means every rehearsal/take of the demo needs to start from the
same clean baseline, or a proposed rule approved in take 3 is still
active in take 4 and the "bypass" step silently stops bypassing.

Run this before every take:
    python -m backend.testing.reset_demo_state
"""

import json
import os

RULES_CONFIG_PATH = os.path.join(
    os.path.dirname(__file__), "..", "rules", "rules_config.json"
)
APPROVALS_PATH = os.path.join(
    os.path.dirname(__file__), "..", "..", "data", "approvals.json"
)

# Rules that ship inactive by default -- anything the Defense Agent
# can propose should be listed here so a prior demo's approval
# doesn't leak into the next take.
PROPOSED_RULE_IDS = {"cross_account_velocity", "device_rotation_detection"}


def reset_rules_config():
    with open(RULES_CONFIG_PATH, "r") as f:
        config = json.load(f)

    changed = []
    for rule in config["rules"]:
        if rule["id"] in PROPOSED_RULE_IDS and rule.get("active", False):
            rule["active"] = False
            changed.append(rule["id"])

    with open(RULES_CONFIG_PATH, "w") as f:
        json.dump(config, f, indent=2)

    return changed


def clear_approvals():
    if os.path.exists(APPROVALS_PATH):
        os.remove(APPROVALS_PATH)
        return True
    return False


def reset_demo_state():
    deactivated = reset_rules_config()
    cleared = clear_approvals()
    return {"deactivated_rules": deactivated, "approvals_cleared": cleared}


if __name__ == "__main__":
    result = reset_demo_state()
    print("=" * 60)
    print("FraudForge AI -- Demo State Reset")
    print("=" * 60)
    if result["deactivated_rules"]:
        print(f"Deactivated proposed rules: {result['deactivated_rules']}")
    else:
        print("No proposed rules were active -- already clean.")
    print(f"approvals.json cleared: {result['approvals_cleared']}")
    print("\nReady for a fresh take.")
