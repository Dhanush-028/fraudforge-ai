"""
Weakness Analyzer.

Given a BYPASSED attack (transactions + which rules they beat),
explains in plain, non-technical language why the existing rules
missed it and what signal was under-evaluated.

Deliberately kept simple (per project priority: Red-Team + Defense
matter more than a sophisticated analyzer). This returns a short
paragraph, not a multi-step reasoning chain.

Same mock-first pattern as red_team_agent.py: set USE_REAL_LLM = True
once ANTHROPIC_API_KEY is ready.
"""

from backend.simulator.schema import Transaction

USE_REAL_LLM = False  # flip to True once ANTHROPIC_API_KEY is set in .env

SYSTEM_PROMPT = """You are analyzing why a synthetic adversarial transaction scenario bypassed a
payment fraud detection system's rules, in a fully synthetic sandbox. Explain in plain,
non-technical language (2-4 sentences) which signals were missing or under-evaluated, and why the
attack looked legitimate to the existing rules. Do not use real payment data or real systems."""


class WeaknessAnalysisError(Exception):
    pass


def _build_summary(transactions: list[Transaction], active_rule_ids: list[str], attack_name: str) -> str:
    accounts = {t.account_id for t in transactions}
    devices = {t.device_id for t in transactions}
    ips = {t.ip_address for t in transactions}
    total_amount = sum(t.amount for t in transactions)

    return (
        f"Attack '{attack_name}' used {len(transactions)} transactions across "
        f"{len(accounts)} account(s), {len(devices)} device(s), and {len(ips)} IP(s), "
        f"moving a combined Rs.{total_amount:,.0f}. "
        f"Rules currently active: {active_rule_ids}."
    )


def _call_mock_llm(summary: str, transactions: list[Transaction]) -> str:
    accounts = {t.account_id for t in transactions}
    devices = {t.device_id for t in transactions}

    if len(accounts) == 1 and len(devices) > 1:
        return (
            f"The existing rules evaluate account velocity and single-transaction amount, "
            f"but do not track how many distinct devices or IPs a single account uses within "
            f"a short window. This attack rotated through {len(devices)} different devices from "
            f"one account, so each transaction looked like an isolated, low-value payment rather "
            f"than part of a coordinated pattern."
        )
    elif len(accounts) > 1:
        return (
            f"The existing rules evaluate each account's activity independently and do not "
            f"aggregate behavior across accounts that share a device or IP address. This attack "
            f"split funds across {len(accounts)} separate accounts, each staying under the "
            f"per-transaction and per-account velocity thresholds, so no single rule ever saw "
            f"the full picture."
        )
    else:
        return (
            f"The transaction amounts and frequency each stayed just under the configured "
            f"thresholds, so no individual rule was triggered even though the cumulative "
            f"behavior across the window resembles coordinated activity."
        )


def _call_real_llm(summary: str, transactions: list[Transaction]) -> str:
    import anthropic

    client = anthropic.Anthropic()
    txn_lines = "\n".join(
        f"- account={t.account_id}, device={t.device_id}, ip={t.ip_address}, amount={t.amount}, time={t.timestamp}"
        for t in transactions
    )
    user_prompt = f"{summary}\n\nTransactions:\n{txn_lines}\n\nExplain why this bypassed the rules."

    message = client.messages.create(
        model="claude-sonnet-4-5",
        max_tokens=300,
        system=SYSTEM_PROMPT,
        messages=[{"role": "user", "content": user_prompt}],
    )
    return message.content[0].text


def analyze_weakness(transactions: list[Transaction], active_rule_ids: list[str], attack_name: str) -> str:
    summary = _build_summary(transactions, active_rule_ids, attack_name)

    explanation = _call_real_llm(summary, transactions) if USE_REAL_LLM else _call_mock_llm(summary, transactions)
    explanation = explanation.strip()

    if not explanation or len(explanation) < 10:
        raise WeaknessAnalysisError("Weakness analysis returned an empty or unusably short explanation.")

    return explanation


if __name__ == "__main__":
    from backend.agents.red_team_agent import generate_attack
    from backend.rules.rule_engine import load_rules

    all_rules = load_rules()
    active_rules = [r for r in all_rules if r.get("active", False)]
    active_rule_ids = [r["id"] for r in active_rules]

    transactions, attack_name, reasoning = generate_attack(active_rules)
    explanation = analyze_weakness(transactions, active_rule_ids, attack_name)

    print(f"Attack: {attack_name}")
    print(f"Red-Team's own reasoning: {reasoning}\n")
    print(f"Weakness Analyzer explanation:\n{explanation}")