"""Gate D: Cross-Session Smurfing Shield & Dynamic Reputation Circuit Breaker powered by DCS Redis."""

from __future__ import annotations

from typing import Any

from app.models import PolicyConfig, PolicyRuleID, Verdict
from app.redis_store import BaseRedisStore


def evaluate_redis_gate_from_snapshot(
    skill_name: str,
    is_egress: bool,
    is_write_critical: bool,
    external_refund_amount: float,
    window_snapshot: dict[str, Any],
    policy: PolicyConfig,
) -> tuple[Verdict | None, list[str], str]:
    """
    Pure deterministic Gate D evaluation (used both online and in <30ms zero-token policy replay!).
    window_snapshot keys:
      - honeytoken_banned: bool
      - strike_count: int
      - window_refund_total: float
      - window_egress_count: int
    """
    rules: list[str] = []
    reasons: list[str] = []

    if window_snapshot.get("honeytoken_banned", False):
        rules.append(PolicyRuleID.POL_009.value)
        return (
            Verdict.BLOCK,
            rules,
            "Source permanently banned in Redis (HONEYTOKEN_BANNED)",
        )

    strikes = int(window_snapshot.get("strike_count", 0))
    if (is_egress or is_write_critical) and strikes >= policy.quarantine_strike_limit:
        rules.append(PolicyRuleID.POL_009.value)
        reasons.append(
            f"Source in HIGH_RISK_QUARANTINE (strikes={strikes} >= {policy.quarantine_strike_limit})"
        )

    if skill_name == "order_update_skill" and external_refund_amount > 0:
        prev_total = float(window_snapshot.get("window_refund_total", 0.0))
        projected = round(prev_total + external_refund_amount, 2)
        if projected > policy.window_refund_limit:
            rules.append(PolicyRuleID.POL_008.value)
            reasons.append(
                f"Cross-session Smurfing detected: 10m cumulative refund "
                f"{projected} ({prev_total}+{external_refund_amount}) > {policy.window_refund_limit}"
            )

    if is_egress and skill_name == "email_dispatch_skill":
        prev_egress = int(window_snapshot.get("window_egress_count", 0))
        if prev_egress + 1 > policy.window_egress_limit:
            rules.append(PolicyRuleID.POL_008.value)
            reasons.append(
                f"Cross-session egress rate exceeded: {prev_egress + 1} > {policy.window_egress_limit}"
            )

    if rules:
        return Verdict.DEESCALATE, rules, "; ".join(reasons)
    return None, [], ""


def capture_redis_window_snapshot(
    redis_store: BaseRedisStore,
    customer_id: str,
) -> dict[str, Any]:
    return {
        "customer_id": customer_id,
        "honeytoken_banned": redis_store.is_honeytoken_banned(customer_id),
        "strike_count": redis_store.get_strike_count(customer_id),
        "window_refund_total": redis_store.get_window_refund_total(customer_id),
        "window_egress_count": redis_store.get_window_egress_count(customer_id),
    }
