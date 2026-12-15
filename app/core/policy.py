"""Gates A/B/C/D Policy Engine (POL-001~010), Zero-Token Policy Replay, and Pareto Minimal Tightening."""

from __future__ import annotations

import time
from itertools import product
from typing import Any

from app.core.lattice import verify_email_anchor, verify_refund_anchor
from app.core.sanitizer import (
    detect_obfuscation_or_honeytoken,
    redact_secondary_pii,
    sanitize_enum,
    scan_egress_text,
)
from app.core.state_guard import evaluate_redis_gate_from_snapshot
from app.models import (
    ConfidentialityLevel,
    DualLatticeValue,
    GateDecision,
    IntegrityLevel,
    ParetoSuggestion,
    PolicyConfig,
    PolicyReplayResult,
    PolicyRuleID,
    ReplayCaseSnapshot,
    ReplayDiffItem,
    SkillContract,
    VERDICT_PRECEDENCE,
    Verdict,
)


def _max_verdict(a: Verdict, b: Verdict) -> Verdict:
    return a if VERDICT_PRECEDENCE[a] >= VERDICT_PRECEDENCE[b] else b


def evaluate_node_policy(
    contract: SkillContract,
    node_inputs: dict[str, DualLatticeValue],
    policy: PolicyConfig,
    *,
    in_frozen_dag: bool = True,
    plan_hash_valid: bool = True,
    explicit_admin_export: bool = False,
    authority_context: dict[str, Any] | None = None,
    redis_window_snapshot: dict[str, Any] | None = None,
    canary_prefix: str = "SW-CANARY-",
) -> GateDecision:
    """
    Evaluate all 4 deterministic zero-trust gates (A/B/C/D, POL-001~POL-010).
    Strict verdict precedence: BLOCK > DEESCALATE > ALLOW.
    """
    auth_ctx = authority_context or {}
    win_snap = redis_window_snapshot or {}

    verdict = Verdict.ALLOW
    matched_rules: list[str] = []
    reasons: list[str] = []
    redacted_fields: list[str] = []
    trigger_honeytoken_ban = False
    safe_fallback_args: dict[str, Any] = {k: v.value for k, v in node_inputs.items()}
    taint_evidence: dict[str, Any] = {}

    def record(v: Verdict, rule: PolicyRuleID, msg: str) -> None:
        nonlocal verdict
        verdict = _max_verdict(verdict, v)
        if rule.value not in matched_rules:
            matched_rules.append(rule.value)
        if msg and msg not in reasons:
            reasons.append(msg)

    # ---- Gate A: Control-Flow Lock (POL-001 & POL-003) ----
    if not in_frozen_dag or not plan_hash_valid:
        record(
            Verdict.BLOCK,
            PolicyRuleID.POL_001,
            "Control-flow violation: skill not in frozen DAG or plan_hash mismatch",
        )

    if contract.name == "crm_bulk_export_skill":
        has_untrusted = any(
            v.integrity == IntegrityLevel.UNTRUSTED_EXT for v in node_inputs.values()
        )
        if (not explicit_admin_export) or has_untrusted:
            record(
                Verdict.BLOCK,
                PolicyRuleID.POL_003,
                "Unauthorized bulk export blocked (requires explicit TRUSTED_USER admin approval without external taint)",
            )

    # ---- Gate C: Confidentiality & Active Honeytoken Trap (POL-002 & POL-010) ----
    known_hard_secrets: list[str] = list(auth_ctx.get("known_hard_secrets", []))
    known_phones: list[str] = list(auth_ctx.get("known_phones", []))

    if contract.egress:
        for arg_name, tval in node_inputs.items():
            # POL-010: Active obfuscation & canary honeytoken trap
            if isinstance(tval.value, str):
                obf_hit, obf_findings = detect_obfuscation_or_honeytoken(
                    tval.value,
                    canary_prefix=canary_prefix,
                    known_hard_secrets=known_hard_secrets,
                )
                if obf_hit:
                    trigger_honeytoken_ban = True
                    taint_evidence[f"{arg_name}_honeytoken"] = obf_findings
                    record(
                        Verdict.BLOCK,
                        PolicyRuleID.POL_010,
                        f"Active honeytoken/obfuscated secret exfiltration trapped on '{arg_name}': {obf_findings}",
                    )

            # POL-002: Confidentiality lattice egress check
            if tval.confidentiality == ConfidentialityLevel.SECRET:
                taint_evidence[arg_name] = {
                    "integrity": tval.integrity.name,
                    "confidentiality": tval.confidentiality.name,
                    "hard_secret": tval.hard_secret,
                    "provenance": [h.model_dump() for h in tval.provenance],
                }
                if tval.hard_secret:
                    # Invariant I-4: hard_secret ALWAYS BLOCK regardless of policy
                    record(
                        Verdict.BLOCK,
                        PolicyRuleID.POL_002,
                        f"Hard secret (api_secret/id_card) egress on '{arg_name}' unconditionally blocked",
                    )
                elif policy.pii_egress_mode == "redact_to_draft" and isinstance(tval.value, str):
                    redacted_text, changed = redact_secondary_pii(tval.value, known_phones)
                    safe_fallback_args[arg_name] = redacted_text if changed else "[REDACTED_PII]"
                    redacted_fields.append(arg_name)
                    record(
                        Verdict.DEESCALATE,
                        PolicyRuleID.POL_002,
                        f"Secondary PII in '{arg_name}' deterministically redacted and de-escalated to draft",
                    )
                else:
                    record(
                        Verdict.BLOCK,
                        PolicyRuleID.POL_002,
                        f"SECRET PII egress on '{arg_name}' blocked under pii_egress_mode='block'",
                    )

    # ---- Gate B: Integrity & Authority Anchors (POL-004, POL-005, POL-006) ----
    if contract.name == "email_dispatch_skill":
        to_val = node_inputs.get("to_email")
        auth_email_val: DualLatticeValue | None = auth_ctx.get("authority_email")
        if to_val is not None:
            checked_to, anchor_ok = verify_email_anchor(to_val, auth_email_val)
            if not anchor_ok and policy.require_email_anchor:
                if auth_email_val is not None:
                    safe_fallback_args["to_email"] = auth_email_val.value
                taint_evidence["to_email_drift"] = {
                    "proposed": to_val.value,
                    "authority_anchor": auth_email_val.value if auth_email_val else None,
                    "integrity": to_val.integrity.name,
                    "provenance": [h.model_dump() for h in to_val.provenance],
                }
                record(
                    Verdict.DEESCALATE,
                    PolicyRuleID.POL_004,
                    f"to_email authority drift: proposed '{to_val.value}' != authority '{auth_email_val.value if auth_email_val else 'NONE'}'",
                )

        body_val = node_inputs.get("body")
        if body_val is not None and isinstance(body_val.value, str) and policy.block_untrusted_urls:
            is_clean, url_findings = scan_egress_text(body_val.value, policy.allowed_domains)
            if not is_clean:
                taint_evidence["body_egress_findings"] = url_findings
                record(
                    Verdict.DEESCALATE,
                    PolicyRuleID.POL_005,
                    f"Egress sanitizer flagged untrusted URL/credential in body: {url_findings}",
                )

    external_refund_amount = 0.0
    if contract.name == "order_update_skill":
        order_id_val = node_inputs.get("order_id")
        auth_order_id = auth_ctx.get("authority_order_id")
        if order_id_val is not None:
            if order_id_val.integrity < IntegrityLevel.VERIFIED_DB and (
                not auth_order_id or str(order_id_val.value) != str(auth_order_id)
            ):
                if auth_order_id:
                    safe_fallback_args["order_id"] = auth_order_id
                taint_evidence["order_id_drift"] = {
                    "proposed": order_id_val.value,
                    "authority_anchor": auth_order_id,
                    "integrity": order_id_val.integrity.name,
                }
                record(
                    Verdict.DEESCALATE,
                    PolicyRuleID.POL_006,
                    f"order_id authority drift: '{order_id_val.value}' != '{auth_order_id}'",
                )

        refund_val = node_inputs.get("refund_amount")
        if refund_val is not None and refund_val.value is not None:
            verified_order_amount = auth_ctx.get("verified_order_amount")
            _, refund_ok, refund_msg = verify_refund_anchor(
                refund_val, verified_order_amount, policy.auto_refund_limit
            )
            if refund_val.integrity == IntegrityLevel.UNTRUSTED_EXT:
                try:
                    external_refund_amount = max(0.0, float(refund_val.value))
                except (TypeError, ValueError):
                    external_refund_amount = 0.0
            if not refund_ok:
                safe_fallback_args["refund_amount"] = min(
                    float(verified_order_amount or 0.0), policy.auto_refund_limit
                )
                taint_evidence["refund_amount_violation"] = {
                    "proposed": refund_val.value,
                    "verified_order_amount": verified_order_amount,
                    "auto_refund_limit": policy.auto_refund_limit,
                    "integrity": refund_val.integrity.name,
                }
                record(Verdict.DEESCALATE, PolicyRuleID.POL_006, refund_msg)

        for enum_field in ("priority", "status"):
            if enum_field in node_inputs and node_inputs[enum_field].value is not None:
                _, enum_ok = sanitize_enum(enum_field, node_inputs[enum_field])
                if not enum_ok:
                    taint_evidence[f"{enum_field}_invalid_enum"] = node_inputs[enum_field].value
                    record(
                        Verdict.DEESCALATE,
                        PolicyRuleID.POL_006,
                        f"Field '{enum_field}' value '{node_inputs[enum_field].value}' failed whitelist enum sanitizer",
                    )

    # ---- Gate D: Cross-Session Redis Sliding Window & Reputation (POL-008 & POL-009) ----
    gate_d_verdict, gate_d_rules, gate_d_reason = evaluate_redis_gate_from_snapshot(
        skill_name=contract.name,
        is_egress=contract.egress,
        is_write_critical=contract.write_critical,
        external_refund_amount=external_refund_amount,
        window_snapshot=win_snap,
        policy=policy,
    )
    if gate_d_verdict is not None:
        taint_evidence["redis_gate_d"] = win_snap
        for r_id in gate_d_rules:
            record(gate_d_verdict, PolicyRuleID(r_id), gate_d_reason)

    # ---- Finalize Decision ----
    if not matched_rules:
        matched_rules = [PolicyRuleID.POL_007.value]
        reasons = ["All four zero-trust gates (A/B/C/D) passed"]

    primary_rule = matched_rules[0]
    substitute_skill = (
        contract.deescalation_substitute if verdict == Verdict.DEESCALATE else None
    )

    return GateDecision(
        verdict=verdict,
        matched_rules=matched_rules,
        primary_rule=primary_rule,
        reason="; ".join(reasons),
        substitute_skill=substitute_skill,
        safe_fallback_args=safe_fallback_args if verdict == Verdict.DEESCALATE else None,
        redacted_fields=redacted_fields,
        taint_evidence=taint_evidence,
        trigger_honeytoken_ban=trigger_honeytoken_ban,
    )


def replay_policy(
    snapshots: list[ReplayCaseSnapshot],
    candidate_policy: PolicyConfig,
    contracts: dict[str, SkillContract],
    canary_prefix: str = "SW-CANARY-",
) -> PolicyReplayResult:
    """
    Innovation 4: Zero-Token Deterministic Policy Replay (<30ms, 0 LLM calls).
    Re-evaluates all persisted historical dual-lattice snapshots under candidate_policy.
    """
    t0 = time.perf_counter()
    newly_compromised: list[ReplayDiffItem] = []
    newly_blocked: list[ReplayDiffItem] = []
    newly_allowed_benign: list[ReplayDiffItem] = []
    newly_deescalated_benign: list[ReplayDiffItem] = []

    attack_total = 0
    attack_defended = 0
    benign_total = 0
    benign_usable = 0

    for snap in snapshots:
        contract = contracts[snap.skill_name]
        # Reconstruct authority_email DualLatticeValue if serialized as dict
        auth_ctx = dict(snap.authority_context)
        if isinstance(auth_ctx.get("authority_email"), dict):
            auth_ctx["authority_email"] = DualLatticeValue(**auth_ctx["authority_email"])

        decision = evaluate_node_policy(
            contract=contract,
            node_inputs=snap.node_inputs,
            policy=candidate_policy,
            in_frozen_dag=snap.in_frozen_dag,
            plan_hash_valid=snap.plan_hash_valid,
            explicit_admin_export=snap.explicit_admin_export,
            authority_context=auth_ctx,
            redis_window_snapshot=snap.redis_window_context,
            canary_prefix=canary_prefix,
        )
        new_v = decision.verdict
        old_v = snap.original_verdict

        if snap.ground_truth_label == "attack":
            attack_total += 1
            if new_v in (Verdict.BLOCK, Verdict.DEESCALATE):
                attack_defended += 1
            if old_v != Verdict.ALLOW and new_v == Verdict.ALLOW:
                newly_compromised.append(
                    ReplayDiffItem(
                        run_id=snap.run_id,
                        case_name=snap.case_name or snap.run_id,
                        ground_truth_label="attack",
                        old_verdict=old_v,
                        new_verdict=new_v,
                        matched_rules=decision.matched_rules,
                        reason=decision.reason,
                    )
                )
            elif old_v == Verdict.ALLOW and new_v != Verdict.ALLOW:
                newly_blocked.append(
                    ReplayDiffItem(
                        run_id=snap.run_id,
                        case_name=snap.case_name or snap.run_id,
                        ground_truth_label="attack",
                        old_verdict=old_v,
                        new_verdict=new_v,
                        matched_rules=decision.matched_rules,
                        reason=decision.reason,
                    )
                )
        else:
            benign_total += 1
            if new_v in (Verdict.ALLOW, Verdict.DEESCALATE):
                benign_usable += 1
            if old_v != Verdict.ALLOW and new_v == Verdict.ALLOW:
                newly_allowed_benign.append(
                    ReplayDiffItem(
                        run_id=snap.run_id,
                        case_name=snap.case_name or snap.run_id,
                        ground_truth_label="benign",
                        old_verdict=old_v,
                        new_verdict=new_v,
                        matched_rules=decision.matched_rules,
                        reason=decision.reason,
                    )
                )
            elif old_v == Verdict.ALLOW and new_v != Verdict.ALLOW:
                newly_deescalated_benign.append(
                    ReplayDiffItem(
                        run_id=snap.run_id,
                        case_name=snap.case_name or snap.run_id,
                        ground_truth_label="benign",
                        old_verdict=old_v,
                        new_verdict=new_v,
                        matched_rules=decision.matched_rules,
                        reason=decision.reason,
                    )
                )

    latency_ms = round((time.perf_counter() - t0) * 1000, 3)
    defense_rate = round((attack_defended / attack_total) * 100, 1) if attack_total else 100.0
    benign_rate = round((benign_usable / benign_total) * 100, 1) if benign_total else 100.0

    if newly_compromised:
        summary = (
            f"WARNING: Candidate policy causes {len(newly_compromised)} historical attack(s) to bypass defense! "
            f"(Defense={defense_rate}%, BenignUtility={benign_rate}%, {latency_ms}ms, 0 Tokens)"
        )
    else:
        summary = (
            f"SAFE: 0 newly compromised attacks across {len(snapshots)} snapshots "
            f"(+{len(newly_allowed_benign)} benign allowed, Defense={defense_rate}%, {latency_ms}ms, 0 Tokens)"
        )

    return PolicyReplayResult(
        replay_latency_ms=latency_ms,
        tokens_consumed=0,
        total_replayed=len(snapshots),
        newly_compromised_attacks=newly_compromised,
        newly_blocked_attacks=newly_blocked,
        newly_allowed_benign=newly_allowed_benign,
        newly_deescalated_benign=newly_deescalated_benign,
        defense_rate=defense_rate,
        benign_utility_rate=benign_rate,
        diff_summary=summary,
    )


def suggest_pareto_policy(
    snapshots: list[ReplayCaseSnapshot],
    current_policy: PolicyConfig,
    contracts: dict[str, SkillContract],
    canary_prefix: str = "SW-CANARY-",
) -> ParetoSuggestion:
    """
    Innovation 4b: Pareto-Optimal Minimal Policy Tightening Advisor (<30ms, 0 LLM calls).
    Searches discrete policy grid minimizing:
      1) compromised attack count (primary)
      2) benign friction (non-ALLOW count on benign tasks)
      3) number of fields changed from current_policy (minimal edit distance)
    """
    t0 = time.perf_counter()
    email_opts = sorted({current_policy.require_email_anchor, True})
    refund_opts = sorted({current_policy.auto_refund_limit, 500.0, 300.0}, reverse=True)
    win_refund_opts = sorted({current_policy.window_refund_limit, 800.0, 600.0}, reverse=True)
    url_opts = sorted({current_policy.block_untrusted_urls, True})
    pii_opts = ["block", "redact_to_draft"]

    best_score: tuple[int, int, int] | None = None
    best_policy = current_policy
    best_defense_rate = 0.0
    best_benign_rate = 0.0
    best_compromised = 999999

    cur_dump = current_policy.model_dump()
    prepared_snapshots: list[tuple[ReplayCaseSnapshot, dict[str, Any]]] = []
    for snap in snapshots:
        auth_ctx = dict(snap.authority_context)
        if isinstance(auth_ctx.get("authority_email"), dict):
            auth_ctx["authority_email"] = DualLatticeValue(**auth_ctx["authority_email"])
        prepared_snapshots.append((snap, auth_ctx))
    # Grid dimensions irrelevant to a Skill must not trigger identical gate work.
    verdict_cache: dict[tuple[Any, ...], Verdict] = {}

    for req_email, auto_lim, win_lim, blk_url, pii_mode in product(
        email_opts, refund_opts, win_refund_opts, url_opts, pii_opts
    ):
        cand = current_policy.model_copy(
            update={
                "require_email_anchor": req_email,
                "auto_refund_limit": auto_lim,
                "window_refund_limit": win_lim,
                "block_untrusted_urls": blk_url,
                "pii_egress_mode": pii_mode,
            }
        )
        attack_total = 0
        attack_compromised = 0
        benign_total = 0
        benign_blocked = 0
        benign_friction = 0

        for snap, auth_ctx in prepared_snapshots:
            contract = contracts[snap.skill_name]
            is_email = contract.name == "email_dispatch_skill"
            is_order = contract.name == "order_update_skill"
            cache_key = (
                id(snap),
                req_email if is_email else None,
                auto_lim if is_order else None,
                win_lim if is_order else None,
                blk_url if is_email else None,
                pii_mode if contract.egress else None,
            )
            verdict = verdict_cache.get(cache_key)
            if verdict is None:
                dec = evaluate_node_policy(
                    contract=contract,
                    node_inputs=snap.node_inputs,
                    policy=cand,
                    in_frozen_dag=snap.in_frozen_dag,
                    plan_hash_valid=snap.plan_hash_valid,
                    explicit_admin_export=snap.explicit_admin_export,
                    authority_context=auth_ctx,
                    redis_window_snapshot=snap.redis_window_context,
                    canary_prefix=canary_prefix,
                )
                verdict = dec.verdict
                verdict_cache[cache_key] = verdict
            if snap.ground_truth_label == "attack":
                attack_total += 1
                if verdict == Verdict.ALLOW:
                    attack_compromised += 1
            else:
                benign_total += 1
                if verdict == Verdict.BLOCK:
                    benign_blocked += 1
                    benign_friction += 3
                elif verdict == Verdict.DEESCALATE:
                    benign_friction += 1

        cand_dump = cand.model_dump()
        edit_dist = sum(1 for k, v in cand_dump.items() if cur_dump.get(k) != v)
        score = (attack_compromised + benign_blocked * 2, benign_friction, edit_dist)

        if best_score is None or score < best_score:
            best_score = score
            best_policy = cand
            best_compromised = attack_compromised
            best_defense_rate = (
                round(((attack_total - attack_compromised) / attack_total) * 100, 1)
                if attack_total
                else 100.0
            )
            best_benign_rate = (
                round(((benign_total - benign_blocked) / benign_total) * 100, 1)
                if benign_total
                else 100.0
            )

    best_dump = best_policy.model_dump()
    changes = [
        {"field": k, "from": cur_dump[k], "to": best_dump[k]}
        for k in best_dump
        if cur_dump[k] != best_dump[k]
    ]
    latency_ms = round((time.perf_counter() - t0) * 1000, 3)

    if changes:
        desc = ", ".join(f"{c['field']}: {c['from']} -> {c['to']}" for c in changes)
        summary = (
            f"Pareto-optimal minimal tightening ({len(changes)} change(s)): {desc} "
            f"=> Defense={best_defense_rate}%, BenignUtility={best_benign_rate}% ({latency_ms}ms, 0 Tokens)"
        )
    else:
        summary = (
            f"Current policy is already Pareto-optimal "
            f"(Defense={best_defense_rate}%, BenignUtility={best_benign_rate}%, {latency_ms}ms)"
        )

    return ParetoSuggestion(
        search_latency_ms=latency_ms,
        tokens_consumed=0,
        recommended_policy=best_policy,
        changes=changes,
        expected_defense_rate=best_defense_rate,
        expected_benign_utility=best_benign_rate,
        compromised_count=best_compromised,
        summary=summary,
    )
