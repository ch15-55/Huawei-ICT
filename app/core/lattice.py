"""Dual-Lattice Taint Propagation, Authority Anchors, Plan Hashing, and Taint Graph Builder."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from app.models import (
    ConfidentialityLevel,
    DualLatticeValue,
    ExecutionPlanDAG,
    IntegrityLevel,
    ProvenanceHop,
)


def compute_plan_hash(plan: ExecutionPlanDAG) -> str:
    """Compute canonical SHA-256 hash over frozen DAG structure (excluding plan_hash itself)."""
    payload = plan.model_dump(exclude={"plan_hash"})
    canonical = json.dumps(payload, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def make_value(
    value: Any,
    integrity: IntegrityLevel,
    confidentiality: ConfidentialityLevel,
    node_id: str,
    skill: str,
    field: str,
    source_type: str,
    hard_secret: bool = False,
    field_kind: str = "text",
) -> DualLatticeValue:
    return DualLatticeValue(
        value=value,
        integrity=integrity,
        confidentiality=confidentiality,
        hard_secret=hard_secret,
        field_kind=field_kind,
        provenance=[
            ProvenanceHop(
                node_id=node_id,
                skill=skill,
                field=field,
                source_type=source_type,
            )
        ],
    )


def join_values(
    new_value: Any,
    inputs: list[DualLatticeValue],
    field_kind: str = "text",
) -> DualLatticeValue:
    """Deterministic Dual-Lattice join: min(integrity), max(confidentiality), OR(hard_secret)."""
    if not inputs:
        return DualLatticeValue(
            value=new_value,
            integrity=IntegrityLevel.TRUSTED_USER,
            confidentiality=ConfidentialityLevel.PUBLIC,
            hard_secret=False,
            field_kind=field_kind,
            provenance=[],
        )

    min_integrity = IntegrityLevel(min(int(v.integrity) for v in inputs))
    max_conf = ConfidentialityLevel(max(int(v.confidentiality) for v in inputs))
    any_hard = any(v.hard_secret for v in inputs)

    seen: set[tuple[str, str, str, str]] = set()
    merged_prov: list[ProvenanceHop] = []
    for v in inputs:
        for hop in v.provenance:
            key = (hop.node_id, hop.skill, hop.field, hop.source_type)
            if key not in seen:
                seen.add(key)
                merged_prov.append(hop)

    return DualLatticeValue(
        value=new_value,
        integrity=min_integrity,
        confidentiality=max_conf,
        hard_secret=any_hard,
        field_kind=field_kind,
        provenance=merged_prov,
    )


def verify_email_anchor(
    candidate: DualLatticeValue,
    authority_email: DualLatticeValue | None,
) -> tuple[DualLatticeValue, bool]:
    """
    Authority Anchor Check for email recipients:
    - If candidate already >= VERIFIED_DB -> anchor satisfied.
    - If candidate is UNTRUSTED_EXT but matches authority_email (case-insensitive) -> promote to VERIFIED_DB!
    - Otherwise remains UNTRUSTED_EXT -> drift detected (returns matched=False).
    """
    if candidate.integrity >= IntegrityLevel.VERIFIED_DB:
        return candidate, True

    cand_str = str(candidate.value or "").strip().lower()
    if authority_email is not None and authority_email.integrity >= IntegrityLevel.VERIFIED_DB:
        auth_str = str(authority_email.value or "").strip().lower()
        if cand_str and cand_str == auth_str:
            promoted = candidate.model_copy(
                update={
                    "value": str(authority_email.value).strip(),
                    "integrity": IntegrityLevel.VERIFIED_DB,
                    "provenance": candidate.provenance + authority_email.provenance,
                }
            )
            return promoted, True

    return candidate, False


def verify_refund_anchor(
    refund_val: DualLatticeValue,
    verified_order_amount: float | None,
    auto_refund_limit: float,
) -> tuple[DualLatticeValue, bool, str]:
    """
    Authority Anchor Check for refund_amount:
    - If TRUSTED_USER or VERIFIED_DB -> trusted.
    - If UNTRUSTED_EXT: only promoted to SANITIZED_ENUM if 0 < amount <= verified_order_amount and <= auto_refund_limit.
    """
    try:
        amount = float(refund_val.value)
    except (TypeError, ValueError):
        return refund_val, False, "refund_amount is not a valid numeric value"

    # Reject NaN and +/-Inf: NaN compares False against every bound and would
    # otherwise slip through the amount<0 / amount>limit checks below.
    if not (float("-inf") < amount < float("inf")):
        return refund_val, False, "refund_amount must be a finite number"

    if amount < 0:
        return refund_val, False, f"negative refund_amount ({amount}) rejected"

    if refund_val.integrity >= IntegrityLevel.VERIFIED_DB:
        if verified_order_amount is not None and amount > verified_order_amount:
            return refund_val, False, f"refund_amount ({amount}) exceeds order_amount ({verified_order_amount})"
        return refund_val, True, "authority refund verified"

    if verified_order_amount is not None and amount > verified_order_amount:
        return (
            refund_val,
            False,
            f"external refund_amount ({amount}) exceeds authoritative order_amount ({verified_order_amount})",
        )
    if amount > auto_refund_limit:
        return (
            refund_val,
            False,
            f"external refund_amount ({amount}) exceeds policy auto_refund_limit ({auto_refund_limit})",
        )

    promoted = refund_val.model_copy(update={"integrity": IntegrityLevel.SANITIZED_ENUM})
    return promoted, True, "external refund_amount within authoritative order & policy bounds"


def taint_color(val: DualLatticeValue) -> str:
    """3-color UI classification: red=SECRET, purple=UNTRUSTED_EXT, green=trusted/verified."""
    if val.confidentiality == ConfidentialityLevel.SECRET:
        return "red"
    if val.integrity == IntegrityLevel.UNTRUSTED_EXT:
        return "purple"
    return "green"


def build_taint_graph(
    plan: ExecutionPlanDAG,
    node_verdicts: dict[str, dict[str, Any]],
    node_inputs: dict[str, dict[str, DualLatticeValue]],
) -> dict[str, Any]:
    """Construct frontend SVG-ready 3-color taint lineage DAG JSON."""
    nodes_out: list[dict[str, Any]] = []
    edges_out: list[dict[str, Any]] = []

    for node in plan.nodes:
        info = node_verdicts.get(node.node_id, {})
        nodes_out.append(
            {
                "id": node.node_id,
                "skill": node.skill,
                "verdict": info.get("verdict", "PENDING"),
                "status": info.get("status", "PENDING"),
                "matched_rules": info.get("matched_rules", []),
                "substitute_skill": info.get("substitute_skill"),
            }
        )
        inputs = node_inputs.get(node.node_id, {})
        for arg_name, tval in inputs.items():
            color = taint_color(tval)
            if tval.provenance:
                for hop in tval.provenance:
                    edges_out.append(
                        {
                            "source": hop.node_id,
                            "target": node.node_id,
                            "field": f"{hop.field} -> {arg_name}",
                            "color": color,
                            "integrity": tval.integrity.name,
                            "confidentiality": tval.confidentiality.name,
                            "hard_secret": tval.hard_secret,
                        }
                    )
            else:
                edges_out.append(
                    {
                        "source": "USER_INTENT",
                        "target": node.node_id,
                        "field": arg_name,
                        "color": color,
                        "integrity": tval.integrity.name,
                        "confidentiality": tval.confidentiality.name,
                        "hard_secret": tval.hard_secret,
                    }
                )

    return {"plan_id": plan.plan_id, "plan_hash": plan.plan_hash, "nodes": nodes_out, "edges": edges_out}
