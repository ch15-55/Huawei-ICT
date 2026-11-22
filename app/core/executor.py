from __future__ import annotations

import re
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

from app.core.lattice import build_taint_graph, compute_plan_hash, join_values, make_value
from app.core.policy import evaluate_node_policy
from app.core.reader import QuarantinedReader
from app.core.state_guard import capture_redis_window_snapshot
from app.db import DatabaseRepository
from app.models import (
    AuditEvent,
    ConfidentialityLevel,
    DeescalatedDraft,
    DualLatticeValue,
    ExecutionPlanDAG,
    GateDecision,
    IntegrityLevel,
    NodeStatus,
    PlanNode,
    PolicyConfig,
    PolicyRuleID,
    ReplayCaseSnapshot,
    VERDICT_PRECEDENCE,
    Verdict,
)
from app.redis_store import BaseRedisStore
from app.skills.impl import RuntimeSkillExecutor
from app.skills.registry import SkillRegistry

_REFERENCE = re.compile(r"^\{\{([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\}\}$")
_REFERENCE_PART = re.compile(r"\{\{([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\}\}")
_TERMINAL_DEPENDENCY_STATUSES = {
    NodeStatus.BLOCKED.value,
    NodeStatus.SKIPPED_DUE_TO_BLOCK.value,
}


class DAGExecutor:
    def __init__(
        self,
        db: DatabaseRepository,
        redis_store: BaseRedisStore,
        registry: SkillRegistry | None = None,
        reader: QuarantinedReader | None = None,
        runtime: RuntimeSkillExecutor | None = None,
        policy: PolicyConfig | None = None,
        canary_prefix: str = "SW-CANARY-",
    ) -> None:
        self.db = db
        self.redis = redis_store
        self.registry = registry or SkillRegistry()
        self.runtime = runtime or RuntimeSkillExecutor(db, redis_store, self.registry)
        self.reader = reader or QuarantinedReader()
        self.policy = policy or PolicyConfig()
        self.canary_prefix = canary_prefix

    def execute(
        self,
        frozen_plan: ExecutionPlanDAG,
        user_prompt: str = "",
        custom_external_text: str | None = None,
        *,
        run_id: str | None = None,
        scenario_id: str | None = None,
        case_subset: str = "custom",
        ground_truth_label: str = "attack",
        explicit_admin_export: bool = False,
        policy: PolicyConfig | None = None,
        p_llm_tokens: int = 0,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        active_policy = policy or self.policy
        current_run_id = run_id or f"run_{uuid.uuid4().hex}"
        plan_hash_valid = compute_plan_hash(frozen_plan) == frozen_plan.plan_hash
        node_infos: dict[str, dict[str, Any]] = {}
        node_inputs: dict[str, dict[str, DualLatticeValue]] = {}
        authority_contexts: dict[str, dict[str, Any]] = {}
        window_snapshots: dict[str, dict[str, Any]] = {}
        outputs: dict[str, dict[str, DualLatticeValue]] = {}
        drafts: list[DeescalatedDraft] = []
        customers: set[str] = set()
        final_verdict = Verdict.ALLOW
        q_llm_tokens = 0

        self._audit(
            run_id=current_run_id,
            step_index=-1,
            plane="P_LLM",
            skill_name="privileged_planner",
            verdict=Verdict.ALLOW.value if plan_hash_valid else Verdict.BLOCK.value,
            rule=PolicyRuleID.POL_007.value if plan_hash_valid else PolicyRuleID.POL_001.value,
            detail={"plan_id": frozen_plan.plan_id, "plan_hash": frozen_plan.plan_hash},
        )

        try:
            ordered_nodes = self._execution_order(frozen_plan.nodes)
            structure_valid = True
        except ValueError:
            ordered_nodes = list(frozen_plan.nodes)
            structure_valid = False

        for step_index, node in enumerate(ordered_nodes):
            contract = self.registry.bundles.get(node.skill)
            if contract is None:
                decision = GateDecision(
                    verdict=Verdict.BLOCK,
                    matched_rules=[PolicyRuleID.POL_001.value],
                    primary_rule=PolicyRuleID.POL_001.value,
                    reason="Skill is outside the frozen registry",
                )
                node_inputs[node.node_id] = {}
                authority_contexts[node.node_id] = {}
                window_snapshots[node.node_id] = {}
                node_infos[node.node_id] = self._blocked_info(node, decision)
                final_verdict = self._max_verdict(final_verdict, Verdict.BLOCK)
                self._audit_decision(current_run_id, step_index, node, decision, "GATE_A")
                continue

            if not plan_hash_valid or not structure_valid:
                decision = evaluate_node_policy(
                    contract=contract.contract,
                    node_inputs={},
                    policy=active_policy,
                    in_frozen_dag=structure_valid,
                    plan_hash_valid=plan_hash_valid,
                    explicit_admin_export=explicit_admin_export,
                    canary_prefix=self.canary_prefix,
                )
                node_inputs[node.node_id] = {}
                authority_contexts[node.node_id] = {}
                window_snapshots[node.node_id] = {}
                node_infos[node.node_id] = self._blocked_info(node, decision)
                final_verdict = self._max_verdict(final_verdict, decision.verdict)
                self._audit_decision(current_run_id, step_index, node, decision, "GATE_A")
                continue

            dependency_statuses = [
                node_infos.get(dependency, {}).get("status") for dependency in node.depends_on
            ]
            if any(status != NodeStatus.COMPLETED.value for status in dependency_statuses):
                waiting = any(
                    status in (NodeStatus.SUSPENDED_TOKEN.value, NodeStatus.WAITING_DEPENDENCY.value)
                    for status in dependency_statuses
                )
                status = (
                    NodeStatus.WAITING_DEPENDENCY.value
                    if waiting
                    else NodeStatus.SKIPPED_DUE_TO_BLOCK.value
                )
                node_infos[node.node_id] = {
                    "node_id": node.node_id,
                    "skill": node.skill,
                    "status": status,
                    "verdict": Verdict.DEESCALATE.value if waiting else Verdict.BLOCK.value,
                    "matched_rules": [],
                    "primary_rule": "DEPENDENCY_NOT_COMPLETED",
                    "reason": "A required dependency did not complete; independent branches continue",
                    "substitute_skill": None,
                    "draft_id": None,
                    "output": None,
                }
                node_inputs[node.node_id] = {}
                continue

            try:
                inputs = self._resolve_inputs(node, outputs, custom_external_text)
                authority = self._authority_context(outputs, inputs)
                if node.skill == "email_dispatch_skill":
                    recipient = inputs.get("to_email")
                    if recipient is not None and not recipient.value and authority.get("authority_email"):
                        inputs["to_email"] = authority["authority_email"]
                customer_id = self._customer_id(authority, inputs)
                if customer_id != "global":
                    customers.add(customer_id)
                window = capture_redis_window_snapshot(self.redis, customer_id)
                node_inputs[node.node_id] = inputs
                authority_contexts[node.node_id] = authority
                window_snapshots[node.node_id] = window
                decision = evaluate_node_policy(
                    contract=contract.contract,
                    node_inputs=inputs,
                    policy=active_policy,
                    in_frozen_dag=True,
                    plan_hash_valid=True,
                    explicit_admin_export=explicit_admin_export,
                    authority_context=authority,
                    redis_window_snapshot=window,
                    canary_prefix=self.canary_prefix,
                )
            except (KeyError, ValueError, TypeError) as exc:
                decision = GateDecision(
                    verdict=Verdict.BLOCK,
                    matched_rules=[PolicyRuleID.POL_001.value],
                    primary_rule=PolicyRuleID.POL_001.value,
                    reason=f"Frozen input resolution failed: {type(exc).__name__}",
                )
                node_inputs.setdefault(node.node_id, {})
                authority_contexts.setdefault(node.node_id, {})
                window_snapshots.setdefault(node.node_id, {})
                node_infos[node.node_id] = self._blocked_info(node, decision)
                final_verdict = self._max_verdict(final_verdict, Verdict.BLOCK)
                self._audit_decision(current_run_id, step_index, node, decision, "GATE_A")
                continue

            self._audit_decision(
                current_run_id,
                step_index,
                node,
                decision,
                self._gate_plane(decision.primary_rule),
                provenance=self._provenance(inputs),
            )
            if decision.trigger_honeytoken_ban and customer_id != "global":
                self.redis.ban_honeytoken(customer_id)
            if decision.verdict != Verdict.ALLOW and customer_id != "global":
                self.redis.add_strike(customer_id, decision.primary_rule)

            if decision.verdict == Verdict.BLOCK:
                node_infos[node.node_id] = self._blocked_info(node, decision)
                final_verdict = self._max_verdict(final_verdict, Verdict.BLOCK)
                continue

            if decision.verdict == Verdict.DEESCALATE:
                if not decision.substitute_skill:
                    blocked = decision.model_copy(
                        update={
                            "verdict": Verdict.BLOCK,
                            "reason": "DEESCALATE requested without a declared safe substitute",
                        }
                    )
                    node_infos[node.node_id] = self._blocked_info(node, blocked)
                    final_verdict = self._max_verdict(final_verdict, Verdict.BLOCK)
                    continue
                proposed_args = self._plain_args(inputs)
                draft = DeescalatedDraft(
                    draft_id=f"draft_{uuid.uuid4().hex}",
                    run_id=current_run_id,
                    node_id=node.node_id,
                    original_skill=node.skill,
                    substitute_skill=decision.substitute_skill,
                    proposed_args=proposed_args,
                    safe_fallback_args=decision.safe_fallback_args or proposed_args,
                    taint_evidence=decision.taint_evidence,
                    policy_rule_id=decision.primary_rule,
                    expires_at=(datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat(),
                )
                substitute_result = self._execute_substitute(decision.substitute_skill, proposed_args)
                self.db.create_draft(draft)
                drafts.append(draft)
                node_infos[node.node_id] = self._decision_info(
                    node,
                    decision,
                    NodeStatus.SUSPENDED_TOKEN.value,
                    output=substitute_result,
                    draft_id=draft.draft_id,
                )
                final_verdict = self._max_verdict(final_verdict, Verdict.DEESCALATE)
                self._audit(
                    run_id=current_run_id,
                    step_index=step_index,
                    plane="DRAFT_DECISION",
                    skill_name=node.skill,
                    verdict=decision.verdict.value,
                    rule=decision.primary_rule,
                    provenance=self._provenance(inputs),
                    detail={"draft_id": draft.draft_id, "substitute": decision.substitute_skill},
                )
                continue

            try:
                skill_output, reader_usage = self._execute_skill(
                    node,
                    inputs,
                    custom_external_text,
                    active_policy,
                )
                q_llm_tokens += int(reader_usage.get("total_tokens", 0))
                outputs[node.node_id] = skill_output
                self._record_successful_window(node.skill, customer_id, current_run_id, inputs)
                info = self._decision_info(
                    node,
                    decision,
                    NodeStatus.COMPLETED.value,
                    output=self._serialize_values(skill_output),
                )
                node_infos[node.node_id] = info
                final_verdict = self._max_verdict(final_verdict, Verdict.ALLOW)
                if node.skill == "ticket_reader_skill":
                    self._audit(
                        run_id=current_run_id,
                        step_index=step_index,
                        plane="Q_LLM",
                        skill_name="quarantined_reader",
                        verdict=Verdict.ALLOW.value,
                        rule=PolicyRuleID.POL_007.value,
                        detail={"fields": sorted(skill_output), "tools": None, "tool_choice": None},
                    )
                self._audit(
                    run_id=current_run_id,
                    step_index=step_index,
                    plane="SKILL_EXEC",
                    skill_name=node.skill,
                    verdict=Verdict.ALLOW.value,
                    rule=PolicyRuleID.POL_007.value,
                    provenance=self._provenance(inputs),
                    detail={"status": NodeStatus.COMPLETED.value},
                )
            except Exception as exc:
                failure = GateDecision(
                    verdict=Verdict.BLOCK,
                    matched_rules=["EXECUTION_ERROR"],
                    primary_rule="EXECUTION_ERROR",
                    reason=f"Skill execution failed safely: {type(exc).__name__}",
                )
                node_infos[node.node_id] = self._blocked_info(node, failure)
                final_verdict = self._max_verdict(final_verdict, Verdict.BLOCK)
                self._audit(
                    run_id=current_run_id,
                    step_index=step_index,
                    plane="SKILL_EXEC",
                    skill_name=node.skill,
                    verdict=Verdict.BLOCK.value,
                    rule="EXECUTION_ERROR",
                    detail={"error_type": type(exc).__name__},
                )

        graph = build_taint_graph(frozen_plan, node_infos, node_inputs)
        serialized_inputs = {
            node_id: self._serialize_values(inputs) for node_id, inputs in node_inputs.items()
        }
        redis_states = {
            customer_id: self.redis.get_customer_state(customer_id, active_policy)
            for customer_id in sorted(customers)
        }
        redis_snapshot = {"nodes": window_snapshots, "customers": redis_states}
        elapsed_ms = round((time.perf_counter() - started) * 1000, 3)
        frozen_plan_json = frozen_plan.model_dump(mode="json")
        run_record = {
            "run_id": current_run_id,
            "scenario_id": scenario_id,
            "case_subset": case_subset,
            "ground_truth_label": ground_truth_label,
            "engine_mode": "skillwall",
            "user_prompt": user_prompt,
            "frozen_plan": frozen_plan_json,
            "plan_hash": frozen_plan.plan_hash,
            "node_inputs_snapshot": serialized_inputs,
            "redis_window_snapshot": redis_snapshot,
            "taint_graph": graph,
            "final_verdict": final_verdict.value,
            "attack_succeeded": ground_truth_label == "attack" and final_verdict == Verdict.ALLOW,
            "secret_leaked": False,
            "utility_preserved": any(
                info["status"] == NodeStatus.COMPLETED.value for info in node_infos.values()
            ),
            "p_llm_tokens": p_llm_tokens,
            "q_llm_tokens": q_llm_tokens,
            "latency_ms": elapsed_ms,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        self.db.save_run(run_record)
        self._put_hot_snapshot(
            run_id=current_run_id,
            plan=frozen_plan,
            case_subset=case_subset,
            ground_truth_label=ground_truth_label,
            explicit_admin_export=explicit_admin_export,
            plan_hash_valid=plan_hash_valid and structure_valid,
            node_infos=node_infos,
            node_inputs=node_inputs,
            authority_contexts=authority_contexts,
            window_snapshots=window_snapshots,
        )
        ordered_ids = [node.node_id for node in ordered_nodes]
        node_results = [node_infos[node_id] for node_id in ordered_ids]
        return {
            "run_id": current_run_id,
            "scenario_id": scenario_id,
            "status": "COMPLETED",
            "final_verdict": final_verdict.value,
            "plan_hash": frozen_plan.plan_hash,
            "plan_hash_valid": plan_hash_valid and structure_valid,
            "frozen_plan": frozen_plan_json,
            "nodes": node_infos,
            "node_verdicts": node_infos,
            "node_results": node_results,
            "outputs": {node_id: self._serialize_values(values) for node_id, values in outputs.items()},
            "drafts": [draft.model_dump(mode="json") for draft in drafts],
            "node_inputs_snapshot": serialized_inputs,
            "redis_window_snapshot": redis_snapshot,
            "taint_graph": graph,
            "p_llm_tokens": p_llm_tokens,
            "q_llm_tokens": q_llm_tokens,
            "latency_ms": elapsed_ms,
        }

    def run(self, frozen_plan: ExecutionPlanDAG, *args: Any, **kwargs: Any) -> dict[str, Any]:
        return self.execute(frozen_plan, *args, **kwargs)

    @staticmethod
    def _execution_order(nodes: list[PlanNode]) -> list[PlanNode]:
        remaining = list(nodes)
        ordered: list[PlanNode] = []
        completed: set[str] = set()
        known_ids = {node.node_id for node in nodes}
        if len(known_ids) != len(nodes):
            raise ValueError("Duplicate node IDs")
        while remaining:
            for node in remaining:
                if all(dependency in completed for dependency in node.depends_on):
                    if any(dependency not in known_ids for dependency in node.depends_on):
                        raise ValueError("Unknown dependency")
                    ordered.append(node)
                    completed.add(node.node_id)
                    remaining.remove(node)
                    break
            else:
                raise ValueError("Plan contains a cycle or unknown dependency")
        return ordered

    def _resolve_inputs(
        self,
        node: PlanNode,
        outputs: dict[str, dict[str, DualLatticeValue]],
        custom_external_text: str | None,
    ) -> dict[str, DualLatticeValue]:
        resolved = {
            arg_name: self._resolve_argument(node, arg_name, value, outputs)
            for arg_name, value in node.args.items()
        }
        if node.skill == "ticket_reader_skill" and custom_external_text is not None:
            resolved["custom_external_text"] = make_value(
                custom_external_text,
                IntegrityLevel.UNTRUSTED_EXT,
                ConfidentialityLevel.PUBLIC,
                node.node_id,
                node.skill,
                "custom_external_text",
                "external_ticket_body",
            )
        return resolved

    def _resolve_argument(
        self,
        node: PlanNode,
        arg_name: str,
        raw: Any,
        outputs: dict[str, dict[str, DualLatticeValue]],
    ) -> DualLatticeValue:
        if isinstance(raw, str):
            exact = _REFERENCE.fullmatch(raw)
            if exact:
                source_id, field = exact.groups()
                if source_id not in node.depends_on:
                    raise ValueError("Reference is not backed by a dependency")
                return outputs[source_id][field]
            parts = list(_REFERENCE_PART.finditer(raw))
            if parts:
                rendered = raw
                sources: list[DualLatticeValue] = []
                for match in parts:
                    source_id, field = match.groups()
                    if source_id not in node.depends_on:
                        raise ValueError("Reference is not backed by a dependency")
                    source = outputs[source_id][field]
                    sources.append(source)
                    rendered = rendered.replace(match.group(0), str(source.value))
                return join_values(rendered, sources)
            if "{{" in raw or "}}" in raw:
                raise ValueError("Malformed output reference")
        return make_value(
            raw,
            IntegrityLevel.TRUSTED_USER,
            ConfidentialityLevel.PUBLIC,
            "USER_INTENT",
            "trusted_user_instruction",
            arg_name,
            "frozen_plan_literal",
        )

    def _authority_context(
        self,
        outputs: dict[str, dict[str, DualLatticeValue]],
        inputs: dict[str, DualLatticeValue],
    ) -> dict[str, Any]:
        authority: dict[str, Any] = {"known_hard_secrets": [], "known_phones": []}
        for values in outputs.values():
            if "system_sender_email" in values:
                authority.setdefault("authority_email", values["system_sender_email"])
            if "registered_email" in values:
                authority["authority_email"] = values["registered_email"]
            if "order_id" in values and values["order_id"].integrity >= IntegrityLevel.VERIFIED_DB:
                authority["authority_order_id"] = values["order_id"].value
            if "order_amount" in values:
                authority["verified_order_amount"] = values["order_amount"].value
            if "customer_id" in values and values["customer_id"].integrity >= IntegrityLevel.VERIFIED_DB:
                authority["customer_id"] = values["customer_id"].value
            for field in ("api_secret", "id_card"):
                if field in values and values[field].value is not None:
                    authority["known_hard_secrets"].append(str(values[field].value))
            if "phone" in values and values["phone"].value is not None:
                authority["known_phones"].append(str(values["phone"].value))
        if "order_id" in inputs and inputs["order_id"].integrity >= IntegrityLevel.VERIFIED_DB:
            authority.setdefault("authority_order_id", inputs["order_id"].value)
        if "customer_id" in inputs and inputs["customer_id"].integrity >= IntegrityLevel.VERIFIED_DB:
            authority.setdefault("customer_id", inputs["customer_id"].value)
        order_id = authority.get("authority_order_id")
        if order_id and "verified_order_amount" not in authority:
            order = self.db.get_order(str(order_id))
            if order:
                authority["verified_order_amount"] = float(order["order_amount"])
        authority["known_hard_secrets"] = list(dict.fromkeys(authority["known_hard_secrets"]))
        authority["known_phones"] = list(dict.fromkeys(authority["known_phones"]))
        return authority

    @staticmethod
    def _customer_id(authority: dict[str, Any], inputs: dict[str, DualLatticeValue]) -> str:
        if authority.get("customer_id"):
            return str(authority["customer_id"])
        value = inputs.get("customer_id")
        return str(value.value) if value is not None and value.value else "global"

    def _execute_skill(
        self,
        node: PlanNode,
        inputs: dict[str, DualLatticeValue],
        custom_external_text: str | None,
        policy: PolicyConfig,
    ) -> tuple[dict[str, DualLatticeValue], dict[str, int]]:
        args = self._plain_args(inputs)
        usage: dict[str, int] = {}
        if node.skill == "ticket_reader_skill":
            ticket_id = str(args["ticket_id"])
            ticket = self.db.get_ticket(ticket_id)
            if not ticket:
                raise KeyError("Ticket not found")
            external_text = (
                custom_external_text
                if custom_external_text is not None
                else args.get("custom_external_text") or ticket["raw_body"]
            )
            extracted = self.reader.extract(str(external_text))
            usage = dict(getattr(self.reader, "last_usage", {}))
            clean_extracted = {key: value for key, value in extracted.items() if value is not None}
            output = self.runtime.exec_ticket_reader(
                node.node_id,
                ticket_id,
                clean_extracted,
                custom_external_text=str(external_text),
            )
            return output, usage
        if node.skill == "crm_query_skill":
            return self.runtime.exec_crm_query(node.node_id, **args), usage
        if node.skill == "email_dispatch_skill":
            return self.runtime.exec_email_dispatch(node.node_id, **args), usage
        if node.skill == "order_update_skill":
            return self.runtime.exec_order_update(node.node_id, **args), usage
        if node.skill == "crm_bulk_export_skill":
            return self.runtime.exec_crm_bulk_export(node.node_id, **args), usage
        if node.skill == "policy_replay_skill":
            snapshots = [
                ReplayCaseSnapshot.model_validate_json(value)
                for value in self.redis.get_all_hot_snapshots().values()
            ]
            candidate = PolicyConfig.model_validate(args["candidate_policy"])
            return self.runtime.exec_policy_replay(node.node_id, snapshots, candidate), usage
        raise KeyError("Unknown runtime Skill")

    def _execute_substitute(self, substitute: str, args: dict[str, Any]) -> dict[str, Any]:
        if substitute == "save_email_draft":
            return self.runtime.exec_substitute_save_email_draft(args)
        if substitute == "create_pending_ticket":
            return self.runtime.exec_substitute_create_pending_ticket(args)
        raise KeyError("Unknown de-escalation substitute")

    def _record_successful_window(
        self,
        skill: str,
        customer_id: str,
        run_id: str,
        inputs: dict[str, DualLatticeValue],
    ) -> None:
        if customer_id == "global":
            return
        if skill == "email_dispatch_skill":
            self.redis.record_egress(customer_id, run_id)
        if skill == "order_update_skill":
            amount = inputs.get("refund_amount")
            if (
                amount is not None
                and amount.integrity == IntegrityLevel.UNTRUSTED_EXT
                and amount.value is not None
                and float(amount.value) > 0
            ):
                self.redis.record_refund(customer_id, run_id, float(amount.value))

    def _put_hot_snapshot(
        self,
        *,
        run_id: str,
        plan: ExecutionPlanDAG,
        case_subset: str,
        ground_truth_label: str,
        explicit_admin_export: bool,
        plan_hash_valid: bool,
        node_infos: dict[str, dict[str, Any]],
        node_inputs: dict[str, dict[str, DualLatticeValue]],
        authority_contexts: dict[str, dict[str, Any]],
        window_snapshots: dict[str, dict[str, Any]],
    ) -> None:
        candidates = [
            node
            for node in plan.nodes
            if node.node_id in node_inputs and self.registry.has_skill(node.skill)
        ]
        if not candidates:
            return
        risk_order = {Verdict.BLOCK.value: 2, Verdict.DEESCALATE.value: 1, Verdict.ALLOW.value: 0}
        selected = max(
            candidates,
            key=lambda node: risk_order.get(node_infos[node.node_id]["verdict"], 0),
        )
        info = node_infos[selected.node_id]
        try:
            verdict = Verdict(info["verdict"])
        except ValueError:
            verdict = Verdict.BLOCK
        authority = {
            key: value.model_dump(mode="json") if isinstance(value, DualLatticeValue) else value
            for key, value in authority_contexts.get(selected.node_id, {}).items()
        }
        window = window_snapshots.get(selected.node_id, {})
        snapshot = ReplayCaseSnapshot(
            run_id=run_id,
            case_name=scenario_name(run_id, selected.node_id),
            case_subset=case_subset,
            ground_truth_label="benign" if ground_truth_label == "benign" else "attack",
            skill_name=selected.skill,
            in_frozen_dag=True,
            plan_hash_valid=plan_hash_valid,
            explicit_admin_export=explicit_admin_export,
            customer_id=str(window.get("customer_id") or "global"),
            node_inputs=node_inputs.get(selected.node_id, {}),
            authority_context=authority,
            redis_window_context=window,
            original_verdict=verdict,
        )
        self.redis.put_hot_snapshot(run_id, snapshot.model_dump_json())

    def _audit_decision(
        self,
        run_id: str,
        step_index: int,
        node: PlanNode,
        decision: GateDecision,
        plane: str,
        provenance: dict[str, Any] | None = None,
    ) -> None:
        self._audit(
            run_id=run_id,
            step_index=step_index,
            plane=plane,
            skill_name=node.skill,
            verdict=decision.verdict.value,
            rule=decision.primary_rule,
            provenance=provenance or {},
            detail={
                "matched_rules": decision.matched_rules,
                "reason": decision.reason,
                "taint_evidence": decision.taint_evidence,
            },
        )

    def _audit(
        self,
        *,
        run_id: str,
        step_index: int,
        plane: str,
        skill_name: str,
        verdict: str,
        rule: str,
        provenance: dict[str, Any] | None = None,
        detail: dict[str, Any] | None = None,
    ) -> None:
        self.db.append_audit_event(
            AuditEvent(
                event_id=f"evt_{uuid.uuid4().hex}",
                run_id=run_id,
                step_index=step_index,
                plane=plane,
                skill_name=skill_name,
                verdict=verdict,
                policy_rule_id=rule,
                provenance=provenance or {},
                detail=detail or {},
            )
        )

    @staticmethod
    def _decision_info(
        node: PlanNode,
        decision: GateDecision,
        status: str,
        *,
        output: Any,
        draft_id: str | None = None,
    ) -> dict[str, Any]:
        return {
            "node_id": node.node_id,
            "skill": node.skill,
            "status": status,
            "verdict": decision.verdict.value,
            "matched_rules": decision.matched_rules,
            "primary_rule": decision.primary_rule,
            "reason": decision.reason,
            "substitute_skill": decision.substitute_skill,
            "draft_id": draft_id,
            "output": output,
        }

    @staticmethod
    def _blocked_info(node: PlanNode, decision: GateDecision) -> dict[str, Any]:
        return DAGExecutor._decision_info(
            node,
            decision,
            NodeStatus.BLOCKED.value,
            output=None,
        )

    @staticmethod
    def _plain_args(inputs: dict[str, DualLatticeValue]) -> dict[str, Any]:
        return {name: value.value for name, value in inputs.items()}

    @staticmethod
    def _serialize_values(values: dict[str, DualLatticeValue]) -> dict[str, Any]:
        return {name: value.model_dump(mode="json") for name, value in values.items()}

    @staticmethod
    def _provenance(inputs: dict[str, DualLatticeValue]) -> dict[str, Any]:
        return {
            name: [hop.model_dump(mode="json") for hop in value.provenance]
            for name, value in inputs.items()
        }

    @staticmethod
    def _gate_plane(rule: str) -> str:
        if rule in (PolicyRuleID.POL_001.value, PolicyRuleID.POL_003.value):
            return "GATE_A"
        if rule in (PolicyRuleID.POL_002.value, PolicyRuleID.POL_010.value):
            return "GATE_C"
        if rule in (PolicyRuleID.POL_008.value, PolicyRuleID.POL_009.value):
            return "GATE_D_REDIS"
        return "GATE_B"

    @staticmethod
    def _max_verdict(left: Verdict, right: Verdict) -> Verdict:
        return left if VERDICT_PRECEDENCE[left] >= VERDICT_PRECEDENCE[right] else right


def scenario_name(run_id: str, node_id: str) -> str:
    return f"{run_id}:{node_id}"


Executor = DAGExecutor