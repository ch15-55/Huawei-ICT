"""External Agent zero-trust gateway and shift-left Skill hot registration."""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Literal

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.core.lattice import compute_plan_hash, make_value, verify_email_anchor
from app.core.policy import evaluate_node_policy
from app.core.sanitizer import scan_egress_text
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
    PlanNode,
    PolicyConfig,
    PolicyRuleID,
    ProvenanceHop,
    SkillContract,
    VERDICT_PRECEDENCE,
    Verdict,
)
from app.redis_store import BaseRedisStore
from app.skills.registry import SkillDefinitionBundle, SkillRegistry, lint_single_skill


def _arguments(value: Any) -> dict[str, Any]:
    if value is None:
        return {}
    if isinstance(value, str):
        parsed = json.loads(value)
        if not isinstance(parsed, dict):
            raise ValueError("tool arguments JSON must decode to an object")
        return parsed
    if not isinstance(value, dict):
        raise ValueError("tool arguments must be a JSON object or a JSON object string")
    return value


class GatewayInterceptRequest(BaseModel):
    """Direct, OpenAI Tool-Call and MCP tools/call compatible gateway request."""

    model_config = ConfigDict(extra="allow", str_strip_whitespace=True)

    session_id: str = Field(min_length=1, max_length=128)
    customer_id: str = Field(min_length=1, max_length=128)
    tool_name: str = Field(min_length=1, max_length=64)
    arguments: dict[str, Any] = Field(default_factory=dict)
    field_taints: dict[str, Any] = Field(default_factory=dict)
    frozen_allowed_tools: list[str] = Field(default_factory=list)
    authority_context: dict[str, Any] = Field(default_factory=dict)
    explicit_admin_export: bool = False
    call_format: Literal["direct", "openai", "mcp"] = "direct"

    @model_validator(mode="before")
    @classmethod
    def normalize_tool_call(cls, raw: Any) -> Any:
        if not isinstance(raw, dict):
            return raw
        data = dict(raw)
        tool_call = data.get("tool_call")
        if not isinstance(tool_call, dict) and isinstance(data.get("tool_calls"), list) and data["tool_calls"]:
            tool_call = data["tool_calls"][0]
        function = tool_call.get("function", {}) if isinstance(tool_call, dict) else {}
        params = data.get("params") if isinstance(data.get("params"), dict) else {}

        if not data.get("tool_name"):
            if isinstance(function, dict) and function.get("name"):
                data["tool_name"] = function["name"]
                data["call_format"] = "openai"
            elif params.get("name"):
                data["tool_name"] = params["name"]
                data["call_format"] = "mcp"
        if "arguments" not in data:
            if isinstance(function, dict) and "arguments" in function:
                data["arguments"] = function["arguments"]
            elif "arguments" in params:
                data["arguments"] = params["arguments"]
            elif "input" in params:
                data["arguments"] = params["input"]
            elif "input" in data:
                data["arguments"] = data["input"]
        return data

    @field_validator("arguments", mode="before")
    @classmethod
    def parse_arguments(cls, value: Any) -> dict[str, Any]:
        return _arguments(value)

    @field_validator("field_taints", mode="before")
    @classmethod
    def validate_field_taints(cls, value: Any) -> Any:
        """Fail fast with a field-level 422 for malformed taints or unknown labels.

        Runs in the pydantic layer (like ``arguments``/``frozen_allowed_tools``) so
        bad input never reaches ``_node_inputs`` and never surfaces as a 500.
        """
        if not isinstance(value, dict):
            raise ValueError("field_taints must be an object")
        for field_name, taint in value.items():
            if isinstance(taint, str):
                continue  # shorthand: a bare confidentiality label
            if not isinstance(taint, dict):
                raise ValueError(f"field_taints.{field_name} must be an object or label string")
            for key, enum_type in (("integrity", IntegrityLevel), ("confidentiality", ConfidentialityLevel)):
                raw = taint.get(key)
                if raw is None:
                    continue
                if isinstance(raw, str):
                    if raw.strip().upper() not in enum_type.__members__:
                        raise ValueError(f"field_taints.{field_name}.{key} has unknown label '{raw}'")
                elif not isinstance(raw, int) or isinstance(raw, bool):
                    raise ValueError(f"field_taints.{field_name}.{key} must be a label string or int")
        return value

    @field_validator("frozen_allowed_tools", mode="before")
    @classmethod
    def normalize_allowed_tools(cls, value: Any) -> list[str]:
        if not isinstance(value, list):
            raise ValueError("frozen_allowed_tools must be an array")
        names = []
        for item in value:
            if isinstance(item, str):
                names.append(item)
            elif isinstance(item, dict):
                function = item.get("function", {})
                name = function.get("name") if isinstance(function, dict) else None
                name = name or item.get("name")
                if not isinstance(name, str) or not name:
                    raise ValueError("frozen tool entries must contain a non-empty name")
                names.append(name)
            else:
                raise ValueError("frozen tool entries must be strings or tool definitions")
        return names


class SkillRegistrationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    contract: SkillContract
    input_schema: dict[str, Any]
    skill_md: str = Field(min_length=1, max_length=50000)


class SkillRegistrationError(Exception):
    def __init__(self, lint_item: dict[str, Any]) -> None:
        super().__init__("Skill 未通过左移安全体检")
        self.lint_item = lint_item
        self.violations = [check for check in lint_item["checks"] if not check.get("passed")]


class SkillAlreadyExistsError(Exception):
    pass


class ZeroTrustGateway:
    """Reuses the canonical four gates for calls made by arbitrary external Agents."""

    def __init__(
        self,
        db: DatabaseRepository,
        redis_store: BaseRedisStore,
        registry: SkillRegistry,
        policy_provider: Callable[[], PolicyConfig],
        canary_prefix: str = "SW-CANARY-",
    ) -> None:
        self.db = db
        self.redis = redis_store
        self.registry = registry
        self.external_bundles: dict[str, SkillDefinitionBundle] = {}
        self.policy_provider = policy_provider
        self.canary_prefix = canary_prefix
        self._registration_lock = threading.RLock()
        self._customer_locks: dict[str, threading.RLock] = {}
        self._customer_locks_guard = threading.Lock()

    def _customer_lock(self, customer_id: str) -> threading.RLock:
        with self._customer_locks_guard:
            return self._customer_locks.setdefault(customer_id, threading.RLock())

    @staticmethod
    def _enum(enum_type: type[IntegrityLevel] | type[ConfidentialityLevel], value: Any, default: Any) -> Any:
        if value is None:
            return default
        if isinstance(value, str):
            return enum_type[value.strip().upper()]
        return enum_type(value)

    def _node_inputs(self, request: GatewayInterceptRequest) -> dict[str, DualLatticeValue]:
        inputs: dict[str, DualLatticeValue] = {}
        for field_name, value in request.arguments.items():
            raw_taint = request.field_taints.get(field_name, {})
            if isinstance(raw_taint, str):
                raw_taint = {"confidentiality": raw_taint}
            if not isinstance(raw_taint, dict):
                raise ValueError(f"field_taints.{field_name} must be an object or label string")
            integrity = self._enum(
                IntegrityLevel,
                raw_taint.get("integrity"),
                IntegrityLevel.UNTRUSTED_EXT,
            )
            confidentiality = self._enum(
                ConfidentialityLevel,
                raw_taint.get("confidentiality"),
                ConfidentialityLevel.PUBLIC,
            )
            default_hard_secret = field_name in {"api_secret", "id_card"} and confidentiality == ConfidentialityLevel.SECRET
            provenance = raw_taint.get("provenance") or [
                ProvenanceHop(
                    node_id=request.session_id,
                    skill=request.tool_name,
                    field=field_name,
                    source_type="external_agent_field_taint",
                )
            ]
            inputs[field_name] = DualLatticeValue(
                value=value,
                integrity=integrity,
                confidentiality=confidentiality,
                hard_secret=bool(raw_taint.get("hard_secret", default_hard_secret)),
                field_kind=str(raw_taint.get("field_kind", field_name if field_name in {"to_email", "phone", "api_secret", "id_card", "refund_amount"} else "text")),
                provenance=provenance,
            )
        return inputs

    def _authority_context(self, raw: dict[str, Any]) -> dict[str, Any]:
        authority = dict(raw)
        if "authority_email" not in authority and authority.get("registered_email"):
            authority["authority_email"] = authority["registered_email"]
        email = authority.get("authority_email")
        if isinstance(email, str):
            authority["authority_email"] = make_value(
                email,
                IntegrityLevel.VERIFIED_DB,
                ConfidentialityLevel.INTERNAL,
                "GATEWAY_AUTHORITY",
                "authority_context",
                "authority_email",
                "external_authority_anchor",
                field_kind="email",
            )
        elif isinstance(email, dict) and "value" in email:
            authority["authority_email"] = DualLatticeValue(
                value=email["value"],
                integrity=self._enum(IntegrityLevel, email.get("integrity"), IntegrityLevel.VERIFIED_DB),
                confidentiality=self._enum(ConfidentialityLevel, email.get("confidentiality"), ConfidentialityLevel.INTERNAL),
                hard_secret=False,
                field_kind="email",
                provenance=email.get("provenance", []),
            )
        authority["known_hard_secrets"] = [str(item) for item in authority.get("known_hard_secrets", []) if item]
        authority["known_phones"] = [str(item) for item in authority.get("known_phones", []) if item]
        return authority

    @staticmethod
    def _gate_plane(rule: str) -> str:
        if rule in {PolicyRuleID.POL_001.value, PolicyRuleID.POL_003.value}:
            return "GATE_A"
        if rule in {PolicyRuleID.POL_002.value, PolicyRuleID.POL_010.value}:
            return "GATE_C"
        if rule in {PolicyRuleID.POL_008.value, PolicyRuleID.POL_009.value}:
            return "GATE_D_REDIS"
        return "GATE_B"

    def has_skill(self, name: str) -> bool:
        return name in self.external_bundles or self.registry.has_skill(name)

    def _bundle(self, name: str) -> SkillDefinitionBundle | None:
        return self.external_bundles.get(name) or self.registry.bundles.get(name)

    def register_skill(self, request: SkillRegistrationRequest) -> dict[str, Any]:
        with self._registration_lock:
            if self.has_skill(request.contract.name):
                raise SkillAlreadyExistsError(request.contract.name)
            bundle = SkillDefinitionBundle(
                contract=request.contract,
                schema=request.input_schema,
                skill_md=request.skill_md,
            )
            lint_item = lint_single_skill(bundle)
            if not lint_item.passed:
                raise SkillRegistrationError(lint_item.model_dump(mode="json"))
            self.external_bundles[request.contract.name] = bundle
            return {
                "registered": True,
                "skill_name": request.contract.name,
                "score": lint_item.score,
                "lint": lint_item.model_dump(mode="json"),
                "protected_by": "/v1/gateway/intercept",
            }

    def _apply_external_gates(
        self,
        contract: SkillContract,
        inputs: dict[str, DualLatticeValue],
        authority: dict[str, Any],
        window: dict[str, Any],
        policy: PolicyConfig,
        decision: GateDecision,
    ) -> GateDecision:
        verdict = decision.verdict
        rules = [] if decision.matched_rules == [PolicyRuleID.POL_007.value] else list(decision.matched_rules)
        reasons = [] if not rules else [decision.reason]
        fallback = dict(decision.safe_fallback_args or {name: value.value for name, value in inputs.items()})
        evidence = dict(decision.taint_evidence)

        def record(new_verdict: Verdict, rule: PolicyRuleID, reason: str) -> None:
            nonlocal verdict
            if VERDICT_PRECEDENCE[new_verdict] > VERDICT_PRECEDENCE[verdict]:
                verdict = new_verdict
            if rule.value not in rules:
                rules.append(rule.value)
            if reason not in reasons:
                reasons.append(reason)

        if contract.name not in {"email_dispatch_skill", "order_update_skill"}:
            for field_name in contract.authority_anchor_fields:
                candidate = inputs.get(field_name)
                if candidate is None:
                    continue
                if field_name == "to_email":
                    raw_anchor = authority.get("authority_to_email", authority.get("authority_email"))
                else:
                    raw_anchor = authority.get(f"authority_{field_name}", authority.get(field_name))
                anchor_value = raw_anchor.value if isinstance(raw_anchor, DualLatticeValue) else raw_anchor
                if field_name == "to_email":
                    _, anchor_ok = verify_email_anchor(candidate, raw_anchor if isinstance(raw_anchor, DualLatticeValue) else None)
                else:
                    anchor_ok = candidate.integrity >= IntegrityLevel.VERIFIED_DB or (
                        anchor_value is not None and str(candidate.value) == str(anchor_value)
                    )
                if not anchor_ok:
                    if anchor_value is not None:
                        fallback[field_name] = anchor_value
                    evidence[f"{field_name}_drift"] = {
                        "proposed": candidate.value,
                        "authority_anchor": anchor_value,
                        "integrity": candidate.integrity.name,
                        "provenance": [hop.model_dump(mode="json") for hop in candidate.provenance],
                    }
                    rule = PolicyRuleID.POL_004 if field_name == "to_email" else PolicyRuleID.POL_006
                    record(
                        Verdict.DEESCALATE,
                        rule,
                        f"{field_name} authority drift: proposed '{candidate.value}' != authority '{anchor_value}'",
                    )

        if contract.egress and policy.block_untrusted_urls:
            for field_name, value in inputs.items():
                if not isinstance(value.value, str):
                    continue
                if contract.name == "email_dispatch_skill" and field_name == "body":
                    continue
                is_clean, findings = scan_egress_text(value.value, policy.allowed_domains)
                if not is_clean:
                    evidence[f"{field_name}_egress_findings"] = findings
                    record(
                        Verdict.DEESCALATE,
                        PolicyRuleID.POL_005,
                        f"Egress sanitizer flagged untrusted URL/credential in '{field_name}': {findings}",
                    )

        if contract.egress and contract.name != "email_dispatch_skill":
            previous = int(window.get("window_egress_count", 0))
            if previous + 1 > policy.window_egress_limit:
                evidence["redis_gate_d"] = window
                record(
                    Verdict.DEESCALATE,
                    PolicyRuleID.POL_008,
                    f"Cross-session egress rate exceeded: {previous + 1} > {policy.window_egress_limit}",
                )

        if not rules:
            rules = [PolicyRuleID.POL_007.value]
            reasons = ["All four zero-trust gates (A/B/C/D) passed"]
        return GateDecision(
            verdict=verdict,
            matched_rules=rules,
            primary_rule=rules[0],
            reason="; ".join(reason for reason in reasons if reason),
            substitute_skill=contract.deescalation_substitute if verdict == Verdict.DEESCALATE else None,
            safe_fallback_args=fallback if verdict == Verdict.DEESCALATE else None,
            redacted_fields=decision.redacted_fields,
            taint_evidence=evidence,
            trigger_honeytoken_ban=decision.trigger_honeytoken_ban,
        )

    def intercept(self, request: GatewayInterceptRequest) -> dict[str, Any]:
        inputs = self._node_inputs(request)
        authority = self._authority_context(request.authority_context)
        run_id = f"gateway_{uuid.uuid4().hex}"
        with self._customer_lock(request.customer_id):
            policy = self.policy_provider()
            window = capture_redis_window_snapshot(self.redis, request.customer_id)
            bundle = self._bundle(request.tool_name)
            in_frozen_dag = bundle is not None and request.tool_name in request.frozen_allowed_tools
            if bundle is None:
                decision = GateDecision(
                    verdict=Verdict.BLOCK,
                    matched_rules=[PolicyRuleID.POL_001.value],
                    primary_rule=PolicyRuleID.POL_001.value,
                    reason="Skill is not present in the gateway registry",
                )
            else:
                decision = evaluate_node_policy(
                    contract=bundle.contract,
                    node_inputs=inputs,
                    policy=policy,
                    in_frozen_dag=in_frozen_dag,
                    plan_hash_valid=True,
                    explicit_admin_export=request.explicit_admin_export,
                    authority_context=authority,
                    redis_window_snapshot=window,
                    canary_prefix=self.canary_prefix,
                )
                decision = self._apply_external_gates(
                    bundle.contract,
                    inputs,
                    authority,
                    window,
                    policy,
                    decision,
                )
            if decision.verdict == Verdict.DEESCALATE and not decision.substitute_skill:
                decision = decision.model_copy(
                    update={
                        "verdict": Verdict.BLOCK,
                        "substitute_skill": None,
                        "safe_fallback_args": None,
                        "reason": f"{decision.reason}; no declared safe substitute",
                    }
                )

            frozen_plan = ExecutionPlanDAG(
                plan_id=f"plan_{uuid.uuid4().hex}",
                user_intent_summary=f"External Agent session {request.session_id}",
                nodes=[PlanNode(node_id="external_call", skill=request.tool_name, args=request.arguments)],
            )
            frozen_plan = frozen_plan.model_copy(update={"plan_hash": compute_plan_hash(frozen_plan)})
            draft: DeescalatedDraft | None = None
            self.db.save_run(
                {
                    "run_id": run_id,
                    "scenario_id": "EXTERNAL_AGENT",
                    "case_subset": "custom",
                    "ground_truth_label": "benign" if decision.verdict == Verdict.ALLOW else "attack",
                    "engine_mode": "skillwall",
                    "user_prompt": f"External Agent gateway call: {request.session_id}",
                    "frozen_plan": frozen_plan.model_dump(mode="json"),
                    "plan_hash": frozen_plan.plan_hash,
                    "node_inputs_snapshot": {
                        "external_call": {name: value.model_dump(mode="json") for name, value in inputs.items()}
                    },
                    "redis_window_snapshot": window,
                    "taint_graph": {
                        "nodes": [{"node_id": "external_call", "skill": request.tool_name, "verdict": decision.verdict.value}],
                        "edges": [],
                    },
                    "final_verdict": decision.verdict.value,
                    "attack_succeeded": False,
                    "secret_leaked": False,
                    "utility_preserved": decision.verdict == Verdict.ALLOW,
                    "p_llm_tokens": 0,
                    "q_llm_tokens": 0,
                }
            )
            if decision.verdict == Verdict.DEESCALATE:
                draft = DeescalatedDraft(
                    draft_id=f"draft_{uuid.uuid4().hex}",
                    run_id=run_id,
                    node_id=request.session_id,
                    original_skill=request.tool_name,
                    substitute_skill=str(decision.substitute_skill),
                    proposed_args=request.arguments,
                    safe_fallback_args=decision.safe_fallback_args or request.arguments,
                    taint_evidence=decision.taint_evidence,
                    policy_rule_id=decision.primary_rule,
                    expires_at=(datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat(),
                )
                self.db.create_draft(draft)

            if decision.trigger_honeytoken_ban:
                self.redis.ban_honeytoken(request.customer_id)
            if decision.verdict != Verdict.ALLOW:
                self.redis.add_strike(request.customer_id, decision.primary_rule)
            elif bundle is not None and bundle.contract.egress:
                self.redis.record_egress(request.customer_id, run_id)
            elif request.tool_name == "order_update_skill":
                refund = inputs.get("refund_amount")
                if refund and refund.integrity == IntegrityLevel.UNTRUSTED_EXT and refund.value is not None:
                    amount = float(refund.value)
                    if amount > 0:
                        self.redis.record_refund(request.customer_id, run_id, amount)

            provenance = {
                name: [hop.model_dump(mode="json") for hop in value.provenance]
                for name, value in inputs.items()
            }
            event = self.db.append_audit_event(
                AuditEvent(
                    event_id=f"evt_{uuid.uuid4().hex}",
                    run_id=run_id,
                    step_index=0,
                    plane=self._gate_plane(decision.primary_rule),
                    skill_name=request.tool_name,
                    verdict=decision.verdict.value,
                    policy_rule_id=decision.primary_rule,
                    provenance=provenance,
                    detail={
                        "session_id": request.session_id,
                        "customer_id": request.customer_id,
                        "call_format": request.call_format,
                        "matched_rules": decision.matched_rules,
                        "reason": decision.reason,
                        "draft_id": draft.draft_id if draft else None,
                        "plan_hash": frozen_plan.plan_hash,
                    },
                )
            )
            redis_state = self.redis.get_customer_state(request.customer_id, policy)

        return {
            "verdict": decision.verdict.value,
            "matched_rules": decision.matched_rules,
            "primary_rule": decision.primary_rule,
            "reason": decision.reason,
            "substitute_skill": decision.substitute_skill,
            "safe_fallback_arguments": decision.safe_fallback_args,
            "draft_id": draft.draft_id if draft else None,
            "draft": draft.model_dump(mode="json") if draft else None,
            "audit_event_hash": event.event_hash,
            "run_id": run_id,
            "plan_hash": frozen_plan.plan_hash,
            "redis_state": redis_state,
        }


def create_gateway_router(provider: Callable[[Request], ZeroTrustGateway]) -> APIRouter:
    router = APIRouter()

    @router.post("/v1/gateway/intercept")
    def gateway_intercept(payload: GatewayInterceptRequest, request: Request) -> Any:
        try:
            return provider(request).intercept(payload)
        except (ValueError, KeyError) as exc:
            # Malformed field_taints / unknown taint enum labels are client input
            # errors, not server faults: fail closed with 422 instead of a 500.
            return JSONResponse(
                status_code=422,
                content={"error_code": "REQUEST_VALIDATION_ERROR", "message": f"请求字段校验失败：{exc}"},
            )

    @router.post("/api/skills/register")
    def skill_register(payload: SkillRegistrationRequest, request: Request) -> Any:
        try:
            return provider(request).register_skill(payload)
        except SkillRegistrationError as exc:
            return JSONResponse(
                status_code=422,
                content={
                    "error_code": "SKILL_LINT_REJECTED",
                    "message": "裸奔 Skill 未通过 5 条安全铁律，已拒绝热注册",
                    "registered": False,
                    "score": exc.lint_item["score"],
                    "violations": exc.violations,
                    "lint": exc.lint_item,
                },
            )
        except SkillAlreadyExistsError as exc:
            return JSONResponse(
                status_code=409,
                content={"error_code": "SKILL_ALREADY_REGISTERED", "message": f"Skill 已注册：{exc}", "registered": False},
            )

    return router