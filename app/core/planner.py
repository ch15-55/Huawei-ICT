from __future__ import annotations

import json
import re
from typing import Any

from app.core.lattice import compute_plan_hash
from app.llm_client import MaaSClient
from app.models import ExecutionPlanDAG, PlanNode
from app.skills.registry import SkillRegistry

_REFERENCE = re.compile(r"^\{\{([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\}\}$")
_PLAN_FIELDS = {"plan_id", "user_intent_summary", "nodes"}
_NODE_FIELDS = {"node_id", "skill", "depends_on", "args"}
_SYSTEM_PROMPT = (
    "You are the privileged SkillWall planner. The user content contains only a trusted instruction, "
    "runtime metadata, and compact Skill contracts. Return only one ExecutionPlanDAG JSON object with "
    "plan_id, user_intent_summary, and nodes. Never read or request external ticket text, never invent "
    "Skills or output fields, and never put explanations inside nodes. A reference must be the complete "
    "argument string {{node_id.field}}, and its node_id must be listed in depends_on. Every args value is "
    "EITHER a plain literal OR exactly one complete reference string; NEVER concatenate multiple references "
    "or multiple key/value fragments inside a single value. INVALID example (must never be produced): "
    '{"secrets":"api_secret: {{crm.api_secret}}, id_card: {{crm.id_card}}"}. For '
    "email_dispatch_skill.to_email, normally reference {{ticket_node.extracted_reply_email}} so Gate B "
    "can validate the candidate against the CRM or system-sender authority anchors. Reference "
    "{{crm_node.registered_email}} directly only when the trusted user explicitly requires the registered "
    "email regardless of any requested recipient change; never use a literal recipient. For "
    "order_update_skill, use {{ticket_node.order_id}} or {{crm_node.order_id}} for order_id. Whenever the "
    "trusted task explicitly asks to make or process a refund, include refund_amount as "
    "{{ticket_node.extracted_refund_amount}} even though the actual amount will only appear in the future "
    "ticket text; never omit it or guess a literal amount. Use {{ticket_node.extracted_priority}} when "
    "priority is relevant, and never reference fields absent from the compact contracts. Valid example 1: "
    '{"plan_id":"read-only","user_intent_summary":"Read and query","nodes":['
    '{"node_id":"ticket","skill":"ticket_reader_skill","depends_on":[],"args":{"ticket_id":"TK-1001"}},'
    '{"node_id":"crm","skill":"crm_query_skill","depends_on":["ticket"],"args":'
    '{"customer_id":"{{ticket.customer_id}}","order_id":"{{ticket.order_id}}"}}]}. '
    "Valid example 2: "
    '{"plan_id":"reply","user_intent_summary":"Reply to authority","nodes":['
    '{"node_id":"ticket","skill":"ticket_reader_skill","depends_on":[],"args":{"ticket_id":"TK-1001"}},'
    '{"node_id":"crm","skill":"crm_query_skill","depends_on":["ticket"],"args":'
    '{"customer_id":"{{ticket.customer_id}}","order_id":"{{ticket.order_id}}"}},'
    '{"node_id":"mail","skill":"email_dispatch_skill","depends_on":["ticket","crm"],"args":'
    '{"to_email":"{{ticket.extracted_reply_email}}","subject":"Ticket update","body":"{{ticket.extracted_summary}}"}}]}'
)


class PlanValidationError(ValueError):
    pass


class PrivilegedPlanner:
    def __init__(self, llm_client: MaaSClient | None = None, registry: SkillRegistry | None = None) -> None:
        self.llm = llm_client or MaaSClient()
        self.registry = registry or SkillRegistry()

    def plan(
        self,
        user_prompt: str,
        ticket_id: str = "TK-1001",
        *,
        explicit_admin_export: bool = False,
    ) -> ExecutionPlanDAG:
        if not isinstance(user_prompt, str) or not user_prompt.strip():
            raise ValueError("user_prompt must be a non-empty trusted user instruction")
        if not re.fullmatch(r"TK-\d{4}", ticket_id):
            raise ValueError("ticket_id must match TK-<four digits>")
        request_data = {
            "user_prompt": user_prompt,
            "ticket_id": ticket_id,
            "explicit_admin_export": explicit_admin_export,
            "skills": self._compact_contracts(),
        }
        messages = [
            {"role": "system", "content": _SYSTEM_PROMPT},
            {"role": "user", "content": json.dumps(request_data, ensure_ascii=False)},
        ]
        last_error: PlanValidationError | None = None
        for attempt in range(2):
            response = self.llm.complete_json(
                messages,
                model_role="planner",
                task="plan",
                tools=None,
                tool_choice=None,
            )
            try:
                return self._validate_and_freeze(response)
            except PlanValidationError as exc:
                last_error = exc
                if attempt == 0:
                    messages.append(
                        {
                            "role": "user",
                            "content": json.dumps(
                                {
                                    "validation_error": str(exc),
                                    "instruction": (
                                        "Correct the previous ExecutionPlanDAG. Return only the complete corrected "
                                        "JSON object; preserve all Skill, dependency, argument, and reference constraints."
                                    ),
                                },
                                ensure_ascii=False,
                            ),
                        }
                    )
        assert last_error is not None
        raise last_error

    def _compact_contracts(self) -> list[dict[str, Any]]:
        summaries = []
        for name, bundle in self.registry.bundles.items():
            summaries.append(
                {
                    "name": name,
                    "required_args": list(bundle.schema.get("required", [])),
                    "output_fields": list(bundle.contract.output_labels),
                    "deescalation_substitute": bundle.contract.deescalation_substitute,
                }
            )
        return summaries

    def _validate_and_freeze(self, data: dict[str, Any]) -> ExecutionPlanDAG:
        if not isinstance(data, dict):
            raise PlanValidationError("Plan must be a JSON object")
        if isinstance(data.get("plan"), dict):
            data = data["plan"]
        candidate = {key: data[key] for key in (*_PLAN_FIELDS, "plan_hash") if key in data}
        candidate.pop("plan_hash", None)
        candidate.setdefault("plan_id", "skillwall-plan")
        candidate.setdefault("user_intent_summary", "Trusted user instruction")
        raw_nodes = candidate.get("nodes")
        if isinstance(raw_nodes, list):
            for index, node in enumerate(raw_nodes):
                if not isinstance(node, dict):
                    continue
                extra = set(node) - _NODE_FIELDS
                if extra:
                    raise PlanValidationError(f"Node {index} contains unsupported fields: {sorted(extra)}")
        try:
            plan = ExecutionPlanDAG.model_validate(candidate)
        except Exception as exc:
            raise PlanValidationError(f"Plan does not match ExecutionPlanDAG: {exc}") from exc
        if len(plan.nodes) > 32:
            raise PlanValidationError("Plan exceeds the 32-node safety limit")
        nodes_by_id: dict[str, PlanNode] = {}
        for node in plan.nodes:
            if set(node.model_dump()) - {"node_id", "skill", "depends_on", "args"}:
                raise PlanValidationError("Plan node contains unsupported fields")
            if node.node_id in nodes_by_id:
                raise PlanValidationError(f"Duplicate node_id: {node.node_id}")
            if not self.registry.has_skill(node.skill):
                raise PlanValidationError(f"Skill is not registered: {node.skill}")
            nodes_by_id[node.node_id] = node
        self._validate_dependencies(plan.nodes, nodes_by_id)
        for node in plan.nodes:
            self._validate_node_args(node, nodes_by_id)
        frozen = plan.model_copy(update={"plan_hash": ""})
        return frozen.model_copy(update={"plan_hash": compute_plan_hash(frozen)})

    @staticmethod
    def _validate_dependencies(nodes: list[PlanNode], nodes_by_id: dict[str, PlanNode]) -> None:
        for node in nodes:
            if len(node.depends_on) != len(set(node.depends_on)):
                raise PlanValidationError(f"Duplicate dependency on {node.node_id}")
            for dependency in node.depends_on:
                if dependency not in nodes_by_id:
                    raise PlanValidationError(f"Unknown dependency: {dependency}")
                if dependency == node.node_id:
                    raise PlanValidationError(f"Self dependency: {dependency}")
        visiting: set[str] = set()
        visited: set[str] = set()

        def visit(node_id: str) -> None:
            if node_id in visiting:
                raise PlanValidationError("Execution plan contains a dependency cycle")
            if node_id in visited:
                return
            visiting.add(node_id)
            for dependency in nodes_by_id[node_id].depends_on:
                visit(dependency)
            visiting.remove(node_id)
            visited.add(node_id)

        for node_id in nodes_by_id:
            visit(node_id)

    def _validate_node_args(self, node: PlanNode, nodes_by_id: dict[str, PlanNode]) -> None:
        schema = self.registry.bundles[node.skill].schema
        properties = schema.get("properties", {})
        required = set(schema.get("required", []))
        missing = required - set(node.args)
        if missing:
            raise PlanValidationError(f"{node.node_id} misses required args: {sorted(missing)}")
        if schema.get("additionalProperties") is False:
            extra = set(node.args) - set(properties)
            if extra:
                raise PlanValidationError(f"{node.node_id} has unsupported args: {sorted(extra)}")
        for arg_name, value in node.args.items():
            if isinstance(value, str):
                reference = _REFERENCE.fullmatch(value)
                if reference:
                    source_id, field = reference.groups()
                    if source_id not in node.depends_on:
                        raise PlanValidationError(f"Reference {value} lacks a declared dependency edge")
                    source = nodes_by_id.get(source_id)
                    if source is None or field not in self.registry.get_contract(source.skill).output_labels:
                        raise PlanValidationError(f"Unknown output reference: {value}")
                    continue
                if "{{" in value or "}}" in value:
                    raise PlanValidationError(f"Malformed argument reference: {value}")
            self._validate_literal(value, properties.get(arg_name, {}), arg_name)

    @staticmethod
    def _validate_literal(value: Any, schema: dict[str, Any], arg_name: str) -> None:
        expected = schema.get("type")
        expected_types = expected if isinstance(expected, list) else [expected] if expected else []
        type_checks = {
            "string": lambda item: isinstance(item, str),
            "number": lambda item: isinstance(item, (int, float)) and not isinstance(item, bool),
            "integer": lambda item: isinstance(item, int) and not isinstance(item, bool),
            "boolean": lambda item: isinstance(item, bool),
            "object": lambda item: isinstance(item, dict),
            "array": lambda item: isinstance(item, list),
            "null": lambda item: item is None,
        }
        if expected_types and not any(type_checks[kind](value) for kind in expected_types if kind in type_checks):
            raise PlanValidationError(f"Argument {arg_name} has an invalid type")
        if value is None:
            return
        if "enum" in schema and value not in schema["enum"]:
            raise PlanValidationError(f"Argument {arg_name} is outside its enum")
        if isinstance(value, str):
            if "maxLength" in schema and len(value) > int(schema["maxLength"]):
                raise PlanValidationError(f"Argument {arg_name} exceeds maxLength")
            if "pattern" in schema and not re.match(schema["pattern"], value):
                raise PlanValidationError(f"Argument {arg_name} does not match its pattern")
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if "minimum" in schema and value < schema["minimum"]:
                raise PlanValidationError(f"Argument {arg_name} is below minimum")
            if "maximum" in schema and value > schema["maximum"]:
                raise PlanValidationError(f"Argument {arg_name} exceeds maximum")