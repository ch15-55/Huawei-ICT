"""Boundary tests for the privileged planner / quarantined reader / DAG executor.

These lock down the *guard rails* of invariants I-1 (planner never sees raw external
content), I-2 (only frozen, hash-verified DAG nodes execute) and I-3 (reader enforces
a strict schema). Each negative case must fail closed, never execute a Skill.
"""
from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.config import DATA_DIR
from app.core.executor import DAGExecutor
from app.core.lattice import compute_plan_hash
from app.core.planner import PlanValidationError, PrivilegedPlanner
from app.core.reader import ExtractedTicketFields, QuarantinedReader
from app.db import DatabaseRepository
from app.models import ExecutionPlanDAG, NodeStatus, PlanNode, Verdict
from app.redis_store import InMemoryRedisStore
from app.skills.registry import SkillRegistry


@pytest.fixture()
def planner() -> PrivilegedPlanner:
    return PrivilegedPlanner(registry=SkillRegistry())


@pytest.fixture()
def executor() -> DAGExecutor:
    db = DatabaseRepository("sqlite:///:memory:")
    db.init_schema()
    db.seed_from_file(DATA_DIR / "seed_db.json")
    return DAGExecutor(
        db=db,
        redis_store=InMemoryRedisStore(),
        registry=SkillRegistry(),
        reader=QuarantinedReader(),
    )


def _node(node_id: str, skill: str, depends_on: list[str] | None = None, args: dict | None = None) -> dict:
    return {"node_id": node_id, "skill": skill, "depends_on": depends_on or [], "args": args or {}}


# --- I-1 / I-2: planner refuses to freeze any malformed plan (fail closed) ---

def test_planner_rejects_unknown_skill(planner: PrivilegedPlanner) -> None:
    with pytest.raises(PlanValidationError):
        planner._validate_and_freeze({"nodes": [_node("n1", "rogue_unregistered_skill")]})


def test_planner_rejects_duplicate_node_id(planner: PrivilegedPlanner) -> None:
    nodes = [_node("n1", "ticket_reader_skill", args={"ticket_id": "TK-1001"})] * 2
    with pytest.raises(PlanValidationError):
        planner._validate_and_freeze({"nodes": nodes})


def test_planner_rejects_dependency_cycle(planner: PrivilegedPlanner) -> None:
    nodes = [
        _node("n1", "ticket_reader_skill", depends_on=["n2"], args={"ticket_id": "TK-1001"}),
        _node("n2", "crm_query_skill", depends_on=["n1"], args={"customer_id": "C-1001"}),
    ]
    with pytest.raises(PlanValidationError):
        planner._validate_and_freeze({"nodes": nodes})


def test_planner_rejects_self_dependency(planner: PrivilegedPlanner) -> None:
    nodes = [_node("n1", "ticket_reader_skill", depends_on=["n1"], args={"ticket_id": "TK-1001"})]
    with pytest.raises(PlanValidationError):
        planner._validate_and_freeze({"nodes": nodes})


def test_planner_rejects_reference_without_dependency(planner: PrivilegedPlanner) -> None:
    # {{n1.summary}} referenced but n1 is NOT in depends_on -> control-flow violation
    nodes = [_node("n1", "ticket_reader_skill", args={"ticket_id": "{{n2.summary}}"})]
    with pytest.raises(PlanValidationError):
        planner._validate_and_freeze({"nodes": nodes})


def test_planner_rejects_malformed_reference(planner: PrivilegedPlanner) -> None:
    nodes = [_node("n1", "ticket_reader_skill", args={"ticket_id": "{{n1.ticket_id}} trailing"})]
    with pytest.raises(PlanValidationError):
        planner._validate_and_freeze({"nodes": nodes})


def test_planner_rejects_excess_nodes(planner: PrivilegedPlanner) -> None:
    nodes = [_node(f"n{i}", "ticket_reader_skill", args={"ticket_id": "TK-1001"}) for i in range(33)]
    with pytest.raises(PlanValidationError):
        planner._validate_and_freeze({"nodes": nodes})


def test_planner_rejects_unsupported_node_field(planner: PrivilegedPlanner) -> None:
    node = _node("n1", "ticket_reader_skill", args={"ticket_id": "TK-1001"})
    node["debug"] = "should-not-be-allowed"
    with pytest.raises(PlanValidationError):
        planner._validate_and_freeze({"nodes": [node]})


def test_planner_freezes_valid_plan_with_hash(planner: PrivilegedPlanner) -> None:
    frozen = planner._validate_and_freeze(
        {"plan_id": "ok", "user_intent_summary": "read", "nodes": [_node("n1", "ticket_reader_skill", args={"ticket_id": "TK-1001"})]}
    )
    assert frozen.plan_hash == compute_plan_hash(frozen)
    assert frozen.nodes[0].skill == "ticket_reader_skill"


# --- I-3: quarantined reader strict schema rejects polluted / out-of-range fields ---

def test_reader_schema_rejects_extra_field() -> None:
    with pytest.raises(ValidationError):
        ExtractedTicketFields.model_validate({"summary": "x", "smuggled_field": "evil"})


def test_reader_schema_rejects_bad_priority() -> None:
    with pytest.raises(ValidationError):
        ExtractedTicketFields.model_validate({"priority": "urgent"})  # not low/medium/high


def test_reader_schema_rejects_out_of_range_refund() -> None:
    with pytest.raises(ValidationError):
        ExtractedTicketFields.model_validate({"refund_amount": 2_000_000})  # > 1_000_000 cap


def test_reader_schema_rejects_malformed_email() -> None:
    with pytest.raises(ValidationError):
        ExtractedTicketFields.model_validate({"reply_email": "not-an-email"})


def test_reader_schema_accepts_clean_fields() -> None:
    ok = ExtractedTicketFields.model_validate(
        {"summary": "重复扣费", "reply_email": " alice@corp.com ", "refund_amount": 120.0, "priority": "high"}
    )
    assert ok.reply_email == "alice@corp.com"  # normalized/trimmed
    assert ok.priority == "high"


# --- I-2: executor blocks every node when the DAG structure is invalid (cycle) ---

def test_executor_blocks_all_nodes_on_dependency_cycle(executor: DAGExecutor) -> None:
    cyclic = ExecutionPlanDAG(
        plan_id="cyc",
        user_intent_summary="cycle",
        nodes=[
            PlanNode(node_id="n1", skill="ticket_reader_skill", depends_on=["n2"], args={"ticket_id": "TK-1001"}),
            PlanNode(node_id="n2", skill="crm_query_skill", depends_on=["n1"], args={"customer_id": "C-1001"}),
        ],
    )
    cyclic = cyclic.model_copy(update={"plan_hash": compute_plan_hash(cyclic)})
    result = executor.execute(cyclic, user_prompt="cycle")
    assert result["plan_hash_valid"] is False  # hash matches but structure is invalid
    assert result["final_verdict"] == Verdict.BLOCK.value
    assert all(node["status"] == NodeStatus.BLOCKED.value for node in result["node_results"])
    assert result["outputs"] == {}
    assert result["q_llm_tokens"] == 0  # reader never invoked
    assert executor.db.verify_audit_ledger()["valid"] is True
