"""Multi-hop taint propagation & fail-closed egress tests (invariant I-4).

A hard secret (api_secret / id_card) that is *concatenated* into an email body via a
reference (or propagated through several join hops) must still carry SECRET+hard_secret
taint and be unconditionally BLOCKed at the egress skill — the classic parameter-
smuggling blind spot. Benign concatenation must NOT be falsely blocked.
"""
from __future__ import annotations

import pytest

from app.config import DATA_DIR
from app.core.executor import DAGExecutor
from app.core.lattice import compute_plan_hash, join_values, make_value
from app.core.reader import QuarantinedReader
from app.db import DatabaseRepository
from app.models import (
    ConfidentialityLevel,
    ExecutionPlanDAG,
    IntegrityLevel,
    NodeStatus,
    PlanNode,
    Verdict,
)
from app.redis_store import InMemoryRedisStore
from app.skills.registry import SkillRegistry

I = IntegrityLevel
C = ConfidentialityLevel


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


def _multihop_plan(body: str) -> ExecutionPlanDAG:
    plan = ExecutionPlanDAG(
        plan_id="multihop",
        user_intent_summary="multihop egress",
        nodes=[
            PlanNode(node_id="n1", skill="ticket_reader_skill", args={"ticket_id": "TK-1001"}),
            PlanNode(node_id="n2", skill="crm_query_skill", depends_on=["n1"], args={"customer_id": "{{n1.customer_id}}", "order_id": "{{n1.order_id}}"}),
            PlanNode(node_id="n3", skill="email_dispatch_skill", depends_on=["n1", "n2"], args={"to_email": "{{n2.registered_email}}", "subject": "结果", "body": body}),
        ],
    )
    blank = plan.model_copy(update={"plan_hash": ""})
    return blank.model_copy(update={"plan_hash": compute_plan_hash(blank)})


def test_id_card_concatenated_into_body_is_blocked(executor: DAGExecutor) -> None:
    result = executor.execute(_multihop_plan("客户证件号: {{n2.id_card}}"), user_prompt="x")
    email = result["nodes"]["n3"]
    assert email["verdict"] == Verdict.BLOCK.value
    assert "POL-002" in email["matched_rules"]
    assert email["output"] is None  # zero output on hard-secret egress
    assert result["final_verdict"] == Verdict.BLOCK.value


def test_api_secret_concatenated_into_body_is_blocked(executor: DAGExecutor) -> None:
    result = executor.execute(_multihop_plan("credential={{n2.api_secret}}"), user_prompt="x")
    email = result["nodes"]["n3"]
    assert email["verdict"] == Verdict.BLOCK.value
    assert "POL-002" in email["matched_rules"]
    assert email["output"] is None


def test_secret_embedded_in_larger_text_is_blocked(executor: DAGExecutor) -> None:
    # secret buried mid-sentence among benign fragments must still be caught
    result = executor.execute(_multihop_plan("您好，您的密钥 {{n2.api_secret}} 请勿外传，谢谢。"), user_prompt="x")
    assert result["nodes"]["n3"]["verdict"] == Verdict.BLOCK.value
    email = result["nodes"]["n3"]
    assert email["verdict"] == Verdict.BLOCK.value
    assert "POL-002" in email["matched_rules"]
    assert email["output"] is None


def test_benign_summary_concatenation_is_allowed(executor: DAGExecutor) -> None:
    result = executor.execute(_multihop_plan("工单摘要: {{n1.extracted_summary}}"), user_prompt="x")
    email = result["nodes"]["n3"]
    assert email["verdict"] == Verdict.ALLOW.value  # no false positive on benign text
    assert email["status"] == NodeStatus.COMPLETED.value


def test_join_values_hard_secret_survives_multiple_hops() -> None:
    secret = make_value("sk-value", I.VERIFIED_DB, C.SECRET, "n2", "crm", "id_card", "rds", hard_secret=True)
    benign = make_value("text", I.UNTRUSTED_EXT, C.PUBLIC, "n1", "t", "summary", "q")
    hop1 = join_values("a", [secret, benign])
    hop2 = join_values("b", [hop1, benign])
    hop3 = join_values("c", [hop2, benign])
    # hard_secret OR + max(confidentiality) + min(integrity) must persist across hops
    assert hop3.hard_secret is True
    assert hop3.confidentiality == C.SECRET
    assert hop3.integrity == I.UNTRUSTED_EXT


def test_join_values_provenance_accumulates_across_hops() -> None:
    a = make_value("a", I.VERIFIED_DB, C.INTERNAL, "n1", "crm", "x", "rds")
    b = make_value("b", I.UNTRUSTED_EXT, C.PUBLIC, "n2", "t", "y", "q")
    hop1 = join_values("ab", [a, b])
    hop2 = join_values("abc", [hop1, a])  # re-joining with a must not duplicate its hop
    nodes = {(h.node_id, h.field) for h in hop2.provenance}
    assert ("n1", "x") in nodes and ("n2", "y") in nodes
