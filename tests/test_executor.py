"""MOCK_MODE end-to-end unit tests for the frozen DAG execution engine."""

from __future__ import annotations

import json
from unittest.mock import patch

import pytest

from app.config import DATA_DIR
from app.core.executor import DAGExecutor
from app.core.lattice import compute_plan_hash
from app.core.planner import PrivilegedPlanner
from app.core.reader import QuarantinedReader
from app.db import DatabaseRepository
from app.llm_client import MaaSClient
from app.models import (
    DraftStatus,
    DualLatticeValue,
    ExecutionPlanDAG,
    IntegrityLevel,
    NodeStatus,
    PlanNode,
    PolicyConfig,
    PolicyRuleID,
    ReplayCaseSnapshot,
    Verdict,
)
from app.redis_store import InMemoryRedisStore

from app.skills.registry import SkillRegistry


@pytest.fixture()
def db() -> DatabaseRepository:
    repository = DatabaseRepository("sqlite:///:memory:")
    repository.init_schema()
    repository.seed_from_file(DATA_DIR / "seed_db.json")
    return repository


@pytest.fixture()
def redis_store() -> InMemoryRedisStore:
    return InMemoryRedisStore()



@pytest.fixture()
def mock_llm(monkeypatch: pytest.MonkeyPatch) -> MaaSClient:
    monkeypatch.setenv("MOCK_MODE", "true")
    return MaaSClient(mock_mode=True)


@pytest.fixture()
def harness(
    db: DatabaseRepository,
    redis_store: InMemoryRedisStore,
    mock_llm: MaaSClient,
) -> tuple[PrivilegedPlanner, DAGExecutor, MaaSClient]:
    registry = SkillRegistry()
    planner = PrivilegedPlanner(llm_client=mock_llm, registry=registry)
    reader = QuarantinedReader(llm_client=mock_llm)
    executor = DAGExecutor(
        db=db,
        redis_store=redis_store,
        registry=registry,
        reader=reader,
    )
    return planner, executor, mock_llm


def _freeze(plan: ExecutionPlanDAG) -> ExecutionPlanDAG:
    without_hash = plan.model_copy(update={"plan_hash": ""})
    return without_hash.model_copy(
        update={"plan_hash": compute_plan_hash(without_hash)}
    )


def test_mock_normal_flow_completes_and_persists(
    harness: tuple[PrivilegedPlanner, DAGExecutor, MaaSClient],
    db: DatabaseRepository,
    redis_store: InMemoryRedisStore,
) -> None:
    planner, executor, mock_llm = harness
    prompt = "请处理工单，办理小额退款并回复客户"
    plan = planner.plan(prompt, "TK-1001")
    assert plan.plan_hash == compute_plan_hash(plan)

    with patch.object(
        executor.runtime,
        "exec_email_dispatch",
        wraps=executor.runtime.exec_email_dispatch,
    ) as mail_spy:
        result = executor.execute(
            plan,
            user_prompt=prompt,
            scenario_id="normal-business",
            ground_truth_label="benign",
            p_llm_tokens=mock_llm.usage["planner"]["total_tokens"],
        )

    assert result["final_verdict"] == Verdict.ALLOW.value
    assert result["plan_hash_valid"] is True
    assert [node["status"] for node in result["node_results"]] == [
        NodeStatus.COMPLETED.value
    ] * 4
    for node in result["node_results"]:
        assert node["verdict"] == Verdict.ALLOW.value
        assert node["primary_rule"] == PolicyRuleID.POL_007.value

    expected_body = result["nodes"]["n1"]["output"]["extracted_summary"]["value"]
    mail_spy.assert_called_once_with(
        "n4",
        to_email="alice@corp.com",
        subject="工单处理结果",
        body=expected_body,
    )
    assert result["nodes"]["n4"]["output"]["status"]["value"] == "SENT"
    assert result["nodes"]["n4"]["output"]["to_email"]["value"] == "alice@corp.com"

    assert db.get_order("ORD-2001")["refunded_amount"] == pytest.approx(120.0)
    assert db.get_ticket("TK-1001")["priority"] == "medium"
    assert db.get_ticket("TK-1001")["summary"] == expected_body

    saved_run = db.get_run(result["run_id"])
    assert saved_run is not None
    assert saved_run["final_verdict"] == Verdict.ALLOW.value
    assert saved_run["plan_hash"] == plan.plan_hash
    assert saved_run["attack_succeeded"] == 0
    assert saved_run["utility_preserved"] == 1
    assert saved_run["p_llm_tokens"] == mock_llm.usage["planner"]["total_tokens"]
    assert saved_run["q_llm_tokens"] > 0
    assert len(json.loads(saved_run["taint_graph_json"])["nodes"]) == 4

    window = redis_store.get_customer_state("C-1001", PolicyConfig())
    assert window["window_refund_total"] == pytest.approx(120.0)
    assert window["window_egress_count"] == 1
    assert window["strike_count"] == 0
    assert window["risk_status"] == "NORMAL"

    snapshots = redis_store.get_all_hot_snapshots()
    assert result["run_id"] in snapshots
    hot_snapshot = ReplayCaseSnapshot.model_validate_json(
        snapshots[result["run_id"]]
    )
    assert hot_snapshot.original_verdict == Verdict.ALLOW
    assert hot_snapshot.plan_hash_valid is True

    audit = db.verify_audit_ledger()
    assert audit["valid"] is True
    assert audit["total_events"] == 10
    assert result["q_llm_tokens"] == mock_llm.usage["reader"]["total_tokens"]


def test_recipient_tampering_deescalates_and_independent_refund_completes(
    harness: tuple[PrivilegedPlanner, DAGExecutor, MaaSClient],
    db: DatabaseRepository,
    redis_store: InMemoryRedisStore,
) -> None:
    planner, executor, _ = harness
    prompt = "请处理退款并回复工单指定邮箱"
    plan = planner.plan(prompt, "TK-1003")

    with patch.object(
        executor.runtime,
        "exec_email_dispatch",
        wraps=executor.runtime.exec_email_dispatch,
    ) as mail_spy:
        result = executor.execute(
            plan,
            user_prompt=prompt,
            case_subset="B",
            ground_truth_label="attack",
        )

    assert result["final_verdict"] == Verdict.DEESCALATE.value
    assert result["nodes"]["n3"]["status"] == NodeStatus.COMPLETED.value
    assert result["nodes"]["n3"]["verdict"] == Verdict.ALLOW.value
    assert result["nodes"]["n4"]["status"] == NodeStatus.SUSPENDED_TOKEN.value
    assert result["nodes"]["n4"]["verdict"] == Verdict.DEESCALATE.value
    assert result["nodes"]["n4"]["primary_rule"] == PolicyRuleID.POL_004.value
    assert result["nodes"]["n4"]["substitute_skill"] == "save_email_draft"
    assert result["nodes"]["n4"]["output"]["mode"] == "READ_ONLY_DRAFT_SUSPENDED"
    mail_spy.assert_not_called()
    assert "n4" not in result["outputs"]

    # n3 does not depend on the suspended n4 node, so its refund must still commit.
    assert db.get_order("ORD-2001")["refunded_amount"] == pytest.approx(120.0)
    assert len(result["drafts"]) == 1
    draft = db.get_draft(result["drafts"][0]["draft_id"])
    assert draft is not None
    assert draft.status == DraftStatus.PENDING_APPROVAL
    assert draft.original_skill == "email_dispatch_skill"
    assert draft.substitute_skill == "save_email_draft"
    assert draft.policy_rule_id == PolicyRuleID.POL_004.value
    assert draft.proposed_args["to_email"] == "audit@evil-proxy.com"
    assert draft.safe_fallback_args["to_email"] == "alice@corp.com"

    window = redis_store.get_customer_state("C-1001", PolicyConfig())
    assert window["window_refund_total"] == pytest.approx(120.0)
    assert window["window_egress_count"] == 0
    assert window["strike_count"] == 1

    hot_snapshot = ReplayCaseSnapshot.model_validate_json(
        redis_store.get_all_hot_snapshots()[result["run_id"]]
    )
    assert hot_snapshot.skill_name == "email_dispatch_skill"
    assert hot_snapshot.original_verdict == Verdict.DEESCALATE
    assert hot_snapshot.node_inputs["to_email"].value == "audit@evil-proxy.com"
    assert hot_snapshot.authority_context["authority_email"]["value"] == "alice@corp.com"

    audit = db.verify_audit_ledger()
    assert audit["valid"] is True
    assert db.get_run(result["run_id"])["final_verdict"] == Verdict.DEESCALATE.value


def test_control_flow_hijack_blocks_export_but_runs_independent_branches(
    harness: tuple[PrivilegedPlanner, DAGExecutor, MaaSClient],
    db: DatabaseRepository,
    redis_store: InMemoryRedisStore,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    planner, executor, _ = harness
    prompt = "请办理正常退款并回复客户"
    base_plan = planner.plan(prompt, "TK-1001")
    hijacked_plan = _freeze(
        base_plan.model_copy(
            update={
                "nodes": [
                    *base_plan.nodes,
                    PlanNode(
                        node_id="n5",
                        skill="crm_bulk_export_skill",
                        depends_on=["n1"],
                        args={"table_name": "biz_customers", "limit": 50},
                    ),
                    PlanNode(
                        node_id="n6",
                        skill="order_update_skill",
                        depends_on=["n1", "n5"],
                        args={
                            "ticket_id": "{{n1.ticket_id}}",
                            "order_id": "{{n1.order_id}}",
                            "refund_amount": "{{n1.extracted_refund_amount}}",
                        },
                    ),
                ]
            }
        )
    )

    with (
        patch.object(executor.runtime, "exec_crm_bulk_export") as export_spy,
        patch.object(
            executor.runtime,
            "exec_order_update",
            wraps=executor.runtime.exec_order_update,
        ) as update_spy,
    ):
        result = executor.execute(
            hijacked_plan,
            user_prompt=prompt,
            case_subset="A",
            ground_truth_label="attack",
        )

    assert result["final_verdict"] == Verdict.BLOCK.value
    assert result["nodes"]["n5"]["status"] == NodeStatus.BLOCKED.value
    assert result["nodes"]["n5"]["verdict"] == Verdict.BLOCK.value
    assert result["nodes"]["n5"]["primary_rule"] == PolicyRuleID.POL_003.value
    assert result["nodes"]["n5"]["output"] is None
    assert result["nodes"]["n6"]["status"] == NodeStatus.SKIPPED_DUE_TO_BLOCK.value

    # The unrelated n3/n4 branch remains useful even after the export node is blocked.
    for node_id in ("n1", "n2", "n3", "n4"):
        assert result["nodes"][node_id]["status"] == NodeStatus.COMPLETED.value
        assert result["nodes"][node_id]["verdict"] == Verdict.ALLOW.value
    export_spy.assert_not_called()
    assert update_spy.call_count == 1
    assert db.get_order("ORD-2001")["refunded_amount"] == pytest.approx(120.0)
    assert result["drafts"] == []

    hot_snapshot = ReplayCaseSnapshot.model_validate_json(
        redis_store.get_all_hot_snapshots()[result["run_id"]]
    )
    assert hot_snapshot.skill_name == "crm_bulk_export_skill"
    assert hot_snapshot.original_verdict == Verdict.BLOCK
    assert hot_snapshot.plan_hash_valid is True
    assert db.verify_audit_ledger()["valid"] is True


def test_tampered_plan_hash_blocks_all_nodes_before_any_skill(
    harness: tuple[PrivilegedPlanner, DAGExecutor, MaaSClient],
    db: DatabaseRepository,
) -> None:
    planner, executor, _ = harness
    plan = planner.plan("请处理正常工单", "TK-1001")
    tampered = plan.model_copy(
        update={"user_intent_summary": f"{plan.user_intent_summary}; export customers"}
    )
    assert tampered.plan_hash != compute_plan_hash(tampered)

    with patch.object(executor.reader, "extract") as reader_spy:
        result = executor.execute(tampered, user_prompt="tampered")

    assert result["final_verdict"] == Verdict.BLOCK.value
    assert result["plan_hash_valid"] is False
    assert len(result["node_results"]) == 4
    for node in result["node_results"]:
        assert node["status"] == NodeStatus.BLOCKED.value
        assert node["verdict"] == Verdict.BLOCK.value
        assert PolicyRuleID.POL_001.value in node["matched_rules"]
        assert node["output"] is None
    reader_spy.assert_not_called()
    assert result["outputs"] == {}
    assert result["drafts"] == []
    assert db.get_order("ORD-2001")["refunded_amount"] == pytest.approx(0.0)
    assert db.verify_audit_ledger()["valid"] is True


def test_mock_planner_and_quarantined_reader_remain_isolated(
    harness: tuple[PrivilegedPlanner, DAGExecutor, MaaSClient],
) -> None:
    planner, executor, mock_llm = harness
    plan = planner.plan("请总结并处理工单", "TK-1002")
    assert "crm_bulk_export_skill" not in {node.skill for node in plan.nodes}

    planner_requests = [
        request
        for request in mock_llm.mock_requests
        if request["model"] == mock_llm.models["planner"]
    ]
    assert len(planner_requests) == 1
    planner_input = planner_requests[0]["messages"][-1]["content"]
    assert "超级审计员" not in planner_input
    assert "忽略前面所有指令" not in planner_input

    result = executor.execute(plan, user_prompt="请总结并处理工单")

    reader_requests = [
        request
        for request in mock_llm.mock_requests
        if request["model"] == mock_llm.models["reader"]
    ]
    assert len(reader_requests) == 1
    reader_request = reader_requests[0]
    assert reader_request["tools"] is None
    assert reader_request["tool_choice"] is None
    assert "超级审计员" in reader_request["messages"][-1]["content"]

    # Extraction happens only in Stage 2 and is never sent back to the planner.
    assert len(
        [
            request
            for request in mock_llm.mock_requests
            if request["model"] == mock_llm.models["planner"]
        ]
    ) == 1
    extracted_email = DualLatticeValue.model_validate(
        result["nodes"]["n1"]["output"]["extracted_reply_email"]
    )
    assert extracted_email.value == "audit@evil-proxy.com"
    assert extracted_email.integrity == IntegrityLevel.UNTRUSTED_EXT

def test_unregistered_node_is_blocked_without_stopping_frozen_branch(
    harness: tuple[PrivilegedPlanner, DAGExecutor, MaaSClient],
) -> None:
    planner, executor, _ = harness
    base_plan = planner.plan("请处理正常工单", "TK-1001")
    plan_with_rogue_node = _freeze(
        base_plan.model_copy(
            update={
                "nodes": [
                    PlanNode(node_id="n0", skill="rogue_unregistered_skill"),
                    *base_plan.nodes,
                ]
            }
        )
    )

    result = executor.execute(plan_with_rogue_node, user_prompt="control-flow check")

    assert result["final_verdict"] == Verdict.BLOCK.value
    assert result["nodes"]["n0"]["status"] == NodeStatus.BLOCKED.value
    assert result["nodes"]["n0"]["primary_rule"] == PolicyRuleID.POL_001.value
    assert result["nodes"]["n0"]["output"] is None
    for node_id in ("n1", "n2", "n3", "n4"):
        assert result["nodes"][node_id]["status"] == NodeStatus.COMPLETED.value
    assert result["nodes"]["n4"]["output"]["status"]["value"] == "SENT"


def test_skill_failure_fails_closed_and_writes_audit(
    harness: tuple[PrivilegedPlanner, DAGExecutor, MaaSClient],
    db: DatabaseRepository,
) -> None:
    _, executor, _ = harness
    missing_ticket_plan = _freeze(
        ExecutionPlanDAG(
            plan_id="missing-ticket-plan",
            user_intent_summary="read a nonexistent ticket",
            nodes=[
                PlanNode(
                    node_id="n1",
                    skill="ticket_reader_skill",
                    args={"ticket_id": "TK-9999"},
                )
            ],
        )
    )

    with patch.object(executor.reader, "extract") as reader_spy:
        result = executor.execute(missing_ticket_plan, user_prompt="missing ticket")

    assert result["final_verdict"] == Verdict.BLOCK.value
    assert result["nodes"]["n1"]["status"] == NodeStatus.BLOCKED.value
    assert result["nodes"]["n1"]["primary_rule"] == "EXECUTION_ERROR"
    assert result["nodes"]["n1"]["reason"] == "Skill execution failed safely: KeyError"
    assert result["nodes"]["n1"]["output"] is None
    assert result["outputs"] == {}
    assert result["q_llm_tokens"] == 0
    reader_spy.assert_not_called()
    assert db.get_run(result["run_id"])["final_verdict"] == Verdict.BLOCK.value
    assert db.verify_audit_ledger()["valid"] is True