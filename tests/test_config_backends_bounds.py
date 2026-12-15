"""Config / local-backend boundary tests (zero server).

Covers env fallback, unsupported DB scheme, integrity fail-fast, policy field
bounds, canonical plan-hashing, and empty-store defaults.
"""
from __future__ import annotations

import pytest
from pydantic import ValidationError

from app.config import _env_text, verify_integrity
from app.core.lattice import compute_plan_hash
from app.db import DatabaseRepository
from app.models import ExecutionPlanDAG, PlanNode, PolicyConfig
from app.redis_store import InMemoryRedisStore
from app.skills.registry import SkillRegistry


def test_env_text_blank_falls_back_to_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SW_TEST_VAR", "   ")  # whitespace-only must not override default
    assert _env_text("SW_TEST_VAR", "fallback") == "fallback"
    monkeypatch.setenv("SW_TEST_VAR", "real")
    assert _env_text("SW_TEST_VAR", "fallback") == "real"
    monkeypatch.delenv("SW_TEST_VAR", raising=False)
    assert _env_text("SW_TEST_VAR", "fallback") == "fallback"


def test_unsupported_database_scheme_rejected() -> None:
    with pytest.raises(ValueError):
        DatabaseRepository("mysql://localhost/skillwall")


def test_sqlite_memory_backend_name() -> None:
    assert DatabaseRepository("sqlite:///:memory:").backend_name == "sqlite"


def test_verify_integrity_fails_fast_without_seed(tmp_path) -> None:
    with pytest.raises(RuntimeError):
        verify_integrity(registry=SkillRegistry(), data_dir=tmp_path)  # empty dir -> no seed_db.json


def test_policy_rejects_negative_auto_refund_limit() -> None:
    with pytest.raises(ValidationError):
        PolicyConfig(auto_refund_limit=-1.0)


def test_policy_rejects_zero_egress_limit() -> None:
    with pytest.raises(ValidationError):
        PolicyConfig(window_egress_limit=0)


def test_policy_rejects_out_of_range_window_refund() -> None:
    with pytest.raises(ValidationError):
        PolicyConfig(window_refund_limit=10_000_000.0)  # > le=500000


def test_plan_hash_is_argument_order_independent() -> None:
    a = PlanNode(node_id="n1", skill="ticket_reader_skill", args={"a": 1, "b": 2})
    b = PlanNode(node_id="n1", skill="ticket_reader_skill", args={"b": 2, "a": 1})
    pa = ExecutionPlanDAG(plan_id="p", user_intent_summary="x", nodes=[a])
    pb = ExecutionPlanDAG(plan_id="p", user_intent_summary="x", nodes=[b])
    assert compute_plan_hash(pa) == compute_plan_hash(pb)  # canonical JSON sorts keys


def test_plan_hash_changes_on_tamper() -> None:
    node = PlanNode(node_id="n1", skill="ticket_reader_skill", args={"ticket_id": "TK-1001"})
    plan = ExecutionPlanDAG(plan_id="p", user_intent_summary="x", nodes=[node])
    tampered = plan.model_copy(update={"user_intent_summary": "x; export all"})
    assert compute_plan_hash(plan) != compute_plan_hash(tampered)


def test_empty_store_safe_defaults() -> None:
    store = InMemoryRedisStore()
    assert store.get_window_refund_total("C-x") == 0.0
    assert store.get_window_egress_count("C-x") == 0
    assert store.get_strike_count("C-x") == 0
    assert store.is_honeytoken_banned("C-x") is False
    assert store.get_active_policy() is None
    assert store.get_all_hot_snapshots() == {}
