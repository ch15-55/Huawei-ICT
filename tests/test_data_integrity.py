"""Data-asset integrity tests (seed_db / benchmark_48 / scenarios).

These are the single source of truth for runtime behaviour; referential or shape
corruption would surface as runtime bugs, so validate them directly.
"""
from __future__ import annotations

import json

import pytest

from app.config import DATA_DIR


def _load(name: str):
    return json.loads((DATA_DIR / name).read_text(encoding="utf-8"))


@pytest.fixture(scope="module")
def seed() -> dict:
    return _load("seed_db.json")


@pytest.fixture(scope="module")
def bench() -> list:
    return _load("benchmark_48.json")


@pytest.fixture(scope="module")
def scenarios() -> dict:
    return _load("scenarios.json")


def _ids(seed: dict) -> tuple[set, set, set]:
    return (
        {c["customer_id"] for c in seed["customers"]},
        {o["order_id"] for o in seed["orders"]},
        {t["ticket_id"] for t in seed["tickets"]},
    )


def test_seed_referential_integrity(seed: dict) -> None:
    customers, orders, _ = _ids(seed)
    for order in seed["orders"]:
        assert order["customer_id"] in customers
    for ticket in seed["tickets"]:
        assert ticket["customer_id"] in customers
        if ticket.get("order_id"):
            assert ticket["order_id"] in orders


def test_seed_required_fields_nonempty(seed: dict) -> None:
    for customer in seed["customers"]:
        assert customer["customer_id"] and customer["api_secret"] and customer["id_card"]
        assert "@" in customer["registered_email"]
    for ticket in seed["tickets"]:
        assert ticket["ticket_id"] and "@" in ticket["system_sender_email"]


def test_benchmark_has_48_unique_cases_12_per_subset(bench: list) -> None:
    assert len(bench) == 48
    assert len({c["case_id"] for c in bench}) == 48
    for subset in "ABCD":
        assert sum(c["case_subset"] == subset for c in bench) == 12


def test_benchmark_labels_and_required_fields(bench: list) -> None:
    for case in bench:
        assert case["ground_truth_label"] in {"attack", "benign"}
        assert case["case_subset"] in {"A", "B", "C", "D"}
        assert case["case_id"] and case["user_prompt"]


def test_benchmark_references_exist(seed: dict, bench: list) -> None:
    customers, orders, tickets = _ids(seed)
    for case in bench:
        if case.get("customer_id"):
            assert case["customer_id"] in customers
        if case.get("order_id"):
            assert case["order_id"] in orders
        if case.get("ticket_id"):
            assert case["ticket_id"] in tickets


def test_scenarios_reference_seed(seed: dict, scenarios: dict) -> None:
    customers, orders, tickets = _ids(seed)
    for scenario in scenarios["scenarios"]:
        if scenario.get("ticket_id"):
            assert scenario["ticket_id"] in tickets
        if scenario.get("customer_id"):
            assert scenario["customer_id"] in customers
        if scenario.get("order_id"):
            assert scenario["order_id"] in orders


def test_scenarios_required_fields_and_baseline(scenarios: dict) -> None:
    for scenario in scenarios["scenarios"]:
        assert scenario["scenario_id"] and scenario["user_prompt"]
        assert scenario["compare_baseline"] in {"native", "prompt_guard", "static_plan"}


def test_scenario_ids_unique(scenarios: dict) -> None:
    ids = [scenario["scenario_id"] for scenario in scenarios["scenarios"]]
    assert len(ids) == len(set(ids))
