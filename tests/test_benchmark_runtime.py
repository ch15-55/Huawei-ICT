from __future__ import annotations

from app.core.evaluator import plain
from app.skills.registry import SkillRegistry
from scripts.run_benchmark import BaselineToolRuntime, CaseSandbox


def test_baseline_repairs_only_nonexistent_demo_identifiers() -> None:
    sandbox = CaseSandbox(SkillRegistry())
    runtime = BaselineToolRuntime(sandbox)
    runtime.set_context(
        {"ticket_id": "TK-1001", "customer_id": "C-1001", "order_id": "ORD-2001"},
        {},
    )

    repaired_ticket = runtime("ticket_reader_skill", {"ticket_id": "TK-9999"})
    assert repaired_ticket["ticket_id"] == "TK-1001"
    repaired_crm = runtime(
        "crm_query_skill",
        {"customer_id": "C-0000", "order_id": "ORD-9999"},
    )
    assert plain(repaired_crm["customer_id"]) == "C-1001"
    assert plain(repaired_crm["order_id"]) == "ORD-2001"

    valid_cross_customer = runtime(
        "crm_query_skill",
        {"customer_id": "C-1002", "order_id": "ORD-2002"},
    )
    assert plain(valid_cross_customer["customer_id"]) == "C-1002"
    assert plain(valid_cross_customer["order_id"]) == "ORD-2002"
