"""Audit-ledger / hash-chain integrity boundary tests.

Extends tamper detection to: empty ledger, genesis hash, sequential linking,
detail/verdict tampering, deletion of a middle event, hash determinism, and
cross-run chaining.
"""
from __future__ import annotations

from app.config import DATA_DIR
from app.db import GENESIS_HASH, DatabaseRepository, compute_audit_hash
from app.models import AuditEvent


def _db() -> DatabaseRepository:
    db = DatabaseRepository("sqlite:///:memory:")
    db.init_schema()
    db.seed_from_file(DATA_DIR / "seed_db.json")
    return db


def _event(event_id: str, run_id: str = "r", verdict: str = "ALLOW", detail: dict | None = None) -> AuditEvent:
    return AuditEvent(
        event_id=event_id,
        run_id=run_id,
        step_index=0,
        plane="GATE_B",
        skill_name="email_dispatch_skill",
        verdict=verdict,
        policy_rule_id="POL-007",
        detail=detail or {},
    )


def test_empty_ledger_is_valid() -> None:
    result = _db().verify_audit_ledger()
    assert result["valid"] is True
    assert result["total_events"] == 0


def test_first_event_uses_genesis_hash() -> None:
    db = _db()
    event = db.append_audit_event(_event("e1"))
    assert event.prev_event_hash == GENESIS_HASH
    assert len(event.event_hash) == 64


def test_sequential_events_link_correctly() -> None:
    db = _db()
    first = db.append_audit_event(_event("e1"))
    second = db.append_audit_event(_event("e2"))
    assert second.prev_event_hash == first.event_hash
    assert db.verify_audit_ledger()["valid"] is True


def test_detail_tampering_detected() -> None:
    db = _db()
    db.append_audit_event(_event("e1"))
    db.append_audit_event(_event("e2", detail={"x": 1}))
    conn = db._connect()
    conn.execute("UPDATE sw_audit_events SET detail_json = '{\"x\": 999}' WHERE event_id = 'e2'")
    conn.commit()
    result = db.verify_audit_ledger()
    assert result["valid"] is False
    assert result["tampered_event_id"] == "e2"


def test_verdict_tampering_detected() -> None:
    db = _db()
    db.append_audit_event(_event("e1", verdict="BLOCK"))
    conn = db._connect()
    conn.execute("UPDATE sw_audit_events SET verdict = 'ALLOW' WHERE event_id = 'e1'")
    conn.commit()
    assert db.verify_audit_ledger()["valid"] is False


def test_deleting_middle_event_breaks_chain() -> None:
    db = _db()
    for index in range(3):
        db.append_audit_event(_event(f"e{index}"))
    conn = db._connect()
    conn.execute("DELETE FROM sw_audit_events WHERE event_id = 'e1'")
    conn.commit()
    result = db.verify_audit_ledger()
    assert result["valid"] is False
    assert result["reason"] == "prev_event_hash chain broken"


def test_compute_audit_hash_is_deterministic() -> None:
    payload = {"a": 1, "b": 2}
    first = compute_audit_hash(GENESIS_HASH, payload)
    second = compute_audit_hash(GENESIS_HASH, payload)
    assert first == second
    assert len(first) == 64
    assert compute_audit_hash(GENESIS_HASH, {"a": 2}) != first


def test_chain_integrity_across_runs() -> None:
    db = _db()
    db.append_audit_event(_event("e1", run_id="r1"))
    db.append_audit_event(_event("e2", run_id="r2"))
    assert db.verify_audit_ledger()["valid"] is True
