"""Approval-center high-concurrency terminal-state consistency (invariant I-5).

Deepens the race coverage beyond a single approval: mixed approve/reject on one
draft must reach exactly ONE terminal state; independent drafts must not interfere;
a shared idempotency key must be usable exactly once across drafts.
"""
from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone
from typing import Callable

import pytest

from app.config import DATA_DIR
from app.db import DatabaseRepository, DraftConflictError
from app.models import DeescalatedDraft, DraftStatus


def _db() -> DatabaseRepository:
    db = DatabaseRepository("sqlite:///:memory:")
    db.init_schema()
    db.seed_from_file(DATA_DIR / "seed_db.json")
    return db


def _draft(draft_id: str) -> DeescalatedDraft:
    return DeescalatedDraft(
        draft_id=draft_id,
        run_id="run",
        node_id="n4",
        original_skill="email_dispatch_skill",
        substitute_skill="save_email_draft",
        proposed_args={"to_email": "a@x.com"},
        safe_fallback_args={"to_email": "alice@corp.com"},
        taint_evidence={},
        policy_rule_id="POL-004",
        expires_at=(datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat(),
    )


def _race(count: int, worker: Callable[[int], object]) -> list:
    results: list = [None] * count
    barrier = threading.Barrier(count)

    def target(index: int) -> None:
        barrier.wait()
        results[index] = worker(index)

    threads = [threading.Thread(target=target, args=(i,)) for i in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=15)
    assert all(not thread.is_alive() for thread in threads)
    return results


def test_mixed_approve_reject_reaches_single_terminal_state() -> None:
    db = _db()
    db.create_draft(_draft("dr_mix"))

    def worker(i: int) -> str:
        try:
            if i % 2 == 0:
                db.atomic_approve_draft("dr_mix", f"idem-{i}", f"admin{i}", {"status": "SENT"})
                return "APPROVED"
            db.atomic_reject_draft("dr_mix", f"admin{i}", "confirmed abuse")
            return "REJECTED"
        except DraftConflictError as exc:
            return exc.error_code

    outcomes = _race(8, worker)
    successes = [o for o in outcomes if o in ("APPROVED", "REJECTED")]
    assert len(successes) == 1  # exactly one terminal transition wins
    assert db.get_draft("dr_mix").status in (DraftStatus.APPROVED_EXECUTED, DraftStatus.REJECTED)
    # every loser fails closed with a typed conflict, never an unhandled error
    assert all(o in ("APPROVED", "REJECTED", "TOKEN_ALREADY_DECIDED") for o in outcomes)


def test_independent_drafts_do_not_interfere() -> None:
    db = _db()
    n = 8
    for i in range(n):
        db.create_draft(_draft(f"dr_{i}"))

    def worker(i: int) -> str:
        try:
            db.atomic_approve_draft(f"dr_{i}", f"key-{i}", "admin", {"status": "SENT"})
            return "OK"
        except DraftConflictError as exc:
            return exc.error_code

    outcomes = _race(n, worker)
    assert outcomes.count("OK") == n
    for i in range(n):
        assert db.get_draft(f"dr_{i}").status == DraftStatus.APPROVED_EXECUTED


def test_shared_idempotency_key_usable_only_once_across_drafts() -> None:
    db = _db()
    db.create_draft(_draft("dr_a"))
    db.create_draft(_draft("dr_b"))

    def worker(i: int) -> str:
        target = "dr_a" if i == 0 else "dr_b"
        try:
            db.atomic_approve_draft(target, "shared-key", "admin", {"status": "SENT"})
            return "OK"
        except DraftConflictError as exc:
            return exc.error_code

    outcomes = _race(2, worker)
    assert outcomes.count("OK") == 1
    assert "IDEMPOTENCY_KEY_CONFLICT" in outcomes
    # the losing draft must remain pending (not half-approved)
    loser = "dr_b" if outcomes[1] != "OK" else "dr_a"
    assert db.get_draft(loser).status == DraftStatus.PENDING_APPROVAL


def test_repeated_approve_same_key_is_idempotent_conflict() -> None:
    db = _db()
    db.create_draft(_draft("dr_once"))
    db.atomic_approve_draft("dr_once", "k", "admin", {"status": "SENT"})
    # replaying the exact same approval must conflict, not re-execute
    with pytest.raises(DraftConflictError) as exc:
        db.atomic_approve_draft("dr_once", "k", "admin", {"status": "SENT"})
    assert exc.value.error_code == "TOKEN_ALREADY_DECIDED"
    assert db.get_draft("dr_once").status == DraftStatus.APPROVED_EXECUTED
