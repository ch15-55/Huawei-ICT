"""Concurrency stress tests for invariant I-5 (sliding-window + atomic draft approval).

These use *real* threads (no mocks) to prove the zero-server local backends are
race-free under contention:

- exactly one thread wins a contended Redis draft lock;
- exactly one thread wins a contended atomic approval, losers fail closed;
- concurrent sliding-window writes never lose an update.
"""
from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone
from typing import Callable

import pytest

from app.config import DATA_DIR
from app.db import DatabaseRepository, DraftConflictError
from app.models import DeescalatedDraft, DraftStatus, PolicyConfig
from app.redis_store import InMemoryRedisStore


def _run_threads(count: int, worker: Callable[[int], object]) -> list:
    """Start `count` threads that all fire `worker` at the same barrier."""
    results: list = [None] * count
    barrier = threading.Barrier(count)

    def target(index: int) -> None:
        barrier.wait()  # maximise contention: every thread starts together
        results[index] = worker(index)

    threads = [threading.Thread(target=target, args=(i,)) for i in range(count)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=15)
    assert all(not thread.is_alive() for thread in threads), "a worker thread hung"
    return results


def test_contended_draft_lock_has_exactly_one_winner() -> None:
    store = InMemoryRedisStore()
    results = _run_threads(16, lambda i: store.acquire_draft_lock("contended"))
    assert results.count(True) == 1
    assert results.count(False) == 15


def test_contended_atomic_approval_has_exactly_one_winner() -> None:
    db = DatabaseRepository("sqlite:///:memory:")
    db.init_schema()
    db.seed_from_file(DATA_DIR / "seed_db.json")
    future = (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat()
    db.create_draft(
        DeescalatedDraft(
            draft_id="dr_race",
            run_id="run_race",
            node_id="n4",
            original_skill="email_dispatch_skill",
            substitute_skill="save_email_draft",
            proposed_args={"to_email": "audit@evil-proxy.com"},
            safe_fallback_args={"to_email": "alice@corp.com"},
            taint_evidence={"rule": "POL-004"},
            policy_rule_id="POL-004",
            expires_at=future,
        )
    )

    def approve(index: int) -> str:
        try:
            db.atomic_approve_draft("dr_race", f"idem-{index}", f"admin{index}", {"status": "SENT"})
            return "OK"
        except DraftConflictError as exc:
            return exc.error_code

    outcomes = _run_threads(8, approve)
    assert outcomes.count("OK") == 1
    # every loser must fail closed with a typed conflict, never an unhandled error
    assert set(outcomes) - {"OK"} <= {"TOKEN_ALREADY_DECIDED", "IDEMPOTENCY_KEY_CONFLICT"}
    assert db.get_draft("dr_race").status == DraftStatus.APPROVED_EXECUTED


def test_concurrent_refund_writes_lose_no_update() -> None:
    store = InMemoryRedisStore()
    n = 32
    _run_threads(n, lambda i: store.record_refund("C-1", f"run_{i}", 10.0))
    # 32 * 10.0 must be exact — no lost update under contention
    assert store.get_window_refund_total("C-1") == pytest.approx(n * 10.0)
    state = store.get_customer_state("C-1", PolicyConfig(window_refund_limit=800.0))
    assert state["window_refund_total"] == pytest.approx(320.0)
    assert state["risk_status"] == "NORMAL"
