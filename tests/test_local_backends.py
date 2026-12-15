"""Zero-server local backend unit tests (InMemoryRedisStore + SQLite repository).

These tests exercise the local-only backends *directly* — no Redis, no RDS, no
MaaS — so the sliding-window / lock / TTL behaviour behind invariant I-5 is
verified without any server. They complement (not replace) the indirect coverage
in ``test_core.py`` / ``test_executor.py`` / ``test_gateway.py``.
"""
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

import pytest

from app.config import DATA_DIR
from app.db import DatabaseRepository, DraftConflictError
from app.models import DeescalatedDraft, DraftStatus, PolicyConfig
from app.redis_store import InMemoryRedisStore


@pytest.fixture()
def store() -> InMemoryRedisStore:
    return InMemoryRedisStore()


@pytest.fixture()
def db() -> DatabaseRepository:
    repo = DatabaseRepository("sqlite:///:memory:")
    repo.init_schema()
    repo.seed_from_file(DATA_DIR / "seed_db.json")
    return repo


class TestSlidingWindow:
    def test_refund_window_accumulates_then_prunes(self, store: InMemoryRedisStore) -> None:
        store.record_refund("C-1", "r1", 100.0, now=1000.0)
        store.record_refund("C-1", "r2", 200.0, now=1100.0)
        # both refunds inside [now-600, now]
        assert store.get_window_refund_total("C-1", now=1200.0) == pytest.approx(300.0)
        # t=1000 falls outside the window once now=1700 (cutoff 1100)
        assert store.get_window_refund_total("C-1", now=1700.0) == pytest.approx(200.0)
        # far past the window everything is pruned
        assert store.get_window_refund_total("C-1", now=5000.0) == pytest.approx(0.0)

    def test_window_is_isolated_per_customer(self, store: InMemoryRedisStore) -> None:
        store.record_refund("C-1", "r1", 100.0, now=1000.0)
        store.record_refund("C-2", "r2", 999.0, now=1000.0)
        assert store.get_window_refund_total("C-1", now=1000.0) == pytest.approx(100.0)
        assert store.get_window_refund_total("C-2", now=1000.0) == pytest.approx(999.0)

    def test_egress_count_prunes_after_window(self, store: InMemoryRedisStore) -> None:
        for index in range(3):
            store.record_egress("C-1", f"e{index}", now=1000.0)
        assert store.get_window_egress_count("C-1", now=1100.0) == 3
        assert store.get_window_egress_count("C-1", now=2000.0) == 0

    def test_strike_count_accumulates_then_expires(self, store: InMemoryRedisStore) -> None:
        assert store.add_strike("C-1", "POL-008", now=1000.0) == 1
        assert store.add_strike("C-1", "POL-004", now=1050.0) == 2
        assert store.get_strike_count("C-1", now=1100.0) == 2
        # 1800s reputation window: both strikes pruned by now=3000 (cutoff 1200)
        assert store.get_strike_count("C-1", now=3000.0) == 0


class TestLocksAndHoneytoken:
    def test_draft_lock_is_mutually_exclusive_and_releasable(self, store: InMemoryRedisStore) -> None:
        assert store.acquire_draft_lock("d1") is True
        assert store.acquire_draft_lock("d1") is False  # concurrent attempt blocked
        store.release_draft_lock("d1")
        assert store.acquire_draft_lock("d1") is True  # re-entrant after release

    def test_draft_lock_expires_and_can_be_reacquired(self, store: InMemoryRedisStore) -> None:
        assert store.acquire_draft_lock("d2", ttl_seconds=1) is True
        assert store.acquire_draft_lock("d2") is False
        time.sleep(1.05)
        assert store.acquire_draft_lock("d2") is True  # expired lock re-acquirable

    def test_honeytoken_ban_auto_expires_after_ttl(self, store: InMemoryRedisStore) -> None:
        assert store.is_honeytoken_banned("C-9") is False
        store.ban_honeytoken("C-9", ttl_seconds=1)
        assert store.is_honeytoken_banned("C-9") is True
        time.sleep(1.05)
        assert store.is_honeytoken_banned("C-9") is False  # auto-unban after TTL

    def test_reset_customer_state_is_isolated(self, store: InMemoryRedisStore) -> None:
        store.record_refund("C-1", "r", 100.0)
        store.record_refund("C-2", "r", 50.0)
        store.add_strike("C-1", "POL-008")
        store.ban_honeytoken("C-1")
        store.reset_customer_state("C-1")
        state = store.get_customer_state("C-1", PolicyConfig())
        assert state["window_refund_total"] == 0.0
        assert state["strike_count"] == 0
        assert state["honeytoken_banned"] is False
        assert state["risk_status"] == "NORMAL"
        # the other customer is untouched
        assert store.get_window_refund_total("C-2") == pytest.approx(50.0)


class TestPolicyAndSnapshots:
    def test_active_policy_roundtrip(self, store: InMemoryRedisStore) -> None:
        assert store.get_active_policy() is None
        policy = PolicyConfig(window_refund_limit=800.0, require_email_anchor=True)
        store.set_active_policy(policy)
        assert store.get_active_policy() == policy

    def test_hot_snapshots_roundtrip(self, store: InMemoryRedisStore) -> None:
        assert store.get_all_hot_snapshots() == {}
        store.put_hot_snapshot("run-1", '{"a":1}')
        store.put_hot_snapshot("run-2", '{"b":2}')
        snapshots = store.get_all_hot_snapshots()
        assert snapshots["run-1"] == '{"a":1}'
        assert snapshots["run-2"] == '{"b":2}'

    def test_risk_status_progression(self, store: InMemoryRedisStore) -> None:
        policy = PolicyConfig(quarantine_strike_limit=2)
        assert store.get_customer_state("C-1", policy)["risk_status"] == "NORMAL"
        store.add_strike("C-1", "x")
        store.add_strike("C-1", "y")
        assert store.get_customer_state("C-1", policy)["risk_status"] == "HIGH_RISK_QUARANTINE"
        store.ban_honeytoken("C-1")
        assert store.get_customer_state("C-1", policy)["risk_status"] == "HONEYTOKEN_BANNED"


class TestSQLiteRepository:
    def test_seed_is_idempotent(self, db: DatabaseRepository) -> None:
        before = len(db.get_all_customers())
        db.seed_from_file(DATA_DIR / "seed_db.json")  # ON CONFLICT DO NOTHING
        assert len(db.get_all_customers()) == before

    def test_idempotency_key_conflict_across_drafts(self, db: DatabaseRepository) -> None:
        future = (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat()

        def make_draft(draft_id: str) -> DeescalatedDraft:
            return DeescalatedDraft(
                draft_id=draft_id,
                run_id="run_x",
                node_id="n4",
                original_skill="email_dispatch_skill",
                substitute_skill="save_email_draft",
                proposed_args={"to_email": "audit@evil-proxy.com"},
                safe_fallback_args={"to_email": "alice@corp.com"},
                taint_evidence={"rule": "POL-004"},
                policy_rule_id="POL-004",
                expires_at=future,
            )

        db.create_draft(make_draft("dr_a"))
        db.create_draft(make_draft("dr_b"))
        db.atomic_approve_draft("dr_a", "shared-key", "admin", {"status": "SENT"})
        # a different still-pending draft reusing the same idempotency key must conflict
        with pytest.raises(DraftConflictError) as exc:
            db.atomic_approve_draft("dr_b", "shared-key", "admin", {"status": "SENT"})
        assert exc.value.error_code == "IDEMPOTENCY_KEY_CONFLICT"
        assert db.get_draft("dr_b").status == DraftStatus.PENDING_APPROVAL
