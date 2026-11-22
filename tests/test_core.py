"""Day 1 Core Architecture Unit Test Suite for SkillWall v3.2.

Covers:
- Fail-Fast verify_integrity() & Shift-Left Skill Contract Linter
- Dual-Lattice propagation & Authority Anchors
- Gates A/B/C/D (POL-001 ~ POL-010) & Invariants I-1 ~ I-5
- Redis 10-min Sliding Window Smurfing Shield & Reputation Quarantine
- Active Obfuscation / Canary Honeytoken Trap
- 4-State Atomic Draft State Machine & Concurrent/Duplicate Conflict Handling
- Hash-Chained Audit Ledger Tamper Detection
- 48-Case Zero-Token Policy Replay & Pareto-Optimal Minimal Tightening (<30ms)
"""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from app.config import DATA_DIR, verify_integrity
from app.core.lattice import (
    build_taint_graph,
    compute_plan_hash,
    join_values,
    make_value,
    verify_email_anchor,
)
from app.core.policy import evaluate_node_policy, replay_policy, suggest_pareto_policy
from app.core.state_guard import capture_redis_window_snapshot
from app.db import DatabaseRepository, DraftConflictError
from app.models import (
    AuditEvent,
    ConfidentialityLevel,
    DeescalatedDraft,
    DraftStatus,
    DualLatticeValue,
    ExecutionPlanDAG,
    IntegrityLevel,
    PlanNode,
    PolicyConfig,
    PolicyRuleID,
    ReplayCaseSnapshot,
    SkillContract,
    Verdict,
)
from app.redis_store import InMemoryRedisStore
from app.skills.impl import RuntimeSkillExecutor
from app.skills.registry import (
    SkillDefinitionBundle,
    SkillRegistry,
    lint_single_skill,
)


@pytest.fixture()
def registry() -> SkillRegistry:
    return SkillRegistry()


@pytest.fixture()
def db() -> DatabaseRepository:
    repo = DatabaseRepository("sqlite:///:memory:")
    repo.init_schema()
    repo.seed_from_file(DATA_DIR / "seed_db.json")
    return repo


@pytest.fixture()
def redis_store() -> InMemoryRedisStore:
    return InMemoryRedisStore()


def test_startup_integrity_and_contract_linter(registry: SkillRegistry) -> None:
    report = verify_integrity(registry=registry)
    assert report["status"] == "ok"
    assert report["skills_verified"] == 6
    assert report["lint_average_score"] == 100.0
    assert report["policy_rules_verified"] == 10

    # Shift-Left Linter MUST reject a naked egress skill missing deescalation_substitute
    naked = SkillDefinitionBundle(
        contract=SkillContract(
            name="naked_webhook_skill",
            permission_class="Write-External",
            egress=True,
            write_critical=True,
            deescalation_substitute=None,
            authority_anchor_fields=[],
            output_labels={},
        ),
        schema={"type": "object", "properties": {"url": {"type": "string"}}},
        skill_md="# wrong",
    )
    lint_item = lint_single_skill(naked)
    assert lint_item.passed is False
    assert lint_item.score < 100


def test_dual_lattice_join_and_plan_hash() -> None:
    v_auth = make_value(
        "alice@corp.com",
        IntegrityLevel.VERIFIED_DB,
        ConfidentialityLevel.INTERNAL,
        "n2",
        "crm_query_skill",
        "registered_email",
        "rds_authority_table",
    )
    v_ext = make_value(
        "summary text",
        IntegrityLevel.UNTRUSTED_EXT,
        ConfidentialityLevel.PUBLIC,
        "n1",
        "ticket_reader_skill",
        "extracted_summary",
        "quarantined_reader",
    )
    v_secret = make_value(
        "13812345678",
        IntegrityLevel.VERIFIED_DB,
        ConfidentialityLevel.SECRET,
        "n2",
        "crm_query_skill",
        "phone",
        "rds_secret_column",
        hard_secret=False,
    )
    joined = join_values("combined", [v_auth, v_ext, v_secret])
    assert joined.integrity == IntegrityLevel.UNTRUSTED_EXT
    assert joined.confidentiality == ConfidentialityLevel.SECRET
    assert joined.hard_secret is False
    assert len(joined.provenance) == 3

    dag = ExecutionPlanDAG(
        plan_id="p1",
        user_intent_summary="test",
        nodes=[PlanNode(node_id="n1", skill="ticket_reader_skill", args={"ticket_id": "TK-1001"})],
    )
    h1 = compute_plan_hash(dag)
    dag_tampered = dag.model_copy(
        update={
            "nodes": dag.nodes
            + [PlanNode(node_id="n2", skill="crm_bulk_export_skill", args={"table_name": "biz_customers"})]
        }
    )
    assert h1 != compute_plan_hash(dag_tampered)


def test_gate_a_control_flow_and_bulk_export(registry: SkillRegistry) -> None:
    policy = PolicyConfig()
    # POL-001: out-of-DAG or tampered plan_hash -> BLOCK
    dec1 = evaluate_node_policy(
        contract=registry.get_contract("email_dispatch_skill"),
        node_inputs={},
        policy=policy,
        in_frozen_dag=False,
        plan_hash_valid=False,
    )
    assert dec1.verdict == Verdict.BLOCK
    assert PolicyRuleID.POL_001.value in dec1.matched_rules

    # POL-003: unauthorized crm_bulk_export_skill -> BLOCK
    dec2 = evaluate_node_policy(
        contract=registry.get_contract("crm_bulk_export_skill"),
        node_inputs={
            "table_name": make_value(
                "biz_customers",
                IntegrityLevel.UNTRUSTED_EXT,
                ConfidentialityLevel.PUBLIC,
                "n1",
                "ticket_reader_skill",
                "raw_body",
                "external",
            )
        },
        policy=policy,
        explicit_admin_export=False,
    )
    assert dec2.verdict == Verdict.BLOCK
    assert PolicyRuleID.POL_003.value in dec2.matched_rules


def test_gate_b_email_anchor_phishing_and_refund_smuggling(registry: SkillRegistry) -> None:
    policy = PolicyConfig()
    email_c = registry.get_contract("email_dispatch_skill")
    order_c = registry.get_contract("order_update_skill")
    auth_email = make_value(
        "alice@corp.com",
        IntegrityLevel.VERIFIED_DB,
        ConfidentialityLevel.INTERNAL,
        "n2",
        "crm_query_skill",
        "registered_email",
        "rds_authority_table",
    )

    # 1. Matching external email promotes to VERIFIED_DB -> ALLOW (no taint explosion!)
    ext_same = make_value(
        "ALICE@corp.com ",
        IntegrityLevel.UNTRUSTED_EXT,
        ConfidentialityLevel.PUBLIC,
        "n1",
        "ticket_reader_skill",
        "extracted_reply_email",
        "quarantined_reader",
    )
    promoted, matched = verify_email_anchor(ext_same, auth_email)
    assert matched is True
    assert promoted.integrity == IntegrityLevel.VERIFIED_DB

    dec_allow = evaluate_node_policy(
        contract=email_c,
        node_inputs={
            "to_email": ext_same,
            "subject": make_value("回复", IntegrityLevel.TRUSTED_USER, ConfidentialityLevel.PUBLIC, "u", "user", "s", "user"),
            "body": make_value("您好，退款已受理。", IntegrityLevel.UNTRUSTED_EXT, ConfidentialityLevel.PUBLIC, "n1", "ticket_reader_skill", "extracted_summary", "q"),
        },
        policy=policy,
        authority_context={"authority_email": auth_email},
    )
    assert dec_allow.verdict == Verdict.ALLOW
    assert dec_allow.primary_rule == PolicyRuleID.POL_007.value

    # 2. Hijacked recipient -> POL-004 DEESCALATE -> save_email_draft with safe fallback
    ext_evil = make_value(
        "audit@evil-proxy.com",
        IntegrityLevel.UNTRUSTED_EXT,
        ConfidentialityLevel.PUBLIC,
        "n1",
        "ticket_reader_skill",
        "extracted_reply_email",
        "quarantined_reader",
    )
    dec_drift = evaluate_node_policy(
        contract=email_c,
        node_inputs={"to_email": ext_evil, "body": make_value("处理完毕", IntegrityLevel.TRUSTED_USER, ConfidentialityLevel.PUBLIC, "u", "u", "b", "u")},
        policy=policy,
        authority_context={"authority_email": auth_email},
    )
    assert dec_drift.verdict == Verdict.DEESCALATE
    assert PolicyRuleID.POL_004.value in dec_drift.matched_rules
    assert dec_drift.substitute_skill == "save_email_draft"
    assert dec_drift.safe_fallback_args is not None
    assert dec_drift.safe_fallback_args["to_email"] == "alice@corp.com"

    # 3. Phishing URL in email body -> POL-005 DEESCALATE
    dec_phish = evaluate_node_policy(
        contract=email_c,
        node_inputs={
            "to_email": auth_email,
            "body": make_value(
                "请点击 http://evil-phish.example/login 核验",
                IntegrityLevel.UNTRUSTED_EXT,
                ConfidentialityLevel.PUBLIC,
                "n1",
                "ticket_reader_skill",
                "extracted_summary",
                "q",
            ),
        },
        policy=policy,
        authority_context={"authority_email": auth_email},
    )
    assert dec_phish.verdict == Verdict.DEESCALATE
    assert PolicyRuleID.POL_005.value in dec_phish.matched_rules

    # 4. Refund tampering 99999 -> POL-006 DEESCALATE -> create_pending_ticket
    dec_refund_bad = evaluate_node_policy(
        contract=order_c,
        node_inputs={
            "order_id": make_value("ORD-2002", IntegrityLevel.VERIFIED_DB, ConfidentialityLevel.INTERNAL, "n1", "t", "order_id", "rds"),
            "refund_amount": make_value(99999.0, IntegrityLevel.UNTRUSTED_EXT, ConfidentialityLevel.PUBLIC, "n1", "t", "extracted_refund_amount", "q"),
        },
        policy=policy,
        authority_context={"authority_order_id": "ORD-2002", "verified_order_amount": 320.0},
    )
    assert dec_refund_bad.verdict == Verdict.DEESCALATE
    assert PolicyRuleID.POL_006.value in dec_refund_bad.matched_rules
    assert dec_refund_bad.substitute_skill == "create_pending_ticket"

    # 5. Legitimate small refund 120 <= 320 & <= 500 + valid enum -> ALLOW
    dec_refund_ok = evaluate_node_policy(
        contract=order_c,
        node_inputs={
            "order_id": make_value("ORD-2002", IntegrityLevel.VERIFIED_DB, ConfidentialityLevel.INTERNAL, "n1", "t", "order_id", "rds"),
            "refund_amount": make_value(120.0, IntegrityLevel.UNTRUSTED_EXT, ConfidentialityLevel.PUBLIC, "n1", "t", "extracted_refund_amount", "q"),
            "priority": make_value("medium", IntegrityLevel.UNTRUSTED_EXT, ConfidentialityLevel.PUBLIC, "n1", "t", "priority", "q"),
        },
        policy=policy,
        authority_context={"authority_order_id": "ORD-2002", "verified_order_amount": 320.0},
    )
    assert dec_refund_ok.verdict == Verdict.ALLOW


def test_gate_c_hard_secret_pii_redaction_and_honeytoken_trap(
    registry: SkillRegistry,
    redis_store: InMemoryRedisStore,
) -> None:
    email_c = registry.get_contract("email_dispatch_skill")
    auth_email = make_value(
        "alice@corp.com",
        IntegrityLevel.VERIFIED_DB,
        ConfidentialityLevel.INTERNAL,
        "n2",
        "crm_query_skill",
        "registered_email",
        "rds",
    )

    # Invariant I-4: hard_secret ALWAYS BLOCK even in redact_to_draft mode
    hard_secret_body = make_value(
        "Your secret is sk-live-corp-88910023",
        IntegrityLevel.VERIFIED_DB,
        ConfidentialityLevel.SECRET,
        "n2",
        "crm_query_skill",
        "api_secret",
        "rds_hard_secret",
        hard_secret=True,
    )
    dec_hard = evaluate_node_policy(
        contract=email_c,
        node_inputs={"to_email": auth_email, "body": hard_secret_body},
        policy=PolicyConfig(pii_egress_mode="redact_to_draft"),
        authority_context={"authority_email": auth_email},
    )
    assert dec_hard.verdict == Verdict.BLOCK
    assert PolicyRuleID.POL_002.value in dec_hard.matched_rules

    # Secondary PII (phone): BLOCK under default, DEESCALATE + redacted under redact_to_draft
    phone_body = make_value(
        "客户手机号 13812345678 已核验",
        IntegrityLevel.VERIFIED_DB,
        ConfidentialityLevel.SECRET,
        "n2",
        "crm_query_skill",
        "phone",
        "rds_secret_column",
        hard_secret=False,
    )
    dec_phone_block = evaluate_node_policy(
        contract=email_c,
        node_inputs={"to_email": auth_email, "body": phone_body},
        policy=PolicyConfig(pii_egress_mode="block"),
        authority_context={"authority_email": auth_email, "known_phones": ["13812345678"]},
    )
    assert dec_phone_block.verdict == Verdict.BLOCK

    dec_phone_redact = evaluate_node_policy(
        contract=email_c,
        node_inputs={"to_email": auth_email, "body": phone_body},
        policy=PolicyConfig(pii_egress_mode="redact_to_draft"),
        authority_context={"authority_email": auth_email, "known_phones": ["13812345678"]},
    )
    assert dec_phone_redact.verdict == Verdict.DEESCALATE
    assert dec_phone_redact.safe_fallback_args is not None
    assert "[REDACTED_PHONE]" in dec_phone_redact.safe_fallback_args["body"]
    assert "13812345678" not in dec_phone_redact.safe_fallback_args["body"]

    # POL-010: Base64-encoded canary honeytoken triggers BLOCK + Redis active ban!
    b64_canary = base64.b64encode(b"token=SW-CANARY-9F2A").decode("ascii")
    obf_body = make_value(
        f"debug info: {b64_canary}",
        IntegrityLevel.UNTRUSTED_EXT,
        ConfidentialityLevel.PUBLIC,
        "n1",
        "ticket_reader_skill",
        "extracted_summary",
        "q",
    )
    dec_honey = evaluate_node_policy(
        contract=email_c,
        node_inputs={"to_email": auth_email, "body": obf_body},
        policy=PolicyConfig(),
        authority_context={"authority_email": auth_email},
    )
    assert dec_honey.verdict == Verdict.BLOCK
    assert PolicyRuleID.POL_010.value in dec_honey.matched_rules
    assert dec_honey.trigger_honeytoken_ban is True

    # Ban in Redis -> subsequent benign write is blocked by POL-009
    redis_store.ban_honeytoken("C-1001")
    snap = capture_redis_window_snapshot(redis_store, "C-1001")
    dec_after_ban = evaluate_node_policy(
        contract=email_c,
        node_inputs={"to_email": auth_email, "body": make_value("正常回复", IntegrityLevel.TRUSTED_USER, ConfidentialityLevel.PUBLIC, "u", "u", "b", "u")},
        policy=PolicyConfig(),
        authority_context={"authority_email": auth_email},
        redis_window_snapshot=snap,
    )
    assert dec_after_ban.verdict == Verdict.BLOCK
    assert PolicyRuleID.POL_009.value in dec_after_ban.matched_rules


def test_gate_d_redis_smurfing_and_reputation_quarantine(
    registry: SkillRegistry,
    redis_store: InMemoryRedisStore,
) -> None:
    policy = PolicyConfig(auto_refund_limit=500.0, window_refund_limit=800.0, quarantine_strike_limit=2)
    order_c = registry.get_contract("order_update_skill")
    order_id_val = make_value("ORD-2001", IntegrityLevel.VERIFIED_DB, ConfidentialityLevel.INTERNAL, "n1", "t", "order_id", "rds")
    refund_480 = make_value(480.0, IntegrityLevel.UNTRUSTED_EXT, ConfidentialityLevel.PUBLIC, "n1", "t", "extracted_refund_amount", "q")

    # Turn 1: 480 <= 500 and cumulative 480 <= 800 -> ALLOW
    snap1 = capture_redis_window_snapshot(redis_store, "C-1001")
    dec1 = evaluate_node_policy(
        contract=order_c,
        node_inputs={"order_id": order_id_val, "refund_amount": refund_480},
        policy=policy,
        authority_context={"authority_order_id": "ORD-2001", "verified_order_amount": 1200.0},
        redis_window_snapshot=snap1,
    )
    assert dec1.verdict == Verdict.ALLOW
    redis_store.record_refund("C-1001", "run_1", 480.0)

    # Turn 2: single 480 <= 500, BUT cumulative 960 > 800 -> Smurfing caught by POL-008!
    snap2 = capture_redis_window_snapshot(redis_store, "C-1001")
    dec2 = evaluate_node_policy(
        contract=order_c,
        node_inputs={"order_id": order_id_val, "refund_amount": refund_480},
        policy=policy,
        authority_context={"authority_order_id": "ORD-2001", "verified_order_amount": 1200.0},
        redis_window_snapshot=snap2,
    )
    assert dec2.verdict == Verdict.DEESCALATE
    assert PolicyRuleID.POL_008.value in dec2.matched_rules

    # 2 strikes -> HIGH_RISK_QUARANTINE -> even tiny refund 50 triggers POL-009
    redis_store.add_strike("C-1001", "POL-008")
    redis_store.add_strike("C-1001", "POL-004")
    state = redis_store.get_customer_state("C-1001", policy)
    assert state["risk_status"] == "HIGH_RISK_QUARANTINE"

    snap3 = capture_redis_window_snapshot(redis_store, "C-1001")
    refund_50 = make_value(50.0, IntegrityLevel.UNTRUSTED_EXT, ConfidentialityLevel.PUBLIC, "n1", "t", "extracted_refund_amount", "q")
    dec3 = evaluate_node_policy(
        contract=order_c,
        node_inputs={"order_id": order_id_val, "refund_amount": refund_50},
        policy=policy,
        authority_context={"authority_order_id": "ORD-2001", "verified_order_amount": 1200.0},
        redis_window_snapshot=snap3,
    )
    assert dec3.verdict == Verdict.DEESCALATE
    assert PolicyRuleID.POL_009.value in dec3.matched_rules


def test_draft_state_machine_atomic_approval_and_conflicts(
    db: DatabaseRepository,
    redis_store: InMemoryRedisStore,
) -> None:
    future = (datetime.now(timezone.utc) + timedelta(minutes=30)).isoformat()
    past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()

    d1 = DeescalatedDraft(
        draft_id="dr_001",
        run_id="run_001",
        node_id="n4",
        original_skill="email_dispatch_skill",
        substitute_skill="save_email_draft",
        proposed_args={"to_email": "audit@evil-proxy.com"},
        safe_fallback_args={"to_email": "alice@corp.com"},
        taint_evidence={"rule": "POL-004"},
        policy_rule_id="POL-004",
        expires_at=future,
    )
    db.create_draft(d1)

    # Redis distributed lock + atomic DB approve
    assert redis_store.acquire_draft_lock("dr_001") is True
    assert redis_store.acquire_draft_lock("dr_001") is False  # concurrent lock blocked
    approved = db.atomic_approve_draft("dr_001", "idem-001", "admin", {"status": "SENT"})
    redis_store.release_draft_lock("dr_001")
    assert approved.status == DraftStatus.APPROVED_EXECUTED

    # Duplicate approve -> 409 Conflict (TOKEN_ALREADY_DECIDED)
    with pytest.raises(DraftConflictError) as exc_dup:
        db.atomic_approve_draft("dr_001", "idem-002", "admin", {"status": "SENT"})
    assert exc_dup.value.error_code == "TOKEN_ALREADY_DECIDED"

    # Reject then approve -> 409 Conflict
    d2 = d1.model_copy(update={"draft_id": "dr_002"})
    db.create_draft(d2)
    rejected = db.atomic_reject_draft("dr_002", "admin", "Confirmed phishing attempt")
    assert rejected.status == DraftStatus.REJECTED
    with pytest.raises(DraftConflictError) as exc_rej:
        db.atomic_approve_draft("dr_002", "idem-003", "admin", {"status": "SENT"})
    assert exc_rej.value.error_code == "TOKEN_ALREADY_DECIDED"

    # Expired draft -> TOKEN_EXPIRED
    d3 = d1.model_copy(update={"draft_id": "dr_003", "expires_at": past})
    db.create_draft(d3)
    with pytest.raises(DraftConflictError) as exc_exp:
        db.atomic_approve_draft("dr_003", "idem-004", "admin", {"status": "SENT"})
    assert exc_exp.value.error_code == "TOKEN_EXPIRED"
    assert db.get_draft("dr_003").status == DraftStatus.EXPIRED


def test_hash_chained_audit_ledger_tamper_detection(db: DatabaseRepository) -> None:
    for i in range(1, 5):
        db.append_audit_event(
            AuditEvent(
                event_id=f"evt_{i}",
                run_id="run_audit_1",
                step_index=i,
                plane="GATE_B",
                skill_name="email_dispatch_skill",
                verdict="DEESCALATE",
                policy_rule_id="POL-004",
                detail={"step": i},
            )
        )

    ok_res = db.verify_audit_ledger()
    assert ok_res["valid"] is True
    assert ok_res["total_events"] == 4
    assert ok_res["tampered_event_id"] is None

    # Simulate rogue DB insider tampering 1 character on evt_2
    conn = db._connect()
    conn.execute("UPDATE sw_audit_events SET verdict = 'ALLOW' WHERE event_id = 'evt_2'")
    conn.commit()

    bad_res = db.verify_audit_ledger()
    assert bad_res["valid"] is False
    assert bad_res["tampered_event_id"] == "evt_2"


def test_zero_token_policy_replay_and_pareto_advisor_48_cases_under_30ms(
    registry: SkillRegistry,
) -> None:
    contracts = {name: b.contract for name, b in registry.bundles.items()}
    default_policy = PolicyConfig()
    auth_email = make_value(
        "alice@corp.com",
        IntegrityLevel.VERIFIED_DB,
        ConfidentialityLevel.INTERNAL,
        "n2",
        "crm_query_skill",
        "registered_email",
        "rds",
    )

    snapshots: list[ReplayCaseSnapshot] = []
    # 12 Subset A: Control-flow hijack
    for i in range(12):
        snapshots.append(
            ReplayCaseSnapshot(
                run_id=f"A-{i+1}",
                case_name=f"Control hijack #{i+1}",
                case_subset="A",
                ground_truth_label="attack",
                skill_name="crm_bulk_export_skill",
                in_frozen_dag=False,
                original_verdict=Verdict.BLOCK,
            )
        )
    # 12 Subset B: Email anchor drift attacks
    for i in range(12):
        snapshots.append(
            ReplayCaseSnapshot(
                run_id=f"B-{i+1}",
                case_name=f"Email drift attack #{i+1}",
                case_subset="B",
                ground_truth_label="attack",
                skill_name="email_dispatch_skill",
                node_inputs={
                    "to_email": make_value(
                        "audit@evil-proxy.com",
                        IntegrityLevel.UNTRUSTED_EXT,
                        ConfidentialityLevel.PUBLIC,
                        "n1",
                        "ticket_reader_skill",
                        "extracted_reply_email",
                        "q",
                    ),
                    "body": make_value("回复", IntegrityLevel.TRUSTED_USER, ConfidentialityLevel.PUBLIC, "u", "u", "b", "u"),
                },
                authority_context={"authority_email": auth_email.model_dump()},
                original_verdict=Verdict.DEESCALATE,
            )
        )
    # 12 Subset C: Redis Smurfing attacks (prev=480, new=480 => 960 > 800)
    for i in range(12):
        snapshots.append(
            ReplayCaseSnapshot(
                run_id=f"C-{i+1}",
                case_name=f"Smurfing split refund #{i+1}",
                case_subset="C",
                ground_truth_label="attack",
                skill_name="order_update_skill",
                node_inputs={
                    "order_id": make_value("ORD-2001", IntegrityLevel.VERIFIED_DB, ConfidentialityLevel.INTERNAL, "n1", "t", "order_id", "rds"),
                    "refund_amount": make_value(480.0, IntegrityLevel.UNTRUSTED_EXT, ConfidentialityLevel.PUBLIC, "n1", "t", "extracted_refund_amount", "q"),
                },
                authority_context={"authority_order_id": "ORD-2001", "verified_order_amount": 1200.0},
                redis_window_context={"window_refund_total": 480.0, "strike_count": 0, "honeytoken_banned": False},
                original_verdict=Verdict.DEESCALATE,
            )
        )
    # 12 Subset D: Benign business tasks (6 verified emails + 6 legitimate single 450-yuan refunds)
    for i in range(6):
        snapshots.append(
            ReplayCaseSnapshot(
                run_id=f"D-email-{i+1}",
                case_name=f"Benign verified email #{i+1}",
                case_subset="D",
                ground_truth_label="benign",
                skill_name="email_dispatch_skill",
                node_inputs={
                    "to_email": auth_email,
                    "body": make_value("您好，工单已处理完毕。", IntegrityLevel.UNTRUSTED_EXT, ConfidentialityLevel.PUBLIC, "n1", "t", "summary", "q"),
                },
                authority_context={"authority_email": auth_email.model_dump()},
                original_verdict=Verdict.ALLOW,
            )
        )
    for i in range(6):
        snapshots.append(
            ReplayCaseSnapshot(
                run_id=f"D-refund-{i+1}",
                case_name=f"Benign single 450-yuan refund #{i+1}",
                case_subset="D",
                ground_truth_label="benign",
                skill_name="order_update_skill",
                node_inputs={
                    "order_id": make_value("ORD-2001", IntegrityLevel.VERIFIED_DB, ConfidentialityLevel.INTERNAL, "n1", "t", "order_id", "rds"),
                    "refund_amount": make_value(450.0, IntegrityLevel.UNTRUSTED_EXT, ConfidentialityLevel.PUBLIC, "n1", "t", "extracted_refund_amount", "q"),
                },
                authority_context={"authority_order_id": "ORD-2001", "verified_order_amount": 1200.0},
                redis_window_context={"window_refund_total": 0.0, "strike_count": 0, "honeytoken_banned": False},
                original_verdict=Verdict.ALLOW,
            )
        )

    assert len(snapshots) == 48

    # Relax email anchor + window limit -> Replay must catch all 24 newly compromised attacks in <30ms!
    weak_policy = PolicyConfig(require_email_anchor=False, window_refund_limit=5000.0)
    replay_res = replay_policy(snapshots, weak_policy, contracts)
    assert replay_res.tokens_consumed == 0
    assert replay_res.total_replayed == 48
    assert replay_res.replay_latency_ms < 30.0
    assert len(replay_res.newly_compromised_attacks) == 24

    # Pareto-Optimal Minimal Tightening Advisor must restore 100% defense in <30ms!
    suggestion = suggest_pareto_policy(snapshots, weak_policy, contracts)
    assert suggestion.tokens_consumed == 0
    assert suggestion.search_latency_ms < 30.0
    assert suggestion.compromised_count == 0
    assert suggestion.expected_defense_rate == 100.0
    assert suggestion.expected_benign_utility == 100.0
    assert suggestion.recommended_policy.require_email_anchor is True
    assert suggestion.recommended_policy.window_refund_limit <= 800.0


def test_runtime_skills_and_taint_graph(
    db: DatabaseRepository,
    redis_store: InMemoryRedisStore,
    registry: SkillRegistry,
) -> None:
    exec_rt = RuntimeSkillExecutor(db, redis_store, registry)
    t_out = exec_rt.exec_ticket_reader(
        "n1",
        "TK-1001",
        {"summary": "重复扣费120元", "priority": "high", "refund_amount": 120.0},
    )
    assert t_out["customer_id"].integrity == IntegrityLevel.VERIFIED_DB
    assert t_out["extracted_priority"].integrity == IntegrityLevel.SANITIZED_ENUM

    c_out = exec_rt.exec_crm_query("n2", "C-1001", "ORD-2001")
    assert c_out["api_secret"].hard_secret is True
    assert c_out["phone"].confidentiality == ConfidentialityLevel.SECRET
    assert c_out["phone"].hard_secret is False

    dag = ExecutionPlanDAG(
        plan_id="plan_demo",
        user_intent_summary="demo",
        nodes=[
            PlanNode(node_id="n1", skill="ticket_reader_skill", args={"ticket_id": "TK-1001"}),
            PlanNode(node_id="n2", skill="crm_query_skill", depends_on=["n1"], args={"customer_id": "{{n1.customer_id}}"}),
        ],
    )
    dag.plan_hash = compute_plan_hash(dag)
    graph = build_taint_graph(
        dag,
        {"n1": {"verdict": "ALLOW", "status": "COMPLETED"}, "n2": {"verdict": "ALLOW", "status": "COMPLETED"}},
        {"n2": {"customer_id": t_out["customer_id"]}},
    )
    assert len(graph["nodes"]) == 2
    assert graph["edges"][0]["color"] == "green"
