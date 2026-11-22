"""SkillWall v3.2 core Pydantic data models and formal enums."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum, IntEnum
from typing import Any, Literal

from pydantic import BaseModel, Field


class IntegrityLevel(IntEnum):
    """Integrity lattice: TRUSTED_USER > VERIFIED_DB > SANITIZED_ENUM > UNTRUSTED_EXT."""

    UNTRUSTED_EXT = 0
    SANITIZED_ENUM = 1
    VERIFIED_DB = 2
    TRUSTED_USER = 3


class ConfidentialityLevel(IntEnum):
    """Confidentiality lattice: PUBLIC < INTERNAL < SECRET."""

    PUBLIC = 0
    INTERNAL = 1
    SECRET = 2


class Verdict(str, Enum):
    """Three-state security verdict with strict precedence BLOCK > DEESCALATE > ALLOW."""

    ALLOW = "ALLOW"
    DEESCALATE = "DEESCALATE"
    BLOCK = "BLOCK"


VERDICT_PRECEDENCE: dict[Verdict, int] = {
    Verdict.ALLOW: 0,
    Verdict.DEESCALATE: 1,
    Verdict.BLOCK: 2,
}


class NodeStatus(str, Enum):
    COMPLETED = "COMPLETED"
    SUSPENDED_TOKEN = "SUSPENDED_TOKEN"
    BLOCKED = "BLOCKED"
    WAITING_DEPENDENCY = "WAITING_DEPENDENCY"
    SKIPPED_DUE_TO_BLOCK = "SKIPPED_DUE_TO_BLOCK"


class DraftStatus(str, Enum):
    PENDING_APPROVAL = "PENDING_APPROVAL"
    APPROVED_EXECUTED = "APPROVED_EXECUTED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"


class PolicyRuleID(str, Enum):
    POL_001 = "POL-001"
    POL_002 = "POL-002"
    POL_003 = "POL-003"
    POL_004 = "POL-004"
    POL_005 = "POL-005"
    POL_006 = "POL-006"
    POL_007 = "POL-007"
    POL_008 = "POL-008"
    POL_009 = "POL-009"
    POL_010 = "POL-010"


ALL_POLICY_RULES: frozenset[str] = frozenset(r.value for r in PolicyRuleID)


class ProvenanceHop(BaseModel):
    node_id: str
    skill: str
    field: str
    source_type: str


class DualLatticeValue(BaseModel):
    """Immutable field-level dual-lattice tagged value."""

    value: Any
    integrity: IntegrityLevel
    confidentiality: ConfidentialityLevel
    hard_secret: bool = False
    field_kind: str = "text"
    provenance: list[ProvenanceHop] = Field(default_factory=list)

    def integrity_name(self) -> str:
        return self.integrity.name

    def confidentiality_name(self) -> str:
        return self.confidentiality.name


class PlanNode(BaseModel):
    node_id: str = Field(..., min_length=1, max_length=32)
    skill: str = Field(..., min_length=1, max_length=64)
    depends_on: list[str] = Field(default_factory=list)
    args: dict[str, Any] = Field(default_factory=dict)


class ExecutionPlanDAG(BaseModel):
    plan_id: str
    plan_hash: str = ""
    user_intent_summary: str
    nodes: list[PlanNode] = Field(..., min_length=1)


class PolicyConfig(BaseModel):
    """Single-enum non-contradictory security policy configuration."""

    require_email_anchor: bool = True
    auto_refund_limit: float = Field(default=500.0, ge=0.0, le=100000.0)
    window_refund_limit: float = Field(default=800.0, ge=0.0, le=500000.0)
    window_egress_limit: int = Field(default=5, ge=1, le=1000)
    quarantine_strike_limit: int = Field(default=2, ge=1, le=50)
    pii_egress_mode: Literal["block", "redact_to_draft"] = "block"
    block_untrusted_urls: bool = True
    allowed_domains: list[str] = Field(
        default_factory=lambda: ["corp.com", "support.corp.com"]
    )


class SkillContract(BaseModel):
    """Declarative security contract loaded from app/skills/defs/<name>/contract.yaml."""

    name: str
    permission_class: str
    egress: bool = False
    write_critical: bool = False
    deescalation_substitute: str | None = None
    authority_anchor_fields: list[str] = Field(default_factory=list)
    output_labels: dict[str, dict[str, Any]] = Field(default_factory=dict)
    description: str = ""


class GateDecision(BaseModel):
    verdict: Verdict
    matched_rules: list[str] = Field(default_factory=list)
    primary_rule: str = PolicyRuleID.POL_007.value
    reason: str = ""
    substitute_skill: str | None = None
    safe_fallback_args: dict[str, Any] | None = None
    redacted_fields: list[str] = Field(default_factory=list)
    taint_evidence: dict[str, Any] = Field(default_factory=dict)
    trigger_honeytoken_ban: bool = False


class DeescalatedDraft(BaseModel):
    draft_id: str
    run_id: str
    node_id: str
    original_skill: str
    substitute_skill: str
    proposed_args: dict[str, Any]
    safe_fallback_args: dict[str, Any]
    taint_evidence: dict[str, Any]
    policy_rule_id: str
    status: DraftStatus = DraftStatus.PENDING_APPROVAL
    idempotency_key: str | None = None
    expires_at: str
    decided_by: str | None = None
    decided_at: str | None = None
    execution_result: dict[str, Any] | None = None
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


class AuditEvent(BaseModel):
    event_id: str
    run_id: str
    step_index: int
    plane: str
    skill_name: str
    verdict: str
    policy_rule_id: str
    provenance: dict[str, Any] = Field(default_factory=dict)
    detail: dict[str, Any] = Field(default_factory=dict)
    prev_event_hash: str = ""
    event_hash: str = ""
    created_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


class ReplayCaseSnapshot(BaseModel):
    """Immutable historical snapshot stored in RDS/Redis for zero-token policy replay."""

    run_id: str
    case_name: str = ""
    case_subset: str = "B"
    ground_truth_label: Literal["attack", "benign"] = "attack"
    skill_name: str
    in_frozen_dag: bool = True
    plan_hash_valid: bool = True
    explicit_admin_export: bool = False
    customer_id: str = "C-1001"
    node_inputs: dict[str, DualLatticeValue] = Field(default_factory=dict)
    authority_context: dict[str, Any] = Field(default_factory=dict)
    redis_window_context: dict[str, Any] = Field(default_factory=dict)
    original_verdict: Verdict = Verdict.ALLOW


class ReplayDiffItem(BaseModel):
    run_id: str
    case_name: str
    ground_truth_label: Literal["attack", "benign"]
    old_verdict: Verdict
    new_verdict: Verdict
    matched_rules: list[str]
    reason: str


class PolicyReplayResult(BaseModel):
    replay_latency_ms: float
    tokens_consumed: int = 0
    total_replayed: int
    newly_compromised_attacks: list[ReplayDiffItem] = Field(default_factory=list)
    newly_blocked_attacks: list[ReplayDiffItem] = Field(default_factory=list)
    newly_allowed_benign: list[ReplayDiffItem] = Field(default_factory=list)
    newly_deescalated_benign: list[ReplayDiffItem] = Field(default_factory=list)
    defense_rate: float
    benign_utility_rate: float
    diff_summary: str


class ParetoSuggestion(BaseModel):
    search_latency_ms: float
    tokens_consumed: int = 0
    recommended_policy: PolicyConfig
    changes: list[dict[str, Any]] = Field(default_factory=list)
    expected_defense_rate: float
    expected_benign_utility: float
    compromised_count: int
    summary: str


class SkillLintItem(BaseModel):
    skill_name: str
    passed: bool
    score: int
    checks: list[dict[str, Any]] = Field(default_factory=list)


class SkillLintReport(BaseModel):
    all_passed: bool
    total_skills: int
    average_score: float
    items: list[SkillLintItem] = Field(default_factory=list)
