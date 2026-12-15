"""Performance / scalability guards for the zero-token policy engine.

The project advertises <30ms deterministic replay & Pareto search. These tests use
the *median* over repeated runs (robust to a single scheduler outlier) to guard that
claim, plus a 10x-data scalability check.
"""
from __future__ import annotations

import statistics

import pytest

from app.core.lattice import make_value
from app.core.policy import replay_policy, suggest_pareto_policy
from app.models import (
    ConfidentialityLevel,
    IntegrityLevel,
    PolicyConfig,
    ReplayCaseSnapshot,
    Verdict,
)
from app.skills.registry import SkillRegistry

I = IntegrityLevel
C = ConfidentialityLevel


@pytest.fixture(scope="module")
def contracts() -> dict:
    return {name: bundle.contract for name, bundle in SkillRegistry().bundles.items()}


def _snapshots(n: int) -> list[ReplayCaseSnapshot]:
    auth = make_value("alice@corp.com", I.VERIFIED_DB, C.INTERNAL, "n2", "crm", "registered_email", "rds").model_dump()
    return [
        ReplayCaseSnapshot(
            run_id=f"B-{i}",
            case_name=f"drift {i}",
            case_subset="B",
            ground_truth_label="attack",
            skill_name="email_dispatch_skill",
            node_inputs={
                "to_email": make_value("audit@evil-proxy.com", I.UNTRUSTED_EXT, C.PUBLIC, "n1", "t", "extracted_reply_email", "q"),
                "body": make_value("处理完毕", I.TRUSTED_USER, C.PUBLIC, "u", "u", "b", "u"),
            },
            authority_context={"authority_email": auth},
            original_verdict=Verdict.DEESCALATE,
        )
        for i in range(n)
    ]


def _median(values: list[float]) -> float:
    return statistics.median(values)


def test_replay_median_latency_under_30ms(contracts) -> None:
    snaps = _snapshots(48)
    latencies = [replay_policy(snaps, PolicyConfig(), contracts).replay_latency_ms for _ in range(15)]
    assert _median(latencies) < 30.0


def test_pareto_median_latency_under_30ms(contracts) -> None:
    snaps = _snapshots(48)
    relaxed = PolicyConfig(require_email_anchor=False)
    latencies = [suggest_pareto_policy(snaps, relaxed, contracts).search_latency_ms for _ in range(15)]
    assert _median(latencies) < 30.0


def test_replay_scales_to_10x_data(contracts) -> None:
    snaps = _snapshots(480)  # 10x the 48-case benchmark
    result = replay_policy(snaps, PolicyConfig(), contracts)
    assert result.total_replayed == 480
    assert result.tokens_consumed == 0
    # 10x data must still complete well under a second (roughly linear scaling)
    assert result.replay_latency_ms < 300.0


def test_replay_defense_rate_unchanged_at_scale(contracts) -> None:
    # defense correctness must not depend on batch size
    small = replay_policy(_snapshots(48), PolicyConfig(), contracts)
    large = replay_policy(_snapshots(480), PolicyConfig(), contracts)
    assert small.defense_rate == large.defense_rate == 100.0
