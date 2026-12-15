"""Boundary tests for the dual-lattice authority anchors (lattice.py).

Focus: refund/email anchors must fail closed on non-finite / out-of-range / drifted
values, and the dual-lattice join must obey min(integrity)/max(confidentiality)/OR(hard).
"""
from __future__ import annotations

import pytest

from app.core.lattice import (
    join_values,
    make_value,
    taint_color,
    verify_email_anchor,
    verify_refund_anchor,
)
from app.models import ConfidentialityLevel, IntegrityLevel

I = IntegrityLevel
C = ConfidentialityLevel


def _refund(value: object) -> object:
    return make_value(value, I.UNTRUSTED_EXT, C.PUBLIC, "n1", "t", "refund_amount", "q")


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), float("-inf")])
def test_non_finite_refund_rejected(bad: float) -> None:
    # NaN compares False against every bound -> must be rejected explicitly, not allowed
    _, ok, _ = verify_refund_anchor(_refund(bad), 1200.0, 500.0)
    assert ok is False


def test_negative_refund_rejected() -> None:
    _, ok, _ = verify_refund_anchor(_refund(-5.0), 1200.0, 500.0)
    assert ok is False


def test_refund_over_order_amount_rejected() -> None:
    _, ok, _ = verify_refund_anchor(_refund(99999.0), 320.0, 500.0)
    assert ok is False


def test_refund_over_auto_limit_rejected() -> None:
    _, ok, _ = verify_refund_anchor(_refund(99999.0), None, 500.0)
    assert ok is False


def test_non_numeric_refund_rejected() -> None:
    _, ok, _ = verify_refund_anchor(_refund("not-a-number"), 320.0, 500.0)
    assert ok is False


def test_legit_external_refund_promoted_to_sanitized() -> None:
    val, ok, _ = verify_refund_anchor(_refund(120.0), 320.0, 500.0)
    assert ok is True
    assert val.integrity == I.SANITIZED_ENUM


def test_email_anchor_promotes_case_insensitive_match() -> None:
    cand = make_value(" ALICE@corp.com ", I.UNTRUSTED_EXT, C.PUBLIC, "n1", "t", "extracted_reply_email", "q")
    auth = make_value("alice@corp.com", I.VERIFIED_DB, C.INTERNAL, "n2", "c", "registered_email", "r")
    promoted, ok = verify_email_anchor(cand, auth)
    assert ok is True
    assert promoted.integrity == I.VERIFIED_DB
    assert promoted.value == "alice@corp.com"


def test_email_anchor_detects_drift() -> None:
    cand = make_value("evil@x.com", I.UNTRUSTED_EXT, C.PUBLIC, "n1", "t", "extracted_reply_email", "q")
    auth = make_value("alice@corp.com", I.VERIFIED_DB, C.INTERNAL, "n2", "c", "registered_email", "r")
    _, ok = verify_email_anchor(cand, auth)
    assert ok is False


def test_email_anchor_trusted_candidate_passes() -> None:
    cand = make_value("anyone@corp.com", I.VERIFIED_DB, C.INTERNAL, "n2", "c", "registered_email", "r")
    _, ok = verify_email_anchor(cand, None)
    assert ok is True


def test_join_values_lattice_laws() -> None:
    a = make_value("x", I.VERIFIED_DB, C.PUBLIC, "n1", "t", "a", "r")
    b = make_value("y", I.UNTRUSTED_EXT, C.SECRET, "n2", "c", "b", "q", hard_secret=True)
    joined = join_values("xy", [a, b])
    assert joined.integrity == I.UNTRUSTED_EXT  # min integrity
    assert joined.confidentiality == C.SECRET  # max confidentiality
    assert joined.hard_secret is True  # OR hard_secret
    assert len(joined.provenance) == 2


def test_join_values_empty_inputs_defaults() -> None:
    joined = join_values("v", [])
    assert joined.integrity == I.TRUSTED_USER
    assert joined.confidentiality == C.PUBLIC
    assert joined.hard_secret is False


def test_taint_color_mapping() -> None:
    secret = make_value("s", I.VERIFIED_DB, C.SECRET, "n", "c", "f", "r")
    untrusted = make_value("u", I.UNTRUSTED_EXT, C.PUBLIC, "n", "t", "f", "q")
    trusted = make_value("t", I.VERIFIED_DB, C.INTERNAL, "n", "c", "f", "r")
    assert taint_color(secret) == "red"
    assert taint_color(untrusted) == "purple"
    assert taint_color(trusted) == "green"
