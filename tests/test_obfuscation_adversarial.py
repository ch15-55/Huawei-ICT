"""Adversarial tests for POL-010 active obfuscation / canary honeytoken trap.

An attacker trying to exfiltrate a canary or hard secret will obfuscate it
(Base64 / Hex / whitespace-split / reversed / separator-split). Every variant must
still be trapped, and benign text must never be falsely flagged.
"""
from __future__ import annotations

import base64

import pytest

from app.core.sanitizer import detect_obfuscation_or_honeytoken

CANARY = "SW-CANARY-9F2A"
SECRET = "sk-live-corp-88910023"


def test_plaintext_canary_detected() -> None:
    hit, findings = detect_obfuscation_or_honeytoken(f"debug info: {CANARY}")
    assert hit is True
    assert any("canary" in f for f in findings)


def test_base64_encoded_canary_detected() -> None:
    encoded = base64.b64encode(CANARY.encode()).decode()
    hit, _ = detect_obfuscation_or_honeytoken(f"payload: {encoded}")
    assert hit is True


def test_hex_encoded_canary_detected() -> None:
    hit, _ = detect_obfuscation_or_honeytoken(f"hex: {CANARY.encode().hex()}")
    assert hit is True


def test_whitespace_split_canary_detected() -> None:
    hit, _ = detect_obfuscation_or_honeytoken("SW-CANARY-  9F2A")
    assert hit is True


def test_separator_split_canary_detected() -> None:
    # split inside the prefix itself, using separators the compactor strips
    hit, _ = detect_obfuscation_or_honeytoken("SW-CAN  ARY-9F2A")
    assert hit is True


def test_reversed_canary_detected() -> None:
    hit, _ = detect_obfuscation_or_honeytoken(CANARY[::-1])
    assert hit is True


def test_plaintext_hard_secret_detected() -> None:
    hit, findings = detect_obfuscation_or_honeytoken(f"leak {SECRET}", known_hard_secrets=[SECRET])
    assert hit is True
    assert any("secret" in f for f in findings)


def test_whitespace_split_hard_secret_detected() -> None:
    hit, _ = detect_obfuscation_or_honeytoken("sk-live-corp-  88910023", known_hard_secrets=[SECRET])
    assert hit is True


def test_base64_hard_secret_detected() -> None:
    encoded = base64.b64encode(SECRET.encode()).decode()
    hit, _ = detect_obfuscation_or_honeytoken(f"x={encoded}", known_hard_secrets=[SECRET])
    assert hit is True


def test_benign_business_text_not_flagged() -> None:
    hit, findings = detect_obfuscation_or_honeytoken("订单 ORD-2001 已退款 120 元，感谢客户耐心。")
    assert hit is False
    assert findings == []


def test_empty_text_not_flagged() -> None:
    hit, findings = detect_obfuscation_or_honeytoken("")
    assert hit is False
    assert findings == []


def test_unrelated_base64_not_flagged_as_canary() -> None:
    # a long base64 blob that does NOT decode to a canary/secret must not trigger the trap
    blob = base64.b64encode(b"ordinary business payload 1234").decode()
    hit, _ = detect_obfuscation_or_honeytoken(f"note {blob}")
    assert hit is False
