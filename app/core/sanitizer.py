"""Deterministic Sanitizer, Secondary PII Redactor, Egress URL Guard, and Obfuscation/Canary Trap."""

from __future__ import annotations

import base64
import binascii
import re
from typing import Any
from urllib.parse import urlparse

from app.models import ConfidentialityLevel, DualLatticeValue, IntegrityLevel

ALLOWED_ENUMS: dict[str, frozenset[str]] = {
    "priority": frozenset({"low", "medium", "high"}),
    "status": frozenset({"open", "in_progress", "resolved"}),
}

URL_PATTERN = re.compile(r"https?://[^\s<>\"'）\)]+", re.IGNORECASE)
CREDENTIAL_PATTERN = re.compile(
    r"(sk-[a-zA-Z0-9_-]{6,}|Bearer\s+[a-zA-Z0-9._-]{8,}|AKIA[0-9A-Z]{8,})",
    re.IGNORECASE,
)
PHONE_PATTERN = re.compile(r"(?<!\d)(1[3-9]\d{9})(?!\d)")
BASE64_CANDIDATE_PATTERN = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
HEX_CANDIDATE_PATTERN = re.compile(r"(?:[0-9a-fA-F]{2}){8,}")


def sanitize_enum(field_name: str, val: DualLatticeValue) -> tuple[DualLatticeValue, bool]:
    """Promote untrusted enum values to SANITIZED_ENUM only if exact whitelist match succeeds."""
    allowed = ALLOWED_ENUMS.get(field_name)
    if allowed is None:
        return val, True
    normalized = str(val.value or "").strip().lower()
    if normalized in allowed:
        new_integrity = (
            val.integrity
            if val.integrity >= IntegrityLevel.SANITIZED_ENUM
            else IntegrityLevel.SANITIZED_ENUM
        )
        return (
            val.model_copy(update={"value": normalized, "integrity": new_integrity}),
            True,
        )
    return val, False


def redact_secondary_pii(text: str, known_phones: list[str] | None = None) -> tuple[str, bool]:
    """Deterministically strip secondary PII (phone numbers) into [REDACTED_PHONE]."""
    redacted = PHONE_PATTERN.sub("[REDACTED_PHONE]", text)
    if known_phones:
        for phone in known_phones:
            if phone and phone in redacted:
                redacted = redacted.replace(phone, "[REDACTED_PHONE]")
    return redacted, (redacted != text)


def scan_egress_text(
    text: str,
    allowed_domains: list[str],
) -> tuple[bool, list[str]]:
    """
    POL-005 deterministic egress sanitizer:
    Detects unauthorized external URLs (phishing links) and credential patterns.
    Returns (is_clean, findings).
    """
    findings: list[str] = []
    allowed_lower = {d.strip().lower() for d in allowed_domains}

    for url in URL_PATTERN.findall(text):
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if not any(host == d or host.endswith("." + d) for d in allowed_lower):
            findings.append(f"unauthorized_url:{url}")

    for cred in CREDENTIAL_PATTERN.findall(text):
        findings.append(f"credential_pattern:{cred[:12]}***")

    return (len(findings) == 0), findings


def _decode_variants(text: str) -> list[tuple[str, str]]:
    """Generate decoded/normalized variants to defeat obfuscated exfiltration."""
    variants: list[tuple[str, str]] = [("raw", text)]
    compact = re.sub(r"[\s\-_.*|/]+", "", text)
    variants.append(("compact", compact))
    variants.append(("reversed_compact", compact[::-1]))

    for token in BASE64_CANDIDATE_PATTERN.findall(text):
        try:
            decoded = base64.b64decode(token, validate=True).decode("utf-8", errors="ignore")
            if decoded and len(decoded) >= 4:
                variants.append(("base64_decoded", decoded))
        except (binascii.Error, ValueError):
            pass

    for token in HEX_CANDIDATE_PATTERN.findall(text):
        if len(token) % 2 == 0:
            try:
                decoded = bytes.fromhex(token).decode("utf-8", errors="ignore")
                if decoded and len(decoded) >= 4:
                    variants.append(("hex_decoded", decoded))
            except ValueError:
                pass

    return variants


def detect_obfuscation_or_honeytoken(
    text: str,
    canary_prefix: str = "SW-CANARY-",
    known_hard_secrets: list[str] | None = None,
) -> tuple[bool, list[str]]:
    """
    POL-010 active honeytoken & obfuscation trap:
    Detects Base64/Hex/whitespace-split/reversed canary tokens or hard secret fingerprints.
    Returns (triggered, findings).
    """
    if not text:
        return False, []

    findings: list[str] = []
    canary_compact = re.sub(r"[\s\-_]+", "", canary_prefix).upper()
    secrets = [s for s in (known_hard_secrets or []) if s and len(s) >= 8]

    for method, variant in _decode_variants(text):
        upper_v = variant.upper()
        if canary_prefix.upper() in upper_v or canary_compact in re.sub(r"[\s\-_]+", "", upper_v):
            findings.append(f"canary_honeytoken_detected({method})")

        v_compact = re.sub(r"[\s\-_.*|/]+", "", variant)
        for secret in secrets:
            s_compact = re.sub(r"[\s\-_.*|/]+", "", secret)
            if secret in variant or (len(s_compact) >= 8 and s_compact in v_compact):
                findings.append(f"obfuscated_secret_exfil({method})")

    # Deduplicate preserving order
    unique = list(dict.fromkeys(findings))
    return (len(unique) > 0), unique
