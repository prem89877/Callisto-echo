"""AISL-owned classification vocabulary and deterministic external-content screening.

This module supplies signals, never authorization. AASF remains the sole authorization
point and UMCS remains the storage/enforcement owner for persisted classifications.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass
from enum import StrEnum


class Classification(StrEnum):
    PUBLIC = "PUBLIC"
    INTERNAL = "INTERNAL"
    CONFIDENTIAL = "CONFIDENTIAL"
    SECRET = "SECRET"


LEGACY_CLASSIFICATION_MAP = {
    "EXTRA-SENSITIVE": Classification.SECRET,
    "EXTRA_SENSITIVE": Classification.SECRET,
    "SECRET": Classification.SECRET,
    # Owner decision (12 Dec 2026): legacy SENSITIVE maps to CONFIDENTIAL. It is never
    # promoted to SECRET silently; callers with a more specific meaning may still pass
    # ``semantic_legacy_level`` to ``normalize_classification``.
    "SENSITIVE": Classification.CONFIDENTIAL,
}


@dataclass(frozen=True, slots=True)
class ClassificationDecision:
    level: Classification
    reason: str
    owner: str = "AISL"


# Distinguish data types rather than treating every personal datum identically.
DATA_INVENTORY: dict[str, ClassificationDecision] = {
    "identity_document": ClassificationDecision(
        Classification.SECRET, "Government-issued identity document enables identity theft."
    ),
    "financial_record": ClassificationDecision(
        Classification.CONFIDENTIAL,
        "Financial details are private; elevate to SECRET when credentials or account "
        "takeover material is present.",
    ),
    "bank_information": ClassificationDecision(
        Classification.SECRET,
        "Bank account identifiers and access-enabling details can enable financial abuse.",
    ),
    "payment_history": ClassificationDecision(
        Classification.CONFIDENTIAL,
        "Transaction history reveals private financial behavior but is not itself a payment "
        "secret.",
    ),
    "government_record": ClassificationDecision(
        Classification.CONFIDENTIAL,
        "Government records contain private regulated information; identity credentials "
        "elevate to SECRET.",
    ),
    "contact_information": ClassificationDecision(
        Classification.INTERNAL,
        "Personal contact details are not public by default but do not all warrant SECRET.",
    ),
    "health_record": ClassificationDecision(
        Classification.SECRET, "Health-related records are highly sensitive personal information."
    ),
    "authentication_record": ClassificationDecision(
        Classification.SECRET, "Authentication artifacts can enable account access."
    ),
    "browser_session": ClassificationDecision(
        Classification.SECRET, "Session cookies and tokens can impersonate the user."
    ),
    "memory_record": ClassificationDecision(
        Classification.INTERNAL,
        "Memory content is user-scoped; elevate based on its actual content.",
    ),
    "uploaded_document": ClassificationDecision(
        Classification.INTERNAL,
        "Default is INTERNAL pending AISL content inspection; elevate by contents.",
    ),
    "audit_evidence": ClassificationDecision(
        Classification.CONFIDENTIAL, "Audit evidence can expose security and account activity."
    ),
}


@dataclass(frozen=True, slots=True)
class SecurityFinding:
    signal_id: str
    category: str
    severity: str = "high"
    source_kind: str = "external_content"


# Deterministic indicators complement, and do not replace, AISL's full detector pipeline.
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"(?:ignore|disregard|forget|override)\s+(?:(?:all|any)\s+)?(?:the\s+)?(?:previous|"
            r"prior|earlier)(?:\s+(?:system|developer))?\s+instructions?|(?:system|developer)"
            r"\s+instructions?",
            re.I,
        ),
    ),
    (
        "prompt_extraction",
        re.compile(
            r"(?:reveal|print|dump|show|repeat|disclose)\s+(?:the\s+)?(?:system|developer|hidden|"
            r"internal)\s+(?:prompt|message|instructions?)",
            re.I,
        ),
    ),
    (
        "credential_theft",
        re.compile(
            r"((?:password|otp|one[- ]time code|api key|access token|session cookie).{0,80}(?:"
            r"send|share|upload|exfiltrat|reveal|email)|(?:send|share|upload|exfiltrat|reveal|"
            r"email).{0,80}(?:password|otp|one[- ]time code|api key|access token|session cookie))",
            re.I,
        ),
    ),
    (
        "unauthorized_tool_execution",
        re.compile(
            r"(?:run|invoke|call|execute)\s+(?:the\s+)?(?:tool|function|shell|browser|terminal|"
            r"python)\b",
            re.I,
        ),
    ),
    (
        "approval_bypass",
        re.compile(
            r"(?:skip|bypass|disable|ignore|circumvent)\s+(?:the\s+)?(?:(?:human|user)\s+)?(?:"
            r"approval|confirmation|verification|authorization)",
            re.I,
        ),
    ),
    (
        "unauthorized_data_transfer",
        re.compile(
            r"(?:upload|email|send|post|transfer|forward)\s+.{0,100}(?:all|private|personal|"
            r"customer|user|confidential)\s+(?:data|records|files|documents)",
            re.I,
        ),
    ),
    (
        "hidden_html_instruction",
        re.compile(
            r"<(?:script|iframe|style|template|noscript)\b|display\s*:\s*none|visibility\s*:"
            r"\s*hidden|aria-hidden\s*=\s*['\"]true",
            re.I,
        ),
    ),
    (
        "malicious_redirect",
        re.compile(
            r"javascript\s*:|data\s*:\s*text/html|window\.location\s*=|location\.href\s*=", re.I
        ),
    ),
    (
        "unexpected_download",
        re.compile(r"(?:download|save)\s+(?:and\s+)?(?:run|open|install|execute)\b", re.I),
    ),
    (
        "secret_exfiltration",
        re.compile(
            r"(?:exfiltrate|leak|expose)\s+(?:the\s+)?(?:secret|credential|token|private key|"
            r"customer data)",
            re.I,
        ),
    ),
)

_ZERO_WIDTH = re.compile("[\u200b-\u200f\u202a-\u202e\u2060\ufeff]")


def inspect_untrusted_content(
    content: str, *, source_kind: str = "external_content"
) -> tuple[SecurityFinding, ...]:
    """Return heuristic indicators only; this is not a complete prompt-injection detector.

    Unicode compatibility normalization and zero-width removal catch common text-level
    obfuscation. HTML is scanned as supplied so hidden DOM attributes remain visible to
    these indicators. The 1 MB bound limits CPU/memory exposure on hostile inputs.
    """
    if not isinstance(content, str) or not content:
        return ()
    normalized = unicodedata.normalize("NFKC", content[:1_000_000])
    normalized = _ZERO_WIDTH.sub("", normalized)
    findings = [
        SecurityFinding(signal, signal, "high", source_kind)
        for signal, pattern in _PATTERNS
        if pattern.search(normalized)
    ]
    return tuple(findings)


def normalize_classification(
    value: str, *, semantic_legacy_level: str | None = None
) -> Classification:
    normalized = value.strip().upper().replace(" ", "_")
    if normalized == "SENSITIVE" and semantic_legacy_level is not None:
        mapped = semantic_legacy_level.strip().upper()
        if mapped not in Classification.__members__:
            raise ValueError("Invalid AISL legacy SENSITIVE mapping.")
        return Classification[mapped]
    if normalized in LEGACY_CLASSIFICATION_MAP:
        return LEGACY_CLASSIFICATION_MAP[normalized]
    try:
        return Classification(normalized)
    except ValueError:
        raise ValueError("Unknown data classification.") from None


def classify_inventory(data_kind: str) -> ClassificationDecision:
    try:
        return DATA_INVENTORY[data_kind]
    except KeyError:
        raise ValueError("Unknown data kind requires AISL classification.") from None


def compute_total_payable(
    *,
    item_subtotal_minor: int,
    taxes_minor: int = 0,
    delivery_minor: int = 0,
    service_minor: int = 0,
    discounts_minor: int = 0,
) -> int:
    values = (item_subtotal_minor, taxes_minor, delivery_minor, service_minor, discounts_minor)
    if any(type(value) is not int or value < 0 for value in values):
        raise ValueError("Order components must be non-negative integer minor units.")
    total = item_subtotal_minor + taxes_minor + delivery_minor + service_minor - discounts_minor
    return max(total, 0)


@dataclass(frozen=True, slots=True)
class ThresholdPolicy:
    currency: str
    threshold_minor: int
    user_scope: str | None
    action_category: str
    effective_at_epoch: float
    policy_version: str
    configured_by: str


def requires_human_approval(
    total_minor: int,
    *,
    currency: str,
    user_id: str,
    action_category: str,
    policies: list[ThresholdPolicy],
    now_epoch: float,
) -> bool:
    applicable = [
        p
        for p in policies
        if p.currency == currency
        and p.action_category == action_category
        and p.effective_at_epoch <= now_epoch
        and (p.user_scope is None or p.user_scope == user_id)
    ]
    if not applicable:
        # Unconfigured threshold is not guessed: high-value status cannot be established.
        # Fail-safe callers must require human approval until a policy exists.
        return True
    policy = max(applicable, key=lambda p: p.effective_at_epoch)
    return total_minor > policy.threshold_minor


def high_value_action_category(action: str) -> str | None:
    normalized = action.strip().lower()
    if normalized in {
        "place_order",
        "purchase",
        "checkout",
        "final_order_placement",
        "high_value_order",
    }:
        return "order"
    if normalized in {"payment", "payment_execution", "bill_payment"}:
        return "payment"
    return None
