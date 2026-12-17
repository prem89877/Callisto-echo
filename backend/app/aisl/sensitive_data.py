"""Compatibility re-export: the detector lives in ``app.security.sensitive_data``."""

from typing import Any

from app.security.data_protection import Classification
from app.security.sensitive_data import (
    DESTINATION_POLICY,
    LEGAL_REVIEW_GATE,
    LEGAL_REVIEW_REQUIRED,
    CanaryTokenMonitor,
    LocalSpacyNER,
    ScanStatus,
    SensitiveDataDetector,
    SensitiveFinding,
    SensitiveScan,
    configured_canary_monitor,
    configured_local_ner,
    destination_allowed,
    entropy_bits,
    luhn_valid,
    redact,
    require_india_sensitive_legal_review,
    safe_log_value,
    tokenize_identifier,
    tokenize_india_identifier,
    verhoeff_valid,
)


def generic_notification_copy(
    *,
    title: str,
    message: str,
    metadata: dict | None = None,
    action_reference: str = "",
    payload_preview: Any = None,
    classification: Classification = Classification.INTERNAL,
) -> tuple[str, str]:
    """Only PUBLIC/INTERNAL notification text may be shown; all other cases are generic."""
    generic = ("Security update", "Open the app to review a security-related update.")
    try:
        from app.aisl.notification_dlp import inspect_notification

        result = inspect_notification(
            title=title,
            message=message,
            metadata=metadata,
            action_reference=action_reference,
            payload_preview=payload_preview,
            classification=classification,
        )
        safe = result.safe is True
    except Exception:
        # Scanner missing or failing is an unknown result: never show the original text.
        return generic
    if not safe or not destination_allowed(classification, "notifications"):
        return generic
    return (title[:80], message[:240])


__all__ = [
    "CanaryTokenMonitor",
    "DESTINATION_POLICY",
    "LEGAL_REVIEW_GATE",
    "LEGAL_REVIEW_REQUIRED",
    "LocalSpacyNER",
    "ScanStatus",
    "SensitiveDataDetector",
    "SensitiveFinding",
    "SensitiveScan",
    "configured_canary_monitor",
    "configured_local_ner",
    "destination_allowed",
    "entropy_bits",
    "generic_notification_copy",
    "luhn_valid",
    "redact",
    "require_india_sensitive_legal_review",
    "safe_log_value",
    "tokenize_identifier",
    "tokenize_india_identifier",
    "verhoeff_valid",
]
