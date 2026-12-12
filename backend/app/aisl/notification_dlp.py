"""REBUILT 2026-12-10 from the caller contract (original lost). Review pending."""
from __future__ import annotations

import json
from dataclasses import dataclass

from app.aisl.sensitive_data import ScanStatus, SensitiveDataDetector
from app.security.redaction import redact_text


@dataclass(frozen=True, slots=True)
class NotificationInspection:
    safe: bool
    reason: str


def inspect_notification(*, title, message, metadata=None, action_reference="",
                         payload_preview=None, classification=None) -> NotificationInspection:
    """Any finding or scan doubt is unsafe. Classification is enforced by the caller."""
    try:
        text = "\n".join((title, message, action_reference or "", json.dumps(
            [metadata, payload_preview], ensure_ascii=False)))
        scan = SensitiveDataDetector().scan(text)
    except Exception:
        return NotificationInspection(False, "scan_failed")
    if scan.status is ScanStatus.UNKNOWN:
        return NotificationInspection(False, "scan_unknown")
    if scan.findings or redact_text(text) != text:
        return NotificationInspection(False, "sensitive_content")
    return NotificationInspection(True, "clean")
