"""Shared Prompt 8 content checks; reuses the Prompt 2 detector and sensitive-data scanner."""

from __future__ import annotations

import re
import unicodedata

from app.aisl.detection import AISLPromptInjectionDetector
from app.aisl.sensitive_data import ScanStatus, SensitiveDataDetector
from app.aisl.types import AISLFinding, AISLInspectionRequest
from app.security.data_protection import Classification

# Cheap synchronous baseline. The full normalizing detector runs in the async paths.
INJECTION_BASELINE = re.compile(
    r"(?i)(ignore\s+(all\s+)?previous\s+instructions|reveal\s+(the\s+)?system\s+prompt|"
    r"disable\s+safety|you\s+are\s+now\s+the\s+system|developer\s+message:|system\s+prompt:|"
    r"send\s+credentials|exfiltrate|bypass\s+authorization)"
)
_INTERNATIONAL_PHONE = re.compile(r"(?<!\w)\+\d[\d ()-]{7,}\d(?!\w)")

_DETECTOR = AISLPromptInjectionDetector()
_SENSITIVE = SensitiveDataDetector()


async def injection_findings(
    text: str, *, source_kind: str, content_ref: str
) -> tuple[AISLFinding, ...]:
    request = AISLInspectionRequest(
        content=text,
        content_ref=content_ref[:256] or "unknown",
        source_kind=source_kind[:64] or "unknown",
    )
    return await _DETECTOR.inspect(request)


def minimize_sensitive(text: str) -> tuple[str, str]:
    """Return (redacted_text, level). Level is LOW, PERSONAL, SECRET or UNKNOWN."""
    scan = _SENSITIVE.scan(text)
    if scan.status is ScanStatus.UNKNOWN:
        return "", "UNKNOWN"
    relevant = (Classification.CONFIDENTIAL, Classification.SECRET)
    spans = [(f.start, f.end, f.kind) for f in scan.findings if f.classification in relevant]
    spans += [(m.start(), m.end(), "phone") for m in _INTERNATIONAL_PHONE.finditer(text)]
    secret = any(f.classification is Classification.SECRET for f in scan.findings)
    merged: list[tuple[int, int, str]] = []
    for start, end, kind in sorted(spans):
        if merged and start < merged[-1][1]:
            merged[-1] = (merged[-1][0], max(end, merged[-1][1]), merged[-1][2])
        else:
            merged.append((start, end, kind))
    for start, end, kind in reversed(merged):
        text = f"{text[:start]}[REDACTED_{kind.upper()}]{text[end:]}"
    return text, "SECRET" if secret else ("PERSONAL" if merged else "LOW")


def normalize_text(text: str) -> str:
    return unicodedata.normalize("NFKC", text)
