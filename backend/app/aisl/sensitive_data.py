"""AISL sensitive-data detection, classification routing and safe redaction.

Deterministic MVP controls. Detection results are security signals, not authorization.
NER is an injectable provider; unavailable NER is explicitly UNKNOWN. Aadhaar format/checksum
validation is not proof of issuance, activation, or identity ownership.
"""

from __future__ import annotations

import hashlib
import hmac
import math
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from enum import StrEnum
from functools import lru_cache
from typing import Any

from app.security.data_protection import Classification


class ScanStatus(StrEnum):
    COMPLETE = "COMPLETE"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True, slots=True)
class SensitiveFinding:
    kind: str
    classification: Classification
    start: int
    end: int
    masked: str
    confidence: str = "DETERMINISTIC"


@dataclass(frozen=True, slots=True)
class SensitiveScan:
    status: ScanStatus
    findings: tuple[SensitiveFinding, ...]
    ner_available: bool
    policy_version: str = "aisl-sensitive-v1"


# Luhn is for payment-card numbers only.
def luhn_valid(value: str) -> bool:
    digits = re.sub(r"[\s-]", "", value)
    if not digits.isdigit() or not 12 <= len(digits) <= 19:
        return False
    total = 0
    parity = len(digits) % 2
    for i, ch in enumerate(digits):
        n = int(ch)
        if i % 2 == parity:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


# Verhoeff multiplication/permutation/inverse tables per the published algorithm.
_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)
_INV = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)


def verhoeff_valid(value: str) -> bool:
    digits = re.sub(r"\s", "", value)
    if not re.fullmatch(r"\d{12}", digits):
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _D[c][_P[i % 8][int(ch)]]
    return c == 0


def entropy_bits(value: str) -> float:
    if not value:
        return 0.0
    from collections import Counter

    counts = Counter(value)
    n = len(value)
    return -sum((v / n) * math.log2(v / n) for v in counts.values())


_PATTERNS = [
    (
        "api_key",
        re.compile(
            r"(?i)\b(?:sk-[A-Za-z0-9_-]{16,}|sb_secret_[A-Za-z0-9_-]{12,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|(?:api[_-]?key|secret[_-]?key)\s*[:=]\s*['\"]?[A-Za-z0-9._-]{12,})"
        ),
    ),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("email", re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.I)),
    ("phone_in", re.compile(r"(?<!\d)(?:\+91[- ]?)?[6-9]\d{9}(?!\d)")),
    ("aadhaar", re.compile(r"(?<!\d)(?:\d{4}[ -]?){2}\d{4}(?!\d)")),
    ("pan", re.compile(r"(?i)(?<![A-Z0-9])[A-Z]{5}\d{4}[A-Z](?![A-Z0-9])")),
    ("upi", re.compile(r"(?i)\b[a-z0-9._-]{2,256}@[a-z][a-z0-9.-]{1,63}\b")),
    (
        "bank_account",
        re.compile(
            r"(?i)\b(?:account|a/c|bank\s*account)\s*(?:no\.?|number)?\s*[:#-]?\s*\d{9,18}\b"
        ),
    ),
    ("ifsc", re.compile(r"(?i)\b[A-Z]{4}0[A-Z0-9]{6}\b")),
    (
        "credential",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|client_secret|access_token|refresh_token|token|bearer)\s*[:=]\s*['\"]?[^\s,'\";]{6,}"
        ),
    ),
    (
        "session_cookie",
        re.compile(r"(?i)\b(?:set-cookie|cookie|sessionid|session_id|sid)\s*[:=]\s*[^\s,;]{8,}"),
    ),
    ("payment_cvv", re.compile(r"(?i)\b(?:cvv|cvc|security code)\s*[:=]?\s*\d{3,4}\b")),
    (
        "otp",
        re.compile(
            r"(?i)\b(?:(?:otp|one[- ]time password|verification code)\s*(?:is|:|=)?|(?:your|the)\s+(?:(?:login|verification|security|one[- ]time)\s+)?code\s*(?:is|:|=))\s*\d{4,8}\b"  # noqa: E501
        ),
    ),
]


def _mask(kind: str, value: str) -> str:
    if kind == "email":
        a, _, d = value.partition("@")
        return (a[:1] + "***@" + d) if a else "***"
    if kind == "pan":
        compact = re.sub(r"\s", "", value)
        return "*" * max(0, len(compact) - 4) + compact[-4:]
    if kind in {"phone_in", "aadhaar", "bank_account", "card"}:
        digits = re.sub(r"\D", "", value)
        return ("*" * max(0, len(digits) - 4)) + digits[-4:]
    return "[REDACTED]"


class LocalSpacyNER:
    """Optional local-only spaCy NER adapter; never calls hosted inference APIs."""

    def __init__(self, model_name: str):
        if not model_name or len(model_name) > 256:
            raise ValueError("a bounded local spaCy model name is required")
        try:
            import spacy  # type: ignore[import-not-found]

            self._nlp = spacy.load(model_name, disable=["parser", "tagger", "lemmatizer"])
        except Exception as exc:
            raise RuntimeError("configured local NER model is unavailable") from exc

    def __call__(self, text: str) -> Iterable[tuple[int, int, str]]:
        doc = self._nlp(text[:100_000])
        allowed = {"PERSON", "ORG", "GPE", "LOC", "FAC", "NORP"}
        return tuple(
            (ent.start_char, ent.end_char, ent.label_) for ent in doc.ents if ent.label_ in allowed
        )


@lru_cache(maxsize=1)
def configured_local_ner() -> Callable[[str], Iterable[tuple[int, int, str]]] | None:
    """Load only a preinstalled model; never download model weights at runtime."""
    import os

    model_name = os.getenv("AISL_NER_MODEL", "").strip()
    required = os.getenv("AISL_NER_REQUIRED", "false").strip().lower() in {"1", "true", "yes"}
    if not model_name:
        if required:
            raise RuntimeError("AISL_NER_REQUIRED is enabled but AISL_NER_MODEL is unset")
        return None
    return LocalSpacyNER(model_name)


class SensitiveDataDetector:
    def __init__(
        self,
        *,
        ner: Callable[[str], Iterable[tuple[int, int, str]]] | None = None,
        entropy_threshold: float = 4.2,
        entropy_min_length: int = 24,
        india_sensitive_processing_approved: bool = False,
        legal_review_reference: str | None = None,
    ):
        if india_sensitive_processing_approved and not legal_review_reference:
            raise PermissionError("documented legal review reference required")
        self.ner = ner
        self.entropy_threshold = entropy_threshold
        self.entropy_min_length = entropy_min_length
        self.india_sensitive_processing_approved = india_sensitive_processing_approved

    def scan(self, text: str) -> SensitiveScan:
        if not isinstance(text, str) or len(text) > 1_000_000:
            return SensitiveScan(ScanStatus.UNKNOWN, (), self.ner is not None)
        findings = []
        india_kinds = {"phone_in", "aadhaar", "pan", "upi", "bank_account", "ifsc"}
        for kind, pattern in _PATTERNS:
            # Minimal protective detection/masking remains enabled even before legal review;
            # no raw identifier is persisted or sent onward. Full-value processing/tokenization
            # remains separately gated by require_india_sensitive_legal_review.
            for m in pattern.finditer(text):
                value = m.group(0)
                valid = True
                if kind == "aadhaar":
                    digits = re.sub(r"\D", "", value)
                    valid = verhoeff_valid(digits)
                if kind == "upi" and value.lower().split("@", 1)[-1] in {
                    "gmail.com",
                    "yahoo.com",
                    "outlook.com",
                }:
                    continue
                if kind == "phone_in" and len(re.sub(r"\D", "", value)) not in {10, 12}:
                    continue
                if kind == "aadhaar" and not valid:
                    # Still flag Aadhaar-shaped strings, but distinguish failed checksum.
                    pass
                classification = (
                    Classification.SECRET
                    if kind
                    in {
                        "api_key",
                        "jwt",
                        "credential",
                        "session_cookie",
                        "payment_cvv",
                        "otp",
                        "aadhaar",
                        "pan",
                        "bank_account",
                    }
                    else Classification.CONFIDENTIAL
                )
                confidence = (
                    "PROTECTIVE_ONLY"
                    if kind in india_kinds and not self.india_sensitive_processing_approved
                    else "CHECKSUM_FORMAT_ONLY"
                    if kind == "aadhaar" and valid
                    else "DETERMINISTIC"
                )
                findings.append(
                    SensitiveFinding(
                        kind if valid else "aadhaar_checksum_invalid",
                        classification,
                        m.start(),
                        m.end(),
                        _mask(kind, value),
                        confidence,
                    )
                )
        # Card candidates are validated only by Luhn; never treat arbitrary digit runs as cards.
        for m in re.finditer(r"(?<!\d)(?:\d[ -]?){12,19}(?!\d)", text):
            value = m.group(0)
            if luhn_valid(value):
                findings.append(
                    SensitiveFinding(
                        "payment_card",
                        Classification.SECRET,
                        m.start(),
                        m.end(),
                        _mask("card", value),
                    )
                )
        # High entropy is a review signal only, never a standalone SECRET verdict.
        for m in re.finditer(r"(?<!\w)[A-Za-z0-9+/=_-]{24,}(?!\w)", text):
            v = m.group(0)
            if (
                len(v) >= self.entropy_min_length
                and entropy_bits(v) >= self.entropy_threshold
                and not any(f.start <= m.start() and f.end >= m.end() for f in findings)
            ):
                findings.append(
                    SensitiveFinding(
                        "high_entropy_candidate",
                        Classification.INTERNAL,
                        m.start(),
                        m.end(),
                        "[REVIEW_CANDIDATE]",
                        "HEURISTIC_ONLY",
                    )
                )
        if self.ner:
            try:
                for start, end, label in self.ner(text):
                    if 0 <= start < end <= len(text):
                        findings.append(
                            SensitiveFinding(
                                "ner_" + str(label).lower()[:32],
                                Classification.CONFIDENTIAL,
                                start,
                                end,
                                "[REDACTED]",
                                "NER",
                            )
                        )
            except Exception:
                return SensitiveScan(ScanStatus.UNKNOWN, tuple(_dedupe(findings)), True)
        return SensitiveScan(ScanStatus.COMPLETE, tuple(_dedupe(findings)), self.ner is not None)


def _dedupe(items: Iterable[Any]) -> list[Any]:
    seen: set[tuple[Any, ...]] = set()
    out: list[Any] = []
    for f in sorted(items, key=lambda x: (x.start, x.end, x.kind)):
        key = (f.kind, f.start, f.end)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def redact(text: str, scan: SensitiveScan) -> str:
    if scan.status is ScanStatus.UNKNOWN:
        return "[CONTENT WITHHELD: SECURITY SCAN UNKNOWN]"
    result = text
    for f in sorted(scan.findings, key=lambda x: x.start, reverse=True):
        result = result[: f.start] + f.masked + result[f.end :]
    return result


# Default-deny destination matrix. True means the classification may be sent there.
DESTINATION_POLICY: dict[str, dict[Classification, bool]] = {
    "llm_provider": {
        Classification.PUBLIC: True,
        Classification.INTERNAL: True,
        Classification.CONFIDENTIAL: False,
        Classification.SECRET: False,
    },
    "internal_agent": {
        Classification.PUBLIC: True,
        Classification.INTERNAL: True,
        Classification.CONFIDENTIAL: True,
        Classification.SECRET: False,
    },
    "external_api": {
        Classification.PUBLIC: True,
        Classification.INTERNAL: False,
        Classification.CONFIDENTIAL: False,
        Classification.SECRET: False,
    },
    "browser_tool": {
        Classification.PUBLIC: True,
        Classification.INTERNAL: False,
        Classification.CONFIDENTIAL: False,
        Classification.SECRET: False,
    },
    "user_response": {
        Classification.PUBLIC: True,
        Classification.INTERNAL: True,
        Classification.CONFIDENTIAL: False,
        Classification.SECRET: False,
    },
    "database": {
        Classification.PUBLIC: True,
        Classification.INTERNAL: True,
        Classification.CONFIDENTIAL: True,
        Classification.SECRET: False,
    },
    "vault": {
        Classification.PUBLIC: False,
        Classification.INTERNAL: False,
        Classification.CONFIDENTIAL: False,
        Classification.SECRET: True,
    },
    "logs": {
        Classification.PUBLIC: True,
        Classification.INTERNAL: True,
        Classification.CONFIDENTIAL: False,
        Classification.SECRET: False,
    },
    "notifications": {
        Classification.PUBLIC: True,
        Classification.INTERNAL: True,
        Classification.CONFIDENTIAL: False,
        Classification.SECRET: False,
    },
}


def destination_allowed(level: Classification, destination: str) -> bool:
    return DESTINATION_POLICY.get(destination, {}).get(Classification(level), False)


LEGAL_REVIEW_REQUIRED = True
LEGAL_REVIEW_GATE = "Aadhaar and other sensitive Indian personal-data processing is disabled until documented legal review and owner approval. Technical controls do not establish DPDP Act or other legal compliance."  # noqa: E501


# Canary values are registered as keyed fingerprints; the raw canary is never persisted here.


class CanaryTokenMonitor:
    def __init__(self, monitor_key: bytes):
        if len(monitor_key) < 32:
            raise ValueError("canary monitor key must be at least 32 bytes")
        self._key = monitor_key
        self._fingerprints: set[bytes] = set()

    def register(self, token: str) -> None:
        if not isinstance(token, str) or not re.fullmatch(r"[A-Za-z0-9_./+=:-]{8,512}", token):
            raise ValueError("canary token must be 8-512 safe token characters")
        self._fingerprints.add(hmac.new(self._key, token.encode(), hashlib.sha256).digest())

    def inspect(self, text: str) -> bool:
        if not isinstance(text, str) or not self._fingerprints:
            return False
        for candidate in re.findall(r"[\w./+=:-]{8,512}", text[:1_000_000]):
            digest = hmac.new(self._key, candidate.encode(), hashlib.sha256).digest()
            if any(hmac.compare_digest(digest, known) for known in self._fingerprints):
                return True
        return False


@lru_cache(maxsize=1)
def configured_canary_monitor() -> CanaryTokenMonitor | None:
    """Load backend-only canary configuration; raw tokens are immediately HMAC-fingerprinted."""
    import json
    import os

    raw_key = os.getenv("AISL_CANARY_HMAC_KEY", "").strip()
    raw_tokens = os.getenv("AISL_CANARY_TOKENS_JSON", "").strip()
    if not raw_key and not raw_tokens:
        return None
    if not raw_key or not raw_tokens:
        raise RuntimeError("AISL canary key and token list must be configured together")
    try:
        key = bytes.fromhex(raw_key) if len(raw_key) == 64 else raw_key.encode("utf-8")
        tokens = json.loads(raw_tokens)
    except Exception:
        raise RuntimeError("AISL canary configuration is invalid") from None
    if (
        not isinstance(tokens, list)
        or not tokens
        or any(not isinstance(t, str) or not t for t in tokens)
    ):
        raise RuntimeError("AISL canary token list must be a non-empty string array")
    monitor = CanaryTokenMonitor(key)
    for token in tokens:
        monitor.register(token)
    return monitor


_INDIA_IDENTIFIER_NAMESPACES = frozenset(
    {"aadhaar", "pan", "phone_in", "upi", "bank_account", "ifsc"}
)


def _tokenize_identifier(value: str, *, key: bytes, namespace: str) -> str:
    if len(key) < 32 or not namespace or len(namespace) > 64:
        raise ValueError("valid tokenization key and namespace required")
    digest = hmac.new(key, (namespace + "\0" + value).encode(), hashlib.sha256).hexdigest()
    return namespace + ":" + digest


def tokenize_identifier(value: str, *, key: bytes, namespace: str) -> str:
    """Tokenize non-India identifiers; India-specific namespaces require legal approval."""
    if namespace.strip().lower() in _INDIA_IDENTIFIER_NAMESPACES:
        raise PermissionError("India-specific identifier tokenization requires legal review")
    return _tokenize_identifier(value, key=key, namespace=namespace)


def tokenize_india_identifier(
    value: str, *, key: bytes, namespace: str, approved: bool, approval_reference: str | None
) -> str:
    """Tokenize an Indian identifier only after documented legal review and owner approval."""
    if namespace.strip().lower() not in _INDIA_IDENTIFIER_NAMESPACES:
        raise ValueError("namespace is not an India-specific identifier")
    require_india_sensitive_legal_review(approved=approved, approval_reference=approval_reference)
    return _tokenize_identifier(value, key=key, namespace=namespace)


def safe_log_value(text: str, detector: SensitiveDataDetector | None = None) -> str:
    """Logs only masked content; unknown scan state suppresses the entire value."""
    scanner = detector or SensitiveDataDetector()
    return redact(text, scanner.scan(text))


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


def require_india_sensitive_legal_review(*, approved: bool, approval_reference: str | None) -> None:
    if not approved or not approval_reference:
        raise PermissionError(
            "documented legal review and owner approval required before India-specific sensitive-data processing"  # noqa: E501
        )
