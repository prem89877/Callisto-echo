"""Prompt 4/5 NEIA security boundary validators.

AISL owns injection detection/classification; AASF owns authorization; CIMS owns provider
capabilities. This module validates and transports their decisions, never re-implements them.
"""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit


class NEIASecurityError(ValueError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class BrowserProvenance:
    source_id: str
    origin: str
    frame_id: str
    captured_at: str
    content_kind: str
    trust: str = "untrusted"
    taint: tuple[str, ...] = ("web-content",)


CONTENT_KINDS = frozenset({"visible_text", "accessibility", "dom_attribute", "document"})

# Human steps NEIA can verify itself in the local browser (neia/src/actions/engine.ts
# VERIFIABLE_STEPS). Any other step ("manual_review", "other", unknown text) stays a hard block.
VERIFIABLE_HUMAN_STEPS = frozenset({"captcha", "otp", "authentication"})


_LONG_SECRET_KEY_RE = re.compile(
    r"password|passwd|passphrase|secret|cookie|credential|authorization|apikey|accesskey|"
    r"privatekey|cardnumber|onetime|sessionid"
)
_SHORT_SECRET_WORDS = frozenset(
    {"otp", "pin", "cvv", "cvc", "jwt", "pwd", "passcode", "bearer", "csrf", "xsrf"}
)
_TOKEN_QUALIFIERS = frozenset(
    {
        "access", "refresh", "auth", "id", "session", "csrf", "xsrf", "bearer", "api", "secret",
        "security", "reset", "verification", "login", "oauth", "sso", "jwt",
    }
)
_BEARER_VALUE_RE = re.compile(r"\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+", re.I)
_JWT_VALUE_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
_OTP_CONTEXT_RE = re.compile(
    r"\b(otp|one[- ]time(?: (?:pass)?code)?|verification code|security code|passcode|pin|cvv|cvc)\b"
    r"([^0-9\r\n]{0,24})(\d{3,8})\b",
    re.I,
)
_INLINE_SECRET_RE = re.compile(
    r"\b(password|passwd|pwd|passcode|secret|otp|pin|cvv|cvc|api[_-]?key|"
    r"(?:access|refresh|auth|session|csrf)[_-]?token)\b(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&]+)",
    re.I,
)
_CARD_VALUE_RE = re.compile(r"\b(?:\d[ -]?){12,18}\d\b")
_COOKIE_HEADER_RE = re.compile(r"\b((?:set-)?cookie\s*:\s*)[^\r\n]+", re.IGNORECASE)
_PROSE_SECRET_RE = re.compile(
    r"\b(password|passcode)(\s+is\s+)([^\s,;&]+)", re.IGNORECASE
)


def _normalize_http_origin(raw: Any, *, error_code: str) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise NEIASecurityError(error_code)
    parsed = urlsplit(raw.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise NEIASecurityError(error_code)
    try:
        port = parsed.port
    except ValueError as error:
        raise NEIASecurityError(error_code) from error

    host = parsed.hostname.lower()
    if ":" in host:
        host = f"[{host}]"

    default_port = 80 if parsed.scheme == "http" else 443
    port_part = f":{port}" if port is not None and port != default_port else ""
    return f"{parsed.scheme}://{host}{port_part}"


def _key_words(key: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", key).lower()
    return [word for word in re.split(r"[^a-z0-9]+", spaced) if word]


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        n = ord(ch) - 48
        if alt:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alt = not alt
    return 13 <= len(digits) <= 19 and total % 10 == 0


def _is_secret_key(key: str) -> bool:
    if not key:
        return False
    if _LONG_SECRET_KEY_RE.search(re.sub(r"[^a-z0-9]", "", key.lower())):
        return True
    words = _key_words(key)
    if any(word in _SHORT_SECRET_WORDS for word in words):
        return True
    return any(
        word == "token" and (len(words) == 1 or (i > 0 and words[i - 1] in _TOKEN_QUALIFIERS))
        for i, word in enumerate(words)
    )


def _redact_string(value: str, key: str) -> str:
    code_key = any(w in {"code", "passcode"} for w in _key_words(key))
    if code_key and re.fullmatch(r"\d{4,8}", value.strip()):
        return "[REDACTED]"
    value = _COOKIE_HEADER_RE.sub(lambda m: f"{m.group(1)}[REDACTED]", value)
    value = _BEARER_VALUE_RE.sub("[REDACTED]", value)
    value = _JWT_VALUE_RE.sub("[REDACTED]", value)
    value = _INLINE_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", value)
    value = _PROSE_SECRET_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", value)
    value = _OTP_CONTEXT_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", value)
    value = _CARD_VALUE_RE.sub(
        lambda m: "[REDACTED]" if _luhn(re.sub(r"[ -]", "", m.group(0))) else m.group(0), value
    )
    return value[:2000]


def provenance_from_wire(value: Mapping[str, Any]) -> BrowserProvenance:
    """Normalize browser provenance; content itself is deliberately not accepted here."""
    if not isinstance(value, Mapping):
        raise NEIASecurityError("NEIA_PROVENANCE_INVALID")
    taint = value.get("taint", ["web-content"])
    if not isinstance(taint, list) or not all(isinstance(item, str) for item in taint):
        raise NEIASecurityError("NEIA_PROVENANCE_TAINT_INVALID")
    # An opaque origin is accepted only when the producer says so explicitly.
    if value.get("origin") == "null" and "opaque-origin" in taint:
        normalized_origin = "null"
    else:
        normalized_origin = _normalize_http_origin(
            value.get("origin"), error_code="NEIA_PROVENANCE_ORIGIN_INVALID"
        )
    content_kind = value.get("content_kind")
    if content_kind not in CONTENT_KINDS:
        raise NEIASecurityError("NEIA_PROVENANCE_KIND_INVALID")
    if value.get("trust", "untrusted") != "untrusted":
        raise NEIASecurityError("NEIA_PROVENANCE_TRUST_INVALID")

    source_id = "" if value.get("source_id") is None else str(value.get("source_id"))[:128]
    frame_id = "" if value.get("frame_id") is None else str(value.get("frame_id"))[:256]
    captured_at = "" if value.get("captured_at") is None else str(value.get("captured_at"))[:64]

    return BrowserProvenance(
        source_id=source_id,
        origin=normalized_origin,
        frame_id=frame_id,
        captured_at=captured_at,
        content_kind=content_kind,
        taint=tuple(sorted(set(taint) | {"web-content"})),
    )


def validate_cims_decision(
    decision: Mapping[str, Any],
    *,
    origin: str,
    operation: str,
    expected_route: str = "browser",
    allow_verifiable_human_steps: bool = False,
) -> None:
    """Fail closed when CIMS has no current reviewed permission for this exact operation.

    ``human_steps`` normally deny (``CIMS_HUMAN_STEP_REQUIRED``). With
    ``allow_verifiable_human_steps=True`` (the bridge sets it) a decision whose steps are ONLY
    ``captcha``, ``otp`` or ``authentication`` passes THIS validator so that it can reach the
    TypeScript engine. Every other check above still applies, and the engine then refuses the
    action with ``human_step_required`` until a local handoff has verified every listed step
    (``assertCapability`` in neia/src/security.ts). Anything else in ``human_steps`` denies here.
    """
    if not isinstance(decision, Mapping):
        raise NEIASecurityError("CIMS_CAPABILITY_MISSING")
    if not isinstance(operation, str) or not operation.strip():
        raise NEIASecurityError("CIMS_OPERATION_BLOCKED")

    expected = _normalize_http_origin(origin, error_code="CIMS_REVIEW_REQUIRED")
    decision_origin = _normalize_http_origin(
        decision.get("origin"), error_code="CIMS_REVIEW_REQUIRED"
    )
    if decision_origin != expected or decision.get("review_status") != "reviewed":
        raise NEIASecurityError("CIMS_REVIEW_REQUIRED")

    automation = decision.get("automation")
    route = decision.get("route")
    # Anything but an explicit "allowed" (prohibited, manual_only, restricted, unknown) is manual.
    if automation != "allowed" or route not in {"api", "browser"}:
        raise NEIASecurityError("CIMS_MANUAL_REQUIRED")
    if route != expected_route:
        code = "CIMS_ROUTE_NOT_BROWSER" if expected_route == "browser" else "CIMS_ROUTE_NOT_API"
        raise NEIASecurityError(code)

    allowed = decision.get("allowed_operations", [])
    restricted = decision.get("restricted_operations", [])
    if not isinstance(allowed, (list, tuple)) or not isinstance(restricted, (list, tuple)):
        raise NEIASecurityError("CIMS_OPERATION_BLOCKED")
    if operation not in allowed or operation in restricted:
        raise NEIASecurityError("CIMS_OPERATION_BLOCKED")
    human_steps = decision.get("human_steps", [])
    if not isinstance(human_steps, (list, tuple)):
        raise NEIASecurityError("CIMS_HUMAN_STEP_REQUIRED")
    if human_steps and not (
        allow_verifiable_human_steps
        and all(isinstance(step, str) and step in VERIFIABLE_HUMAN_STEPS for step in human_steps)
    ):
        raise NEIASecurityError("CIMS_HUMAN_STEP_REQUIRED")


def validate_aasf_receipt(
    receipt: Mapping[str, Any], request: Mapping[str, Any], *, verified: bool
) -> None:
    """Only an upstream AASF verifier can set verified=True; NEIA cannot mint receipts."""
    if not isinstance(receipt, Mapping) or not isinstance(request, Mapping):
        raise NEIASecurityError("AASF_RECEIPT_INVALID")
    if not verified or receipt.get("decision") != "approved":
        raise NEIASecurityError("AASF_APPROVAL_DENIED")

    req_id = request.get("request_id")
    target_fp = request.get("target_fingerprint")
    if (
        not isinstance(req_id, str)
        or not req_id.strip()
        or not isinstance(target_fp, str)
        or not target_fp.strip()
    ):
        raise NEIASecurityError("AASF_RECEIPT_MISMATCH")
    if receipt.get("request_id") != req_id or receipt.get("target_fingerprint") != target_fp:
        raise NEIASecurityError("AASF_RECEIPT_MISMATCH")

    auth_ref = receipt.get("authorization_ref")
    if not isinstance(auth_ref, str) or not auth_ref.strip():
        raise NEIASecurityError("AASF_RECEIPT_INVALID")

    expires = receipt.get("expires_at")
    if not isinstance(expires, str) or not expires.strip():
        raise NEIASecurityError("AASF_RECEIPT_INVALID")
    try:
        expiry = datetime.fromisoformat(expires.strip().replace("Z", "+00:00"))
    except ValueError as error:
        raise NEIASecurityError("AASF_RECEIPT_INVALID") from error
    if expiry.tzinfo is None or expiry.utcoffset() is None:
        raise NEIASecurityError("AASF_RECEIPT_INVALID")
    if expiry <= datetime.now(UTC):
        raise NEIASecurityError("AASF_APPROVAL_EXPIRED")


def redact_security_payload(value: Any, key: str = "", _seen: set[int] | None = None) -> Any:
    """Redact sensitive fields recursively; network bodies should not be passed at all."""
    if _is_secret_key(key):
        return "[REDACTED]"
    if isinstance(value, str):
        return _redact_string(value, key)
    if isinstance(value, BaseException):
        return {"name": type(value).__name__, "message": _redact_string(str(value), "")}
    if isinstance(value, (dict, list, tuple)):
        seen = _seen if _seen is not None else set()
        obj_id = id(value)
        if obj_id in seen:
            return "[CIRCULAR]"
        seen.add(obj_id)
        try:
            if isinstance(value, dict):
                return {
                    name: redact_security_payload(item, str(name), seen)
                    for name, item in value.items()
                }
            return [redact_security_payload(item, "", seen) for item in value]
        finally:
            seen.remove(obj_id)
    return value
