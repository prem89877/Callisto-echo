"""Browser provenance records shared by AISL and NEIA."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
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
