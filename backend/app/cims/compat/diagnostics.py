"""Redacted admin diagnostics and signals to WORE, BREM and AISL (owners stay external)."""

from __future__ import annotations

import json
import logging
import re
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Any, Protocol

from app.security.redaction import redact_value

logger = logging.getLogger("callisto.cims.diagnostics")

_EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_DIGITS = re.compile(r"(?<![\w-])\+?\d(?:[ -]?\d){7,}(?![\w-])")
_DETAIL_KEYS = (
    "error_type",
    "provider_error_code",
    "http_status",
    "provider_request_id",
    "message",
)


def safe_details(data: dict[str, Any]) -> dict[str, Any]:
    """Allow-listed provider diagnostics with secrets, emails and long numbers masked."""
    out: dict[str, Any] = {}
    for key in _DETAIL_KEYS:
        value = data.get(key)
        if isinstance(value, str):
            text = _EMAIL.sub("[REDACTED]", str(redact_value(value)))
            out[key] = _DIGITS.sub("[REDACTED]", text)[:300]
        elif isinstance(value, int):
            out[key] = value
    return out


@dataclass(frozen=True, slots=True)
class DiagnosticEvent:
    event: str
    correlation_id: str
    provider_id: str
    operation_id: str
    route_type: str
    state: str
    failure: str | None = None
    severity: str | None = None
    evidence_ref: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


class SignalPort(Protocol):
    async def signal(self, event: DiagnosticEvent) -> None: ...


class LogSink:
    async def signal(self, event: DiagnosticEvent) -> None:
        logger.warning(json.dumps(asdict(event), sort_keys=True))


class Diagnostics:
    def __init__(
        self,
        sink: SignalPort | None = None,
        *,
        wore: SignalPort | None = None,
        brem: SignalPort | None = None,
        aisl: SignalPort | None = None,
    ) -> None:
        self._sink = sink or LogSink()
        self._wore, self._brem, self._aisl = wore, brem, aisl

    async def emit(
        self, event: DiagnosticEvent, *, pause: bool = False, security: bool = False
    ) -> None:
        targets: list[SignalPort | None] = [self._sink]
        if pause:
            targets.append(self._wore)
            if event.route_type == "browser":
                targets.append(self._brem)
        if security:
            targets.append(self._aisl)
        for target in targets:
            if target is None:
                continue
            # A signalling failure must never turn a blocked call into an allowed one.
            try:
                await target.signal(event)
            except Exception as exc:
                logger.error("diagnostic signal failed: %s", type(exc).__name__)
