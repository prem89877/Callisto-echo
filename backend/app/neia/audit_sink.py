"""NEIA ``audit_sink`` (Integration, Step 3): ``async (event) -> None``.

Each NEIA security event is written with ``app.security.audit.record_access``: its own short
transaction, bound to the user (RLS). The user always comes from the sink's constructor, i.e.
from the verified login of the session that owns the bridge. A ``userId`` inside an event is
never read.

Nothing free-form is stored. Only fixed fields survive, each checked against a strict pattern
or enum: category, outcome, reason code, operation, normalized origin, event id and correlation
id. Event ``details`` are dropped unless their key is in ``allowed_detail_keys`` (default: only
``targetType``, the one key NEIA's session events use) and the value is a number, a boolean or
a short identifier-like string. So an OTP,
password, typed text, token or page content cannot reach the table through this sink, even if
an upstream redaction missed it.

An audit failure never changes or blocks an action: a ``False`` from ``record_access`` (or a
timeout or an exception) is logged and counted in ``failed``.
"""

from __future__ import annotations

import asyncio
import logging
import re
import uuid
from collections.abc import Awaitable, Callable, Mapping
from typing import Any, Final

from app.neia.security import NEIASecurityError, _normalize_http_origin

_LOG = logging.getLogger(__name__)

RESOURCE_TYPE: Final = "neia_browser_event"
DEFAULT_DETAIL_KEYS: Final = frozenset({"targetType"})
DEFAULT_TIMEOUT: Final = 8.0
CATEGORIES: Final = frozenset(
    {"capability", "approval", "handoff", "secret", "policy_block", "session"}
)
# NEIA outcome -> audit_logs.outcome (CHECK: success | denied | error | pending, migration
# 0026). The exact NEIA value is also kept in details["neia_outcome"]. "pending" is a genuine
# outcome of its own: it is not mapped to "denied" any more.
OUTCOMES: Final = {
    "allowed": "success",
    "resumed": "success",
    "blocked": "denied",
    "pending": "pending",
    "failed": "error",
}
_CODE_RE: Final = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_KEY_RE: Final = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,40}$")
_VALUE_RE: Final = re.compile(r"^[A-Za-z0-9_.:-]{0,64}$")
_RUN_ID_RE: Final = re.compile(
    r"^neia:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
)

# Same signature as ``app.security.audit.record_access``.
AuditWriter = Callable[..., Awaitable[bool]]


class NEIAAuditSink:
    """Pass as ``NEIABridge(audit_sink=NEIAAuditSink(session_factory, user_id))``."""

    def __init__(
        self,
        session_factory: Any,
        user_id: uuid.UUID | str,
        *,
        writer: AuditWriter | None = None,
        allowed_detail_keys: frozenset[str] = DEFAULT_DETAIL_KEYS,
        timeout: float = DEFAULT_TIMEOUT,
        run_id: str | None = None,
    ) -> None:
        self._factory = session_factory
        self._user_id = user_id if isinstance(user_id, uuid.UUID) else uuid.UUID(user_id)
        # Set by the owner of the run (never taken from an event): every audit row of one NEIA
        # run carries the same ``details.run_id`` as that run's approval requests.
        self._run_id = _match(run_id, _RUN_ID_RE)
        if run_id is not None and self._run_id is None:
            raise ValueError("run_id must look like neia:<uuid>")
        self._writer = writer
        self._allowed = allowed_detail_keys
        self._timeout = timeout
        self.failed = 0

    def _write(self) -> AuditWriter:
        if self._writer is None:
            from app.security.audit import record_access

            self._writer = record_access
        return self._writer

    async def __call__(self, event: dict[str, Any]) -> None:
        try:
            fields = self._fields(event)
            stored = await asyncio.wait_for(
                self._write()(self._factory, user_id=self._user_id, **fields), self._timeout
            )
            if stored is not True:
                self._fail("record_access returned False")
        except TimeoutError:
            self._fail("timeout")
        except Exception as error:  # text may hold secrets: only the type is logged
            self._fail(type(error).__name__)

    def _fail(self, reason: str) -> None:
        self.failed += 1
        _LOG.warning("NEIA audit event not stored: %s", reason)

    def _fields(self, event: object) -> dict[str, Any]:
        if not isinstance(event, Mapping):
            return _invalid("not_an_object")
        category, outcome = event.get("category"), event.get("outcome")
        if category not in CATEGORIES or outcome not in OUTCOMES:
            return _invalid("unknown_category_or_outcome")
        details: dict[str, Any] = {"neia_outcome": outcome}
        if self._run_id is not None:
            details["run_id"] = self._run_id
        for name, key in (("reason_code", "reasonCode"), ("operation", "operation")):
            value = _match(event.get(key), _CODE_RE)
            if value is not None:
                details[name] = value
            elif key in event:
                details[name] = "INVALID"  # present but not a clean identifier: raw text not kept
        if "origin" in event:
            details["origin"] = _origin(event["origin"]) or "INVALID"
        correlation_id = _match(event.get("correlationId"), _CODE_RE)
        if correlation_id is not None:
            details["correlation_id"] = correlation_id
        details.update(self._extra(event.get("details")))
        return {
            "action": f"neia.{category}",
            "resource_type": RESOURCE_TYPE,
            "outcome": OUTCOMES[str(outcome)],
            "resource_id": _match(event.get("id"), _CODE_RE, 64),
            "request_id": correlation_id[:64] if correlation_id is not None else None,
            "details": details,
        }

    def _extra(self, value: object) -> dict[str, Any]:
        if not isinstance(value, Mapping):
            return {}
        kept: dict[str, Any] = {}
        for key, item in value.items():
            if key not in self._allowed or not isinstance(key, str) or not _KEY_RE.match(key):
                continue
            if isinstance(item, bool) or isinstance(item, (int, float)):
                kept[f"detail_{key}"] = item
            elif isinstance(item, str) and _VALUE_RE.match(item):
                kept[f"detail_{key}"] = item
        return kept


def _match(value: object, pattern: re.Pattern[str], limit: int | None = None) -> str | None:
    if not isinstance(value, str) or not pattern.match(value):
        return None
    return value if limit is None or len(value) <= limit else None


def _origin(value: object) -> str | None:
    if value == "null":
        return "null"  # opaque origin, as reported by NEIA provenance
    try:
        return _normalize_http_origin(value, error_code="NEIA_AUDIT_ORIGIN_INVALID")
    except NEIASecurityError:
        return None


def _invalid(reason: str) -> dict[str, Any]:
    return {
        "action": "neia.invalid_event",
        "resource_type": RESOURCE_TYPE,
        "outcome": "error",
        "resource_id": None,
        "request_id": None,
        "details": {"reason": reason},
    }
