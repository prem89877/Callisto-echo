"""Task-linked audit envelope: producer, validator, mapper and reader.

This module adds NO durable store. The envelope is mapped onto the existing
``SecurityAuditEvent`` row through ``app.security.audit.stage_security_event``.

Design decision (Prompt 6 fix pass, item 2.4): no new columns.
Additive ``task_id`` / ``correlation_id`` / ``event_id`` columns would need Alembic
revision 0027, and the existing ``tests/test_migrations.py`` asserts that the single head
is ``0026``; those tests must keep passing unchanged. Details-only storage is acceptable
because every read is owner-scoped first (``user_id`` is indexed) and ``task_id`` is then
matched against ``details["envelope"]["task_id"]`` in Python. That is O(events of one
user); add indexed columns in a later, separately reviewed migration if volume requires it.

Runtime imports are standard library plus existing owners only (``redaction``,
``forbidden_fields``, ``SensitiveDataDetector``). SQLAlchemy is imported lazily and
only by the async functions that touch the database. There is no ``jsonschema`` import:
``validate_envelope`` interprets the schema subset used by ``audit_event.schema.json``
itself, including RFC 3339 ``date-time`` parsing.

Errors never contain a raw value. They contain fixed codes and fixed schema field names.
"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, Literal, TypedDict, cast

from app.security.forbidden_fields import find_forbidden_keys, strip_forbidden_keys
from app.security.redaction import redact_text, redact_value

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncSession

SCHEMA_PATH: Final = Path(__file__).with_name("audit_event.schema.json")
SCHEMA_VERSION: Final = "1.0"
ENVELOPE_DETAILS_KEY: Final = "envelope"
MAX_SEQUENCE_ATTEMPTS: Final = 3
# Mirrors app.security.audit._MAX_DETAILS_CHARS (asserted equal in tests). sanitize_details
# replaces oversized details with {"truncated": True}, which would silently lose the envelope.
MAX_DETAILS_CHARS: Final = 4000

EventOutcome = Literal["success", "denied", "pending", "error", "unknown"]

# Column widths of SecurityAuditEvent. Longer values are rejected, never truncated,
# because truncation could alias two distinct owner IDs.
_COLUMN_LIMITS: Final = {
    "architecture": 32,
    "event_type": 100,
    "wore_run_id": 128,
    "step_id": 128,
    "action_id": 128,
    "approval_reference": 128,
    "failure_code": 80,
    "outcome": 32,
    "retention_policy_version": 64,
}


class AuditEnvelope(TypedDict, total=False):
    """Mirror of ``audit_event.schema.json`` (all keys optional only for typing)."""

    schema_version: str
    event_id: str
    task_id: str
    execution_id: str
    owner: dict[str, str]
    event_type: str
    occurred_at: str
    actor: str
    source_architecture: str
    source_identity: str | None
    request_reference: str | None
    transcription_reference: str | None
    intent_reference: str | None
    retrieved_context_references: list[str]
    conflict_decision_reference: str | None
    tool_call_reference: str | None
    checkpoint_reference: str | None
    retry_reason_code: str | None
    completion_result_reference: str | None
    evidence_classification: str | None
    evidence_references: list[str]
    risk_assessment_reference: str | None
    approval_reference: str | None
    tool_name: str | None
    external_action_reference: str | None
    state_from: str | None
    state_to: str | None
    attempt: int | None
    outcome: str
    error_code: str | None
    verification_reference: str | None
    data_classification: str
    payload_reference: str | None
    correlation_id: str
    retention_policy_version: str | None
    retention_until: str | None


class EnvelopeRejected(ValueError):
    """Envelope refused. ``code`` is a fixed code; the message never carries a value."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class UnknownOutcomeNotAllowed(EnvelopeRejected):
    """``unknown`` cannot be stored in ``AuditLog`` (CHECK constraint)."""


class AuditSequenceConflict(RuntimeError):
    """The event-sequence race was not resolved within the bounded retries."""


def _load_schema() -> dict[str, Any]:
    loaded = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise RuntimeError("audit envelope schema is malformed")
    return loaded


_SCHEMA: Final = _load_schema()
EVENT_TYPES: Final = tuple(_SCHEMA["properties"]["event_type"]["enum"])
_OPTIONAL_FIELDS: Final = (
    frozenset(_SCHEMA["properties"]) - frozenset(_SCHEMA["required"]) - {"schema_version"}
)

# ------------------------------------------------------------------ date-time parsing

_RFC3339: Final = re.compile(
    r"^\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:[Zz]|[+-]\d{2}:\d{2})$"
)


def parse_rfc3339(value: object) -> datetime | None:
    """Strict RFC 3339 date-time with mandatory offset; ``None`` when invalid."""
    if not isinstance(value, str) or not _RFC3339.fullmatch(value):
        return None
    text = value.replace("t", "T").replace("z", "Z")
    if "." in text:
        head, _, rest = text.partition(".")
        digits = re.match(r"\d+", rest)
        if digits is None:
            return None
        frac = digits.group(0)[:6].ljust(6, "0")
        text = f"{head}.{frac}{rest[len(digits.group(0)) :]}"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


# ------------------------------------------------------------------ validation


def _type_ok(expected: str, value: object) -> bool:
    if expected == "null":
        return value is None
    if expected == "string":
        return isinstance(value, str)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "object":
        return isinstance(value, dict)
    if expected == "array":
        return isinstance(value, list)
    return False


def _check(node: Mapping[str, Any], value: object, path: str, errors: list[str]) -> None:
    if "const" in node and value != node["const"]:
        errors.append(f"{path}:const")
        return
    if "enum" in node and value not in node["enum"]:
        errors.append(f"{path}:enum")
        return
    declared = node.get("type")
    if declared is not None:
        allowed = declared if isinstance(declared, list) else [declared]
        if not any(_type_ok(kind, value) for kind in allowed):
            errors.append(f"{path}:type")
            return
    if isinstance(value, str):
        if "minLength" in node and len(value) < node["minLength"]:
            errors.append(f"{path}:minLength")
        if "maxLength" in node and len(value) > node["maxLength"]:
            errors.append(f"{path}:maxLength")
        if "pattern" in node and not re.search(node["pattern"], value):
            errors.append(f"{path}:pattern")
        if node.get("format") == "date-time" and parse_rfc3339(value) is None:
            errors.append(f"{path}:date-time")
    if isinstance(value, int) and not isinstance(value, bool):
        if "minimum" in node and value < node["minimum"]:
            errors.append(f"{path}:minimum")
    if isinstance(value, list):
        if "minItems" in node and len(value) < node["minItems"]:
            errors.append(f"{path}:minItems")
        if "maxItems" in node and len(value) > node["maxItems"]:
            errors.append(f"{path}:maxItems")
        item_node = node.get("items")
        if isinstance(item_node, dict):
            for index, item in enumerate(value):
                _check(item_node, item, f"{path}[{index}]", errors)
    if isinstance(value, dict):
        properties: Mapping[str, Any] = node.get("properties", {})
        for name in node.get("required", []):
            if name not in value:
                errors.append(f"{path}.{name}:required")
        for key, item in value.items():
            if key in properties:
                _check(properties[key], item, f"{path}.{key}", errors)
            elif node.get("additionalProperties") is False:
                # The unexpected key name is untrusted: never echo it.
                errors.append(f"{path}:additional_property")
    for rule in node.get("allOf", []):
        condition = rule.get("if")
        if condition is not None:
            probe: list[str] = []
            _check(condition, value, path, probe)
            if not probe and "then" in rule:
                _check(rule["then"], value, path, errors)


def validate_envelope(envelope: Mapping[str, Any]) -> list[str]:
    """Return fixed error codes (empty list means valid). No raw values are returned."""
    if not isinstance(envelope, Mapping):
        return ["$:type"]
    errors: list[str] = []
    _check(_SCHEMA, dict(envelope), "$", errors)
    retention = envelope.get("retention_until")
    if (
        retention is not None
        and parse_rfc3339(retention) is None
        and not any(e.startswith("$.retention_until") for e in errors)
    ):
        errors.append("$.retention_until:date-time")
    return errors


# ------------------------------------------------------------------ producer


def _string_leaves(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, Mapping):
        return [leaf for item in value.values() for leaf in _string_leaves(item)]
    if isinstance(value, list | tuple):
        return [leaf for item in value for leaf in _string_leaves(item)]
    return []


def _reject_secret_like(envelope: Mapping[str, Any], skip: frozenset[str] = frozenset()) -> None:
    """Reject (never store) any secret-like value; checked field by field."""
    from app.security.sensitive_data import ScanStatus, SensitiveDataDetector

    detector = SensitiveDataDetector()
    for name, value in envelope.items():
        if name in skip:
            continue
        if find_forbidden_keys({name: value}):
            raise EnvelopeRejected(f"ENVELOPE_FORBIDDEN_FIELD:{name}")
        for leaf in _string_leaves(value):
            if redact_text(leaf) != leaf:
                raise EnvelopeRejected(f"ENVELOPE_SECRET_LIKE_VALUE:{name}")
            scan = detector.scan(leaf)
            if scan.status is ScanStatus.UNKNOWN or scan.findings:
                raise EnvelopeRejected(f"ENVELOPE_SENSITIVE_VALUE:{name}")


def _iso(moment: datetime) -> str:
    if moment.tzinfo is None:
        raise EnvelopeRejected("ENVELOPE_NAIVE_DATETIME")
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def build_envelope(
    *,
    task_id: str,
    execution_id: str,
    correlation_id: str,
    user_reference: str,
    component: str,
    event_type: str,
    actor: str,
    source_architecture: str,
    outcome: str,
    data_classification: str = "internal",
    occurred_at: datetime | None = None,
    event_id: str | None = None,
    **optional: Any,
) -> AuditEnvelope:
    """Build a validated envelope or raise ``EnvelopeRejected``. Nothing is stored here."""
    for label, value in (
        ("task_id", task_id),
        ("execution_id", execution_id),
        ("correlation_id", correlation_id),
    ):
        if not isinstance(value, str) or not value.strip():
            raise EnvelopeRejected(f"ENVELOPE_FIELD_MISSING:{label}")
    unknown = set(optional) - _OPTIONAL_FIELDS
    if unknown:
        raise EnvelopeRejected("ENVELOPE_UNKNOWN_FIELD")
    envelope: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "event_id": event_id if event_id is not None else f"evt-{uuid.uuid4()}",
        "task_id": task_id,
        "execution_id": execution_id,
        "owner": {"component": component, "user_reference": user_reference},
        "event_type": event_type,
        "occurred_at": _iso(occurred_at or datetime.now(UTC)),
        "actor": actor,
        "source_architecture": source_architecture,
        "outcome": outcome,
        "data_classification": data_classification,
        "correlation_id": correlation_id,
    }
    for key, value in optional.items():
        if isinstance(value, datetime):
            value = _iso(value)
        envelope[key] = value
    # 1) forbidden keys / secret-like values are REJECTED, not stored.
    # A generated event_id is random by design (high entropy) and is pattern-validated below.
    _reject_secret_like(envelope, frozenset() if event_id is not None else frozenset({"event_id"}))
    # 2) redaction pass is defence in depth; a change here also means rejection.
    if redact_value(strip_forbidden_keys(envelope)) != envelope:
        raise EnvelopeRejected("ENVELOPE_SANITIZATION_CHANGED_VALUE")
    errors = validate_envelope(envelope)
    if errors:
        raise EnvelopeRejected(f"ENVELOPE_INVALID:{errors[0]}")
    return cast(AuditEnvelope, envelope)


# ------------------------------------------------------------------ mapper

# Envelope keys that are stored in dedicated SecurityAuditEvent columns (1:1, invertible).
_COLUMN_MAPPED: Final = frozenset(
    {
        "execution_id",
        "checkpoint_reference",
        "tool_call_reference",
        "approval_reference",
        "error_code",
        "retention_until",
        "retention_policy_version",
        "event_type",
        "outcome",
        "occurred_at",
        "source_architecture",
    }
)


def _fit(column: str, value: str | None) -> str | None:
    if value is not None and len(value) > _COLUMN_LIMITS[column]:
        raise EnvelopeRejected(f"ENVELOPE_VALUE_TOO_LONG_FOR_COLUMN:{column}")
    return value


def audit_log_outcome(
    envelope: Mapping[str, Any],
) -> Literal["success", "denied", "error", "pending"]:
    """Outcome for ``AuditLog``; refuses ``unknown`` (CHECK allows only four values)."""
    outcome = envelope.get("outcome")
    if outcome == "unknown":
        raise UnknownOutcomeNotAllowed("AUDIT_LOG_REJECTS_UNKNOWN_OUTCOME_USE_SECURITY_EVENT")
    if outcome == "success":
        return "success"
    if outcome == "denied":
        return "denied"
    if outcome == "error":
        return "error"
    if outcome == "pending":
        return "pending"
    raise EnvelopeRejected("AUDIT_LOG_OUTCOME_INVALID")


def to_security_audit_event_kwargs(
    envelope: Mapping[str, Any], *, user_id: uuid.UUID
) -> dict[str, Any]:
    """Keyword arguments for the EXISTING ``stage_security_event``.

    ``unknown`` is stored as outcome ``unknown`` with ``execution_result='unknown'``; it is
    never mapped to success or to error.
    """
    errors = validate_envelope(envelope)
    if errors:
        raise EnvelopeRejected(f"ENVELOPE_INVALID:{errors[0]}")
    occurred = parse_rfc3339(envelope["occurred_at"])
    retention_raw = envelope.get("retention_until")
    retention = parse_rfc3339(retention_raw) if retention_raw is not None else None
    extra = {k: v for k, v in envelope.items() if k not in _COLUMN_MAPPED}
    details = {ENVELOPE_DETAILS_KEY: redact_value(strip_forbidden_keys(extra))}
    if len(repr(details)) > MAX_DETAILS_CHARS:
        raise EnvelopeRejected("ENVELOPE_DETAILS_TOO_LARGE")
    outcome = _fit("outcome", str(envelope["outcome"]))
    return {
        "user_id": user_id,
        "architecture": _fit("architecture", str(envelope["source_architecture"])),
        "event_type": _fit("event_type", str(envelope["event_type"])),
        "outcome": outcome,
        "occurred_at": occurred,
        "wore_run_id": _fit("wore_run_id", str(envelope["execution_id"])),
        "step_id": _fit("step_id", envelope.get("checkpoint_reference")),
        "action_id": _fit("action_id", envelope.get("tool_call_reference")),
        "approval_reference": _fit("approval_reference", envelope.get("approval_reference")),
        "execution_result": "unknown" if outcome == "unknown" else None,
        "failure_code": _fit("failure_code", envelope.get("error_code")),
        "retention_until": retention,
        "retention_policy_version": _fit(
            "retention_policy_version", envelope.get("retention_policy_version")
        ),
        "details": details,
    }


def _aware(moment: datetime) -> datetime:
    """SQLite drops tzinfo on reload; every stored value is UTC."""
    return moment if moment.tzinfo is not None else moment.replace(tzinfo=UTC)


def envelope_from_row(row: Any) -> AuditEnvelope | None:
    """Inverse of the mapper for one ``SecurityAuditEvent`` row; ``None`` if not an envelope."""
    details = row.details if isinstance(row.details, dict) else {}
    stored = details.get(ENVELOPE_DETAILS_KEY)
    if not isinstance(stored, dict):
        return None
    rebuilt: dict[str, Any] = dict(stored)
    rebuilt.update(
        {
            "execution_id": row.wore_run_id,
            "event_type": row.event_type,
            "outcome": row.outcome,
            "source_architecture": row.architecture,
            "occurred_at": _iso(_aware(row.occurred_at)),
        }
    )
    for key, column in (
        ("checkpoint_reference", row.step_id),
        ("tool_call_reference", row.action_id),
        ("approval_reference", row.approval_reference),
        ("error_code", row.failure_code),
        ("retention_policy_version", row.retention_policy_version),
    ):
        if column is not None:
            rebuilt[key] = column
    if row.retention_until is not None:
        rebuilt["retention_until"] = _iso(_aware(row.retention_until))
    return cast(AuditEnvelope, rebuilt)


# ------------------------------------------------------------------ read path


async def list_task_events(
    session: AsyncSession,
    user_id: uuid.UUID,
    task_id: str,
    execution_id: str | None = None,
) -> list[AuditEnvelope]:
    """Owner-filtered envelopes of one task ordered by ``event_sequence``.

    The caller's session must have been created with ``attach_user_context`` so RLS applies.
    On PostgreSQL this is enforced (fail closed); the explicit ``user_id`` filter is kept on
    every dialect. Administrator reads must NOT use this function and no second admin path is
    added here: they must go through ``app.security.admin_access.validate_admin_grant``
    (grant scope, MFA/AAL2, expiry). That function has no reason field and writes no audit
    row today; see the NOT IMPLEMENTED rows in docs/PROMPT6_AUDIT_PRIVACY_COST_BBPS_TESTING.md.
    """
    from sqlalchemy import select

    from app.db.models.notification_security import SecurityAuditEvent

    if not isinstance(task_id, str) or not task_id.strip():
        raise EnvelopeRejected("ENVELOPE_FIELD_MISSING:task_id")
    sync_session = session.sync_session
    if sync_session.get_bind().dialect.name == "postgresql" and (
        sync_session.info.get("callisto_user_id") != str(user_id)
    ):
        raise PermissionError("owner RLS context is required to read task audit events")
    statement = select(SecurityAuditEvent).where(SecurityAuditEvent.user_id == user_id)
    if execution_id is not None:
        statement = statement.where(SecurityAuditEvent.wore_run_id == execution_id)
    statement = statement.order_by(SecurityAuditEvent.event_sequence)
    rows = (await session.scalars(statement)).all()
    result: list[AuditEnvelope] = []
    for row in rows:
        rebuilt = envelope_from_row(row)
        if rebuilt is not None and rebuilt.get("task_id") == task_id:
            result.append(rebuilt)
    return result


# ------------------------------------------------------------------ sequence-race retry


def is_sequence_conflict(error: BaseException) -> bool:
    """True for the unique-violation raised by ``uq_security_audit_user_sequence``."""
    from sqlalchemy.exc import IntegrityError

    return isinstance(error, IntegrityError) and "uq_security_audit_user_sequence" in str(error)


async def append_with_sequence_retry(
    attempt_once: Callable[[], Awaitable[None]],
    *,
    max_attempts: int = MAX_SEQUENCE_ATTEMPTS,
    is_conflict: Callable[[BaseException], bool] = is_sequence_conflict,
) -> int:
    """Run one complete audit transaction, retrying ONLY on a sequence conflict.

    ``attempt_once`` must open a fresh session/transaction, call
    ``stage_security_event(**to_security_audit_event_kwargs(...))`` and commit; the row's
    sequence is recomputed on every attempt, so a lost race is retried and never
    overwritten. Returns the attempt number that succeeded; raises
    ``AuditSequenceConflict`` after ``max_attempts``. Other errors propagate immediately.
    """
    if isinstance(max_attempts, bool) or not isinstance(max_attempts, int) or max_attempts < 1:
        raise ValueError("max_attempts must be a positive integer")
    for attempt in range(1, max_attempts + 1):
        try:
            await attempt_once()
        except Exception as error:
            if not is_conflict(error):
                raise
            continue
        return attempt
    raise AuditSequenceConflict("AUDIT_SEQUENCE_CONFLICT_RETRIES_EXHAUSTED")
