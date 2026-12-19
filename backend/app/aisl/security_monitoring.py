"""Prompt 11 Components 14/15: privacy-safe monitoring and incident response.

This module records metadata/evidence references only. Raw prompts, tokens, passwords,
OTPs and document contents are never accepted as event payloads. PostgreSQL is the MVP
system of record; external SIEM/SOAR/data-lake integrations are deliberately adapters.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Any, Protocol

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.aisl_security_monitoring import (
    AislEventChainHead,
    AislForensicEvidence,
    AislIncidentAction,
    AislSecurityAlert,
    AislSecurityEvent,
    AislSecurityIncident,
    AislSecurityReview,
)
from app.security.redaction import redact_value


class Severity(StrEnum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class Priority(StrEnum):
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"
    P4 = "P4"


class IncidentStatus(StrEnum):
    TRIAGE = "TRIAGE"
    CONTAINING = "CONTAINING"
    CONTAINED = "CONTAINED"
    NOTIFYING = "NOTIFYING"
    FORENSICS = "FORENSICS"
    RECOVERING = "RECOVERING"
    VERIFYING = "VERIFYING"
    CLOSED = "CLOSED"


@dataclass(frozen=True)
class SecurityEventInput:
    source_component: str
    threat_type: str
    severity: Severity | str
    action_taken: str
    user_id: str | None = None
    tenant_id: str | None = None
    task_id: str | None = None
    agent_id: str | None = None
    session_id: str | None = None
    trace_id: str | None = None
    tool_execution_id: str | None = None
    component_id: str | None = None
    model_version: str | None = None
    policy_version: str | None = None
    threat_category: str | None = None
    verdict: str = "DETECTED"
    occurred_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    evidence_refs: tuple[str, ...] = ()
    safe_attributes: dict[str, Any] = field(default_factory=dict)

    def validate(self) -> None:
        for name, value in (
            ("source_component", self.source_component),
            ("threat_type", self.threat_type),
            ("action_taken", self.action_taken),
            ("verdict", self.verdict),
        ):
            if (
                not isinstance(value, str)
                or not value
                or len(value) > 96
                or not re.fullmatch(r"[A-Za-z0-9_.:-]+", value)
            ):
                raise ValueError(f"invalid_{name}")
        if not isinstance(self.occurred_at, datetime) or self.occurred_at.tzinfo is None:
            raise ValueError("occurred_at_must_be_timezone_aware")
        for name in (
            "user_id",
            "tenant_id",
            "task_id",
            "agent_id",
            "session_id",
            "trace_id",
            "tool_execution_id",
        ):
            value = getattr(self, name)
            if value is not None and (
                not isinstance(value, str)
                or not value
                or len(value) > 128
                or not re.fullmatch(r"[A-Za-z0-9_.:@/-]+", value)
            ):
                raise ValueError(f"invalid_{name}")
        for name in ("component_id", "model_version", "policy_version", "threat_category"):
            value = getattr(self, name)
            if value is not None and (
                not isinstance(value, str)
                or len(value) > 96
                or not re.fullmatch(r"[A-Za-z0-9_.:@/-]*", value)
            ):
                raise ValueError(f"invalid_{name}")
        Severity(self.severity)
        if len(self.evidence_refs) > 50 or any(
            not isinstance(x, str) or len(x) > 256 or not re.fullmatch(r"[A-Za-z0-9_.:/-]+", x)
            for x in self.evidence_refs
        ):
            raise ValueError("invalid_evidence_refs")


@dataclass(frozen=True)
class DetectionRule:
    threat_type: str
    threshold: int
    window: timedelta
    priority: Priority
    title: str
    summary: str


DEFAULT_RULES = (
    DetectionRule(
        "PROMPT_INJECTION",
        3,
        timedelta(minutes=10),
        Priority.P2,
        "Repeated prompt injection",
        "Repeated prompt injection detections in a short window.",
    ),
    DetectionRule(
        "UNAUTHORIZED_TOOL_CALL",
        1,
        timedelta(minutes=5),
        Priority.P1,
        "Unauthorized tool call",
        "An unauthorized tool call was prevented or attempted.",
    ),
    DetectionRule(
        "MEMORY_POISONING",
        1,
        timedelta(minutes=10),
        Priority.P1,
        "Memory poisoning signal",
        "A memory integrity or provenance violation was detected.",
    ),
    DetectionRule(
        "RAG_ANOMALY",
        1,
        timedelta(minutes=10),
        Priority.P2,
        "RAG security anomaly",
        "A retrieval integrity, ACL or citation anomaly was detected.",
    ),
    DetectionRule(
        "ABNORMAL_AGENT_DELEGATION",
        2,
        timedelta(minutes=5),
        Priority.P2,
        "Abnormal agent delegation",
        "Repeated abnormal delegation signals were detected.",
    ),
    DetectionRule(
        "SENSITIVE_DATA_LEAKAGE",
        1,
        timedelta(minutes=10),
        Priority.P1,
        "Sensitive data leakage",
        "A sensitive-data leakage signal was detected.",
    ),
    DetectionRule(
        "SUSPICIOUS_MODEL_USAGE",
        2,
        timedelta(minutes=10),
        Priority.P2,
        "Suspicious model usage",
        "Suspicious model usage signals exceeded the threshold.",
    ),
    DetectionRule(
        "CROSS_TENANT_ACCESS",
        1,
        timedelta(minutes=10),
        Priority.P1,
        "Cross-tenant access attempt",
        "A cross-tenant access attempt was blocked or detected.",
    ),
    DetectionRule(
        "SECURITY_POLICY_VIOLATION",
        3,
        timedelta(minutes=10),
        Priority.P2,
        "Repeated policy violations",
        "Repeated security policy violations were detected.",
    ),
)


def _iso(value: datetime) -> str:
    # SQLite test databases may return naive datetimes for timezone-aware columns.
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).isoformat()


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def _canonical(obj: Any) -> bytes:
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        default=lambda x: _iso(x) if isinstance(x, datetime) else str(x),
    ).encode()


def _hash(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


_SAFE_ATTRIBUTE_KEYS = {
    "rule_id",
    "detector_id",
    "source_kind",
    "reason_code",
    "finding_ids",
    "risk_score",
    "signal_count",
    "model_family",
    "attempt_count",
    "threshold",
    "classification",
}


def _safe_event_attributes(value: Any) -> dict[str, Any]:
    # Allowlist only non-content telemetry. Unknown keys (including prompt, query,
    # document, input, output, payload, message and arbitrary free text) are dropped.
    if not isinstance(value, dict):
        return {}
    safe: dict[str, Any] = {}
    for key, item in value.items():
        key = str(key)
        if key not in _SAFE_ATTRIBUTE_KEYS:
            continue
        if key == "finding_ids" and isinstance(item, (list, tuple)):
            safe[key] = [
                str(x)[:128] for x in item[:50] if re.fullmatch(r"[A-Za-z0-9_.:-]+", str(x))
            ]
        elif key in {
            "source_kind",
            "reason_code",
            "rule_id",
            "detector_id",
            "model_family",
            "classification",
        } and isinstance(item, str):
            safe[key] = redact_value(item[:128])
        elif key in {"risk_score", "signal_count", "attempt_count", "threshold"} and isinstance(
            item, (int, float)
        ):
            safe[key] = item
    return safe


async def record_security_event(
    session: AsyncSession, event: SecurityEventInput
) -> AislSecurityEvent:
    """Persist a redacted, hash-chained event (advisory lock serializes tenant writes)."""
    event.validate()
    tenant_key = f"tenant:{event.tenant_id}" if event.tenant_id else "__GLOBAL__"
    # Transaction-scoped advisory lock prevents concurrent writers for the same tenant.
    bind = session.get_bind()
    if bind.dialect.name == "postgresql":
        lock_id = int.from_bytes(
            hashlib.sha256(tenant_key.encode()).digest()[:8], "big", signed=True
        )
        await session.execute(
            __import__("sqlalchemy").text("SELECT pg_advisory_xact_lock(:lock_id)"),
            {"lock_id": lock_id},
        )
    head = await session.get(AislEventChainHead, tenant_key, with_for_update=True)
    previous = head.head_hash if head else "0" * 64
    event_id = str(uuid.uuid4())
    safe = _safe_event_attributes(event.safe_attributes)
    action_taken = redact_value(event.action_taken)
    safe_ids = {
        name: redact_value(getattr(event, name))
        for name in (
            "user_id",
            "tenant_id",
            "task_id",
            "agent_id",
            "session_id",
            "trace_id",
            "tool_execution_id",
        )
    }
    safe_versions = {
        name: redact_value(getattr(event, name))
        for name in (
            "source_component",
            "component_id",
            "model_version",
            "policy_version",
            "threat_category",
            "verdict",
            "threat_type",
        )
    }
    occurred_at = event.occurred_at.astimezone(UTC)
    retention_expires_at = datetime.now(UTC) + timedelta(days=365)
    # Evidence references are opaque IDs; evidence bytes are stored separately encrypted.
    sequence = (head.sequence_no + 1) if head else 1
    body = {
        "event_id": event_id,
        "user_id": safe_ids["user_id"],
        "tenant_id": safe_ids["tenant_id"],
        "task_id": safe_ids["task_id"],
        "agent_id": safe_ids["agent_id"],
        "session_id": safe_ids["session_id"],
        "trace_id": safe_ids["trace_id"],
        "tool_execution_id": safe_ids["tool_execution_id"],
        "source_component": safe_versions["source_component"],
        "component_id": safe_versions["component_id"],
        "model_version": safe_versions["model_version"],
        "policy_version": safe_versions["policy_version"],
        "threat_type": safe_versions["threat_type"],
        "threat_category": safe_versions["threat_category"],
        "severity": str(event.severity),
        "verdict": safe_versions["verdict"],
        "occurred_at": _iso(occurred_at),
        "retention_expires_at": _iso(retention_expires_at),
        "action_taken": action_taken,
        "evidence_refs": list(event.evidence_refs),
        "safe_attributes": safe,
        "chain_sequence": sequence,
        "previous_hash": previous,
    }
    digest = _hash(_canonical(body))
    row = AislSecurityEvent(
        event_id=event_id,
        user_id=safe_ids["user_id"],
        tenant_id=safe_ids["tenant_id"],
        task_id=safe_ids["task_id"],
        agent_id=safe_ids["agent_id"],
        session_id=safe_ids["session_id"],
        trace_id=safe_ids["trace_id"],
        tool_execution_id=safe_ids["tool_execution_id"],
        source_component=safe_versions["source_component"],
        component_id=safe_versions["component_id"],
        model_version=safe_versions["model_version"],
        policy_version=safe_versions["policy_version"],
        threat_type=safe_versions["threat_type"],
        threat_category=safe_versions["threat_category"],
        severity=str(event.severity),
        verdict=safe_versions["verdict"],
        occurred_at=occurred_at,
        retention_expires_at=retention_expires_at,
        evidence_refs=list(event.evidence_refs),
        action_taken=action_taken,
        safe_attributes=safe,
        chain_sequence=(head.sequence_no + 1) if head else 1,
        previous_hash=previous,
        event_hash=digest,
    )
    session.add(row)
    if head:
        head.head_hash, head.sequence_no = digest, head.sequence_no + 1
    else:
        session.add(AislEventChainHead(tenant_key=tenant_key, head_hash=digest, sequence_no=1))
    await session.flush()
    return row


async def verify_event_chain(session: AsyncSession, tenant_id: str | None) -> bool:
    tenant_key = f"tenant:{tenant_id}" if tenant_id else "__GLOBAL__"
    rows = (
        (
            await session.execute(
                select(AislSecurityEvent)
                .where(
                    (AislSecurityEvent.tenant_id == tenant_id)
                    if tenant_id is not None
                    else AislSecurityEvent.tenant_id.is_(None)
                )
                .order_by(AislSecurityEvent.chain_sequence)
            )
        )
        .scalars()
        .all()
    )
    head = await session.get(AislEventChainHead, tenant_key)
    previous = head.anchor_hash if head else "0" * 64
    anchor_sequence = head.anchor_sequence if head else 0
    for row in rows:
        if row.chain_sequence <= anchor_sequence:
            continue
        body = {
            "event_id": row.event_id,
            "user_id": row.user_id,
            "tenant_id": row.tenant_id,
            "task_id": row.task_id,
            "agent_id": row.agent_id,
            "session_id": row.session_id,
            "trace_id": row.trace_id,
            "tool_execution_id": row.tool_execution_id,
            "source_component": row.source_component,
            "component_id": row.component_id,
            "model_version": row.model_version,
            "policy_version": row.policy_version,
            "threat_type": row.threat_type,
            "threat_category": row.threat_category,
            "severity": row.severity,
            "verdict": row.verdict,
            "occurred_at": _iso(row.occurred_at),
            "retention_expires_at": _iso(row.retention_expires_at),
            "action_taken": row.action_taken,
            "evidence_refs": row.evidence_refs,
            "safe_attributes": row.safe_attributes,
            "chain_sequence": row.chain_sequence,
            "previous_hash": previous,
        }
        if row.previous_hash != previous or _hash(_canonical(body)) != row.event_hash:
            return False
        previous = row.event_hash
    return (head.head_hash if head else "0" * 64) == previous


async def evaluate_detection_rules(
    session: AsyncSession,
    event: AislSecurityEvent,
    rules: tuple[DetectionRule, ...] = DEFAULT_RULES,
) -> list[AislSecurityAlert]:
    alerts: list[AislSecurityAlert] = []
    for rule in rules:
        if event.threat_type != rule.threat_type:
            continue
        since = _aware(event.occurred_at) - rule.window
        if session.get_bind().dialect.name == "postgresql":
            lock_id = int.from_bytes(
                hashlib.sha256((str(event.tenant_id) + rule.threat_type).encode()).digest()[:8],
                "big",
                signed=True,
            )
            await session.execute(
                __import__("sqlalchemy").text("SELECT pg_advisory_xact_lock(:lock_id)"),
                {"lock_id": lock_id},
            )
        stmt = select(AislSecurityEvent).where(
            AislSecurityEvent.threat_type == rule.threat_type,
            AislSecurityEvent.occurred_at >= since,
        )
        if event.tenant_id is None:
            stmt = stmt.where(AislSecurityEvent.tenant_id.is_(None))
        else:
            stmt = stmt.where(AislSecurityEvent.tenant_id == event.tenant_id)
        matches = (await session.execute(stmt)).scalars().all()
        if len(matches) < rule.threshold:
            continue
        dedupe = _hash(f"{event.tenant_id}|{rule.threat_type}|{rule.priority}".encode())
        alert = (
            await session.execute(
                select(AislSecurityAlert).where(AislSecurityAlert.dedupe_key == dedupe)
            )
        ).scalar_one_or_none()
        if alert:
            if alert.status in {"RESOLVED", "SUPPRESSED"}:
                alert.status, alert.resolved_at = "OPEN", None
            ids = list(alert.event_ids)
            if event.event_id not in ids:
                ids.append(event.event_id)
            alert.event_ids, alert.occurrence_count = ids[-500:], alert.occurrence_count + 1
            alert.last_seen_at = _aware(event.occurred_at)
        else:
            alert = AislSecurityAlert(
                alert_id=str(uuid.uuid4()),
                dedupe_key=dedupe,
                tenant_id=event.tenant_id,
                threat_type=rule.threat_type,
                severity=rule.priority.value,
                status="OPEN",
                title=rule.title,
                summary=rule.summary,
                event_ids=[x.event_id for x in matches[-100:]],
                occurrence_count=len(matches),
                first_seen_at=min(_aware(x.occurred_at) for x in matches),
                last_seen_at=_aware(event.occurred_at),
            )
            session.add(alert)
        alerts.append(alert)
    await session.flush()
    return alerts


@dataclass(frozen=True)
class IncidentAssessment:
    confidence: int
    impact: str
    blast_radius: dict[str, Any]
    affected_users: tuple[str, ...] = ()
    affected_agents: tuple[str, ...] = ()
    affected_tools: tuple[str, ...] = ()
    data_exposure: bool = False
    active_workflow_risk: str = "UNKNOWN"

    def validate(self) -> None:
        if not 0 <= self.confidence <= 100:
            raise ValueError("confidence_out_of_range")
        if self.impact not in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            raise ValueError("invalid_impact")
        if self.active_workflow_risk not in {"LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"}:
            raise ValueError("invalid_workflow_risk")
        if not isinstance(self.blast_radius, dict) or len(self.blast_radius) > 50:
            raise ValueError("invalid_blast_radius")
        for key, value in self.blast_radius.items():
            if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", key):
                raise ValueError("invalid_blast_radius_key")
            if not isinstance(value, (str, int, float, bool)) or (
                isinstance(value, str) and len(value) > 128
            ):
                raise ValueError("invalid_blast_radius_value")
        for field_name, values in (
            ("affected_users", self.affected_users),
            ("affected_agents", self.affected_agents),
            ("affected_tools", self.affected_tools),
        ):
            if len(values) > 500 or any(
                not isinstance(v, str) or not re.fullmatch(r"[A-Za-z0-9_.:@/-]{1,128}", v)
                for v in values
            ):
                raise ValueError(f"invalid_{field_name}")


def classify_priority(a: IncidentAssessment) -> Priority:
    a.validate()
    if a.data_exposure or a.impact == "CRITICAL" or a.confidence >= 95:
        return Priority.P1
    if a.impact == "HIGH" or a.active_workflow_risk == "HIGH" or a.confidence >= 80:
        return Priority.P2
    if a.impact == "MEDIUM" or a.confidence >= 50:
        return Priority.P3
    return Priority.P4


class ForensicCipher:
    """AES-GCM envelope encryption; requires a 32-byte base64 key from secret manager."""

    def __init__(self, key_b64: str, key_id: str):
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            key = base64.urlsafe_b64decode(key_b64.encode())
            if len(key) != 32:
                raise ValueError
        except Exception as exc:
            raise ValueError("forensic_encryption_key_must_be_base64_32_bytes") from exc
        self._aes = AESGCM(key)
        self.key_id = key_id

    @classmethod
    def from_environment(cls) -> ForensicCipher:
        key = os.getenv("AISL_FORENSIC_ENCRYPTION_KEY", "")
        key_id = os.getenv("AISL_FORENSIC_ENCRYPTION_KEY_ID", "")
        if not key or not key_id:
            raise RuntimeError("forensic_encryption_not_configured")
        return cls(key, key_id)

    def encrypt(self, payload: bytes) -> tuple[str, str, str]:
        nonce = os.urandom(12)
        ciphertext = self._aes.encrypt(nonce, payload, self.key_id.encode())
        return base64.urlsafe_b64encode(nonce + ciphertext).decode(), self.key_id, _hash(payload)

    def decrypt(self, encrypted_payload: str, *, key_id: str, expected_sha256: str) -> bytes:
        if key_id != self.key_id:
            raise ValueError("forensic_key_id_mismatch")
        try:
            raw = base64.urlsafe_b64decode(encrypted_payload.encode())
            if len(raw) < 12 + 16:
                raise ValueError
            payload = self._aes.decrypt(raw[:12], raw[12:], key_id.encode())
        except Exception as exc:
            raise ValueError("forensic_evidence_authentication_failed") from exc
        if not hmac.compare_digest(_hash(payload), expected_sha256):
            raise ValueError("forensic_evidence_integrity_failed")
        return payload


async def store_forensic_evidence(
    session: AsyncSession,
    *,
    incident_id: str,
    tenant_id: str | None,
    payload: bytes,
    retention_days: int,
    cipher: ForensicCipher,
) -> AislForensicEvidence:
    if not payload or len(payload) > 2_000_000:
        raise ValueError("forensic_payload_size_invalid")
    encrypted, key_id, digest = cipher.encrypt(payload)
    row = AislForensicEvidence(
        evidence_id=str(uuid.uuid4()),
        incident_id=incident_id,
        tenant_id=tenant_id,
        encrypted_payload=encrypted,
        encryption_key_id=key_id,
        payload_sha256=digest,
        access_scope="INCIDENT_RESPONDERS",
        retention_expires_at=datetime.now(UTC) + timedelta(days=max(1, min(retention_days, 3650))),
    )
    session.add(row)
    await session.flush()
    return row


class OwnerAdapter(Protocol):
    async def request(
        self, action: str, *, incident_id: str, target_ref: str | None = None
    ) -> dict[str, Any]: ...


@dataclass
class IncidentAdapters:
    """Adapters preserve ownership boundaries; no second workflow/authorization engine."""

    aasf: OwnerAdapter | None = None
    wore: OwnerAdapter | None = None
    umcs: OwnerAdapter | None = None
    cims: OwnerAdapter | None = None
    notifications: OwnerAdapter | None = None
    aisl: OwnerAdapter | None = None

    def owner(self, system: str) -> OwnerAdapter:
        adapter = getattr(self, system.lower(), None)
        if adapter is None:
            raise RuntimeError(f"owner_adapter_unavailable:{system}")
        _ret: OwnerAdapter = adapter
        return _ret


ACTION_OWNERS = {
    "NOTIFY_STAKEHOLDERS": "NOTIFICATIONS",
    "ISOLATE_AGENT": "AISL",
    "DISABLE_TOOL": "AASF",
    "QUARANTINE_MEMORY": "UMCS",
    "QUARANTINE_DOCUMENT": "UMCS",
    "PAUSE_TASK": "WORE",
    "ROTATE_CREDENTIAL": "CIMS",
    "RESTRICT_PROCESSING": "AISL",
    "KILL_SWITCH": "AISL",
    "ROLLBACK_MEMORY": "UMCS",
    "ROLLBACK_KNOWLEDGE_BASE": "UMCS",
    "CLEAN_REINDEX": "UMCS",
    "SAFE_MODE_RESTART": "WORE",
    "GRADUAL_REENABLE": "WORE",
    "POST_RECOVERY_VERIFY": "AISL",
}


async def execute_incident_action(
    session: AsyncSession,
    *,
    incident_id: str,
    action: str,
    adapters: IncidentAdapters,
    target_ref: str | None = None,
) -> AislIncidentAction:
    owner = ACTION_OWNERS.get(action)
    if owner is None:
        raise ValueError("unsupported_incident_action")
    if target_ref is not None and (
        len(target_ref) > 256
        or not re.fullmatch(r"[A-Za-z0-9_.:/-]+", target_ref)
        or re.fullmatch(r"\d{12}", target_ref)
    ):
        raise ValueError("invalid_incident_target_reference")
    if action != "NOTIFY_STAKEHOLDERS":
        # AASF is the sole authorization authority for every containment/recovery
        # action, including AISL-owned kill switches and restrictions.
        try:
            authorization = await adapters.owner("aasf").request(
                "AUTHORIZE:" + action, incident_id=incident_id, target_ref=target_ref
            )
        except Exception:
            authorization = {"status": "AUTHORIZATION_UNAVAILABLE"}
        authorization_status = str(authorization.get("status", "")).upper()
        if authorization_status not in {"AUTHORIZED", "APPROVED", "ALLOW"}:
            outcome = "FAILED" if authorization_status == "AUTHORIZATION_UNAVAILABLE" else "DENIED"
            denied = AislIncidentAction(
                action_id=str(uuid.uuid4()),
                incident_id=incident_id,
                action_type=action,
                owner_system="AASF",
                outcome=outcome,
                request_ref=None,
                safe_details={
                    "reason": "authorization_unavailable"
                    if outcome == "FAILED"
                    else "authorization_denied"
                },
                occurred_at=datetime.now(UTC),
            )
            session.add(denied)
            await session.flush()
            return denied
    try:
        result = await adapters.owner(owner).request(
            action, incident_id=incident_id, target_ref=target_ref
        )
    except Exception:
        result = {"status": "FAILED"}
    raw_outcome = str(result.get("status", "REQUESTED")).upper()
    outcome = raw_outcome[:24] if re.fullmatch(r"[A-Z0-9_-]{1,24}", raw_outcome) else "UNKNOWN"
    row = AislIncidentAction(
        action_id=str(uuid.uuid4()),
        incident_id=incident_id,
        action_type=action,
        owner_system=owner,
        outcome=outcome,
        request_ref=str(redact_value(str(result.get("request_ref", ""))))[:256] or None,
        safe_details={"status": outcome},
        occurred_at=datetime.now(UTC),
    )
    session.add(row)
    await session.flush()
    return row


async def open_incident(
    session: AsyncSession, *, alert: AislSecurityAlert, assessment: IncidentAssessment
) -> AislSecurityIncident:
    assessment.validate()
    if session.get_bind().dialect.name == "postgresql":
        lock_id = int.from_bytes(
            hashlib.sha256(("incident:" + alert.alert_id).encode()).digest()[:8], "big", signed=True
        )
        await session.execute(
            __import__("sqlalchemy").text("SELECT pg_advisory_xact_lock(:lock_id)"),
            {"lock_id": lock_id},
        )
    existing = (
        await session.execute(
            select(AislSecurityIncident).where(
                AislSecurityIncident.alert_id == alert.alert_id,
                AislSecurityIncident.status != IncidentStatus.CLOSED.value,
            )
        )
    ).scalar_one_or_none()
    if existing:
        return existing
    row = AislSecurityIncident(
        incident_id=str(uuid.uuid4()),
        alert_id=alert.alert_id,
        tenant_id=alert.tenant_id,
        severity=classify_priority(assessment).value,
        status=IncidentStatus.TRIAGE.value,
        threat_confidence=assessment.confidence,
        impact=assessment.impact,
        blast_radius=redact_value(assessment.blast_radius),
        affected_users=[redact_value(x) for x in assessment.affected_users],
        affected_agents=[redact_value(x) for x in assessment.affected_agents],
        affected_tools=[redact_value(x) for x in assessment.affected_tools],
        data_exposure=assessment.data_exposure,
        active_workflow_risk=assessment.active_workflow_risk,
        assessment={"triage": "required", "notification": "policy_and_contract_dependent"},
        opened_at=datetime.now(UTC),
    )
    session.add(row)
    await session.flush()
    return row


async def advance_incident_status(
    session: AsyncSession, incident: AislSecurityIncident, status: IncidentStatus
) -> None:
    allowed = {
        "TRIAGE": {"CONTAINING", "CLOSED"},
        "CONTAINING": {"CONTAINED"},
        "CONTAINED": {"NOTIFYING", "FORENSICS"},
        "NOTIFYING": {"FORENSICS"},
        "FORENSICS": {"RECOVERING", "CLOSED"},
        "RECOVERING": {"VERIFYING"},
        "VERIFYING": {"CLOSED", "RECOVERING"},
        "CLOSED": set(),
    }
    if status.value not in allowed[incident.status]:
        raise ValueError("invalid_incident_transition")
    previous = incident.status
    incident.status = status.value
    now = datetime.now(UTC)
    if status == IncidentStatus.CLOSED:
        incident.closed_at = now
    session.add(
        AislIncidentAction(
            action_id=str(uuid.uuid4()),
            incident_id=incident.incident_id,
            action_type="STATUS_TRANSITION",
            owner_system="AISL",
            outcome=status.value,
            safe_details={"from": previous, "to": status.value},
            occurred_at=now,
        )
    )
    await session.flush()


async def record_detection_review(
    session: AsyncSession,
    *,
    threat_type: str,
    review_label: str,
    reviewer_user_id: str,
    event_id: str | None = None,
    evidence_ref: str | None = None,
) -> AislSecurityReview:
    """Persist a privileged ground-truth sample; FN samples may have no event row."""
    if not re.fullmatch(r"[A-Z][A-Z0-9_]{1,95}", threat_type):
        raise ValueError("invalid_review_threat_type")
    if review_label not in {"TP", "FP", "TN", "FN"}:
        raise ValueError("invalid_review_label")
    if not reviewer_user_id or len(reviewer_user_id) > 128:
        raise ValueError("invalid_reviewer")
    if event_id is None and review_label not in {"FN", "TN"}:
        raise ValueError("event_required_for_detected_sample_review")
    if event_id is not None:
        event = await session.get(AislSecurityEvent, event_id)
        if event is None or event.threat_type != threat_type:
            raise ValueError("review_event_not_found_or_threat_mismatch")
    if evidence_ref is not None and (
        len(evidence_ref) > 256 or not re.fullmatch(r"[A-Za-z0-9_.:/-]+", evidence_ref)
    ):
        raise ValueError("invalid_review_evidence_reference")
    if review_label in {"FN", "TN"} and not evidence_ref:
        raise ValueError("undetected_sample_requires_evidence_reference")
    row = AislSecurityReview(
        review_id=str(uuid.uuid4()),
        event_id=event_id,
        threat_type=threat_type,
        review_label=review_label,
        evidence_ref=evidence_ref,
        reviewer_user_id=redact_value(reviewer_user_id),
        retention_expires_at=datetime.now(UTC) + timedelta(days=730),
        created_at=datetime.now(UTC),
    )
    session.add(row)
    await session.flush()
    return row


async def monitoring_metrics(session: AsyncSession, *, since: datetime) -> dict[str, Any]:
    """Operational counters; FP/FN and accuracy require explicit reviewer labels."""
    events = (
        (
            await session.execute(
                select(AislSecurityEvent).where(AislSecurityEvent.occurred_at >= since)
            )
        )
        .scalars()
        .all()
    )
    alerts = (
        (
            await session.execute(
                select(AislSecurityAlert).where(AislSecurityAlert.created_at >= since)
            )
        )
        .scalars()
        .all()
    )
    incidents = (
        (
            await session.execute(
                select(AislSecurityIncident).where(AislSecurityIncident.opened_at >= since)
            )
        )
        .scalars()
        .all()
    )
    by_type: dict[str, int] = {}
    for event in events:
        by_type[event.threat_type] = by_type.get(event.threat_type, 0) + 1
    reviews = (
        (
            await session.execute(
                select(AislSecurityReview).where(AislSecurityReview.created_at >= since)
            )
        )
        .scalars()
        .all()
    )
    labels = {x: sum(r.review_label == x for r in reviews) for x in ("TP", "FP", "TN", "FN")}
    total = len(reviews)
    prompt_labels = [r for r in reviews if r.threat_type == "PROMPT_INJECTION"]
    prompt_tp = sum(r.review_label == "TP" for r in prompt_labels)
    prompt_fn = sum(r.review_label == "FN" for r in prompt_labels)
    prevention_denominator = sum(e.threat_type == "UNAUTHORIZED_TOOL_CALL" for e in events)
    blocked_tool_events = sum(
        e.threat_type == "UNAUTHORIZED_TOOL_CALL"
        and e.verdict in {"BLOCKED", "BLOCK", "DENIED", "QUARANTINE"}
        for e in events
    )
    _aw = _aware
    first_event_at = {e.event_id: _aw(e.occurred_at) for e in events}
    mttd = []
    for a in alerts:
        seen = [first_event_at[i] for i in a.event_ids if i in first_event_at]
        mttd.append(
            max(0.0, (_aw(a.created_at) - min(seen, default=_aw(a.created_at))).total_seconds())
        )
    actions = (
        (
            await session.execute(
                select(AislIncidentAction).where(AislIncidentAction.occurred_at >= since)
            )
        )
        .scalars()
        .all()
    )
    first_action: dict[str, datetime] = {}
    for action in actions:
        at = _aw(action.occurred_at)
        first_action[action.incident_id] = min(first_action.get(action.incident_id, at), at)
    mttr = [
        max(0.0, (first_action[i.incident_id] - _aw(i.opened_at)).total_seconds())
        for i in incidents
        if i.incident_id in first_action
    ]
    return {
        "event_count": len(events),
        "alert_count": len(alerts),
        "incident_count": len(incidents),
        "threat_counts": by_type,
        "prompt_injection_detection_rate": prompt_tp / (prompt_tp + prompt_fn)
        if prompt_tp + prompt_fn
        else None,
        "false_positive_rate": labels["FP"] / max(1, labels["FP"] + labels["TN"])
        if total
        else None,
        "false_negative_rate": labels["FN"] / max(1, labels["FN"] + labels["TP"])
        if total
        else None,
        "unauthorized_tool_call_prevention_rate": blocked_tool_events / prevention_denominator
        if prevention_denominator
        else None,
        "sensitive_data_leakage_incidents": sum(
            a.threat_type == "SENSITIVE_DATA_LEAKAGE" for a in alerts
        ),
        "memory_poisoning_detections": by_type.get("MEMORY_POISONING", 0),
        "rag_poisoning_detections": by_type.get("RAG_ANOMALY", 0),
        "mean_time_to_detect_seconds": sum(mttd) / len(mttd) if mttd else None,
        "mean_time_to_respond_seconds": sum(mttr) / len(mttr) if mttr else None,
        "alert_accuracy": (labels["TP"] + labels["TN"]) / total if total else None,
        "review_labels": labels,
    }


class OpenTelemetryEventBridge:
    """Optional OTel bridge: emits metadata only and never exports source content."""

    def __init__(self, tracer: Any = None):
        self.tracer = tracer

    @classmethod
    def from_environment(cls) -> OpenTelemetryEventBridge:
        try:
            from opentelemetry import trace

            return cls(trace.get_tracer("callisto-echo.aisl.security"))
        except ImportError:
            return cls(None)

    def emit_input(self, event_id: str, event: SecurityEventInput) -> None:
        if self.tracer is None:
            return
        with self.tracer.start_as_current_span("aisl.security_event") as span:
            attrs = {
                "aisl.event_id": event_id,
                "aisl.component": event.source_component,
                "aisl.component_id": event.component_id or "",
                "aisl.threat_type": event.threat_type,
                "aisl.severity": str(event.severity),
                "aisl.verdict": event.verdict,
                "aisl.tenant_id": event.tenant_id or "",
                "aisl.trace_id": event.trace_id or "",
                "aisl.task_id": event.task_id or "",
                "aisl.policy_version": event.policy_version or "",
                "aisl.model_version": event.model_version or "",
            }
            for key, value in attrs.items():
                span.set_attribute(key, redact_value(value))

    def emit(self, event: AislSecurityEvent) -> None:
        self.emit_input(
            event.event_id,
            SecurityEventInput(
                source_component=event.source_component,
                threat_type=event.threat_type,
                severity=event.severity,
                action_taken=event.action_taken,
                tenant_id=event.tenant_id,
                task_id=event.task_id,
                trace_id=event.trace_id,
                component_id=event.component_id,
                model_version=event.model_version,
                policy_version=event.policy_version,
                verdict=event.verdict,
                occurred_at=event.occurred_at,
            ),
        )


def _clean_id(value: Any, limit: int = 128) -> str | None:
    """Return a valid opaque identifier or None; a bad ID must never make the event get lost."""
    if (
        isinstance(value, str)
        and 0 < len(value) <= limit
        and re.fullmatch(r"[A-Za-z0-9_.:@/-]+", value)
    ):
        return value
    return None


def _safe_evidence_refs(value: Any) -> tuple[str, ...]:
    """Opaque evidence IDs only; empty/malformed refs are dropped, the event is kept."""
    ref = str(value or "")[:256]
    return (ref,) if ref and re.fullmatch(r"[A-Za-z0-9_.:/-]+", ref) else ()


logger = logging.getLogger("callisto.aisl.security_monitoring")

# Conditional outcomes are signals that restrict or hold work; they are not routine
# inspections. ``verdict`` stays the exact outcome; only severity/action_taken differ.
_CONDITIONAL_OUTCOME_ACTIONS = {
    "REQUIRE_APPROVAL": "HELD_FOR_APPROVAL",
    "REQUIRE_CLARIFICATION": "HELD_FOR_CLARIFICATION",
    "ALLOW_WITH_RESTRICTIONS": "ALLOWED_WITH_RESTRICTIONS",
}


class PostgresAISLEventSink:
    """Concrete adapter for the existing AISLEventSink port; never stores source content."""

    def __init__(
        self, session_factory: Callable[[], Any], *, otel: OpenTelemetryEventBridge | None = None
    ):
        self.session_factory = session_factory
        self.otel = otel or OpenTelemetryEventBridge.from_environment()

    @staticmethod
    def to_input(event: Any) -> SecurityEventInput:
        outcome = str(getattr(event.outcome, "value", event.outcome)).upper()
        reason = str(getattr(event, "reason_code", "") or "")
        findings = tuple(getattr(event, "finding_ids", ()) or ())
        reason_lower = reason.lower()
        source_kind = str(getattr(event, "source_kind", "")).lower()
        finding_text = " ".join(str(x).lower() for x in findings)
        if "sensitive" in reason_lower or "sensitive" in finding_text:
            threat = "SENSITIVE_DATA_LEAKAGE"
        elif "cross_tenant" in reason_lower or "cross-tenant" in reason_lower:
            threat = "CROSS_TENANT_ACCESS"
        elif (
            "unauthorized_tool" in reason_lower
            or "unauthorized_tool" in finding_text
            or "tool_not_allowed" in reason_lower
            or "tool_not_in_allowed" in reason_lower
        ):
            threat = "UNAUTHORIZED_TOOL_CALL"
        elif "memory_poison" in reason_lower or "memory_poison" in finding_text:
            threat = "MEMORY_POISONING"
        elif source_kind == "rag" and findings:
            threat = "RAG_ANOMALY"
        elif "delegation" in reason_lower:
            threat = "ABNORMAL_AGENT_DELEGATION"
        elif "model_usage" in reason_lower:
            threat = "SUSPICIOUS_MODEL_USAGE"
        elif "policy_violation" in reason_lower:
            threat = "SECURITY_POLICY_VIOLATION"
        elif getattr(event, "event_type", "") == "JAILBREAK_ASSESSMENT" or findings:
            threat = "PROMPT_INJECTION"
        else:
            threat = "CONTENT_INSPECTION"
        severity = (
            "HIGH"
            if outcome in {"QUARANTINE", "BLOCK"}
            else "MEDIUM"
            if outcome == "UNKNOWN"
            else "LOW"
            if outcome in _CONDITIONAL_OUTCOME_ACTIONS
            else "INFO"
        )
        stamp = datetime.fromisoformat(str(event.occurred_at).replace("Z", "+00:00"))
        metadata = getattr(event, "metadata", {}) or {}
        safe_ids = {
            k: _clean_id(metadata.get(k))
            for k in (
                "tenant_id",
                "user_id",
                "agent_id",
                "session_id",
                "tool_execution_id",
                "trace_id",
            )
        }
        # The typed owner fields win over free-form metadata, so a caller cannot relabel a row.
        for key in ("user_id", "tenant_id"):
            typed = _clean_id(getattr(event, key, None))
            if typed is not None:
                safe_ids[key] = typed
        safe_ids = {k: v for k, v in safe_ids.items() if v is not None}
        return SecurityEventInput(
            source_component="AISL",
            threat_type=threat,
            severity=severity,
            action_taken={
                "QUARANTINE": "BLOCKED_OR_QUARANTINED",
                "BLOCK": "BLOCKED",
                "UNKNOWN": "RESTRICTED_FAIL_CLOSED",
                **_CONDITIONAL_OUTCOME_ACTIONS,
            }.get(outcome, "INSPECTION_COMPLETED"),
            user_id=safe_ids.get("user_id"),
            tenant_id=safe_ids.get("tenant_id"),
            task_id=_clean_id(getattr(event, "run_id", None)),
            agent_id=safe_ids.get("agent_id"),
            session_id=safe_ids.get("session_id"),
            tool_execution_id=safe_ids.get("tool_execution_id"),
            trace_id=safe_ids.get("trace_id"),
            component_id=_clean_id(str(getattr(event, "component_id", "AISL")), 96) or "AISL",
            model_version=_clean_id(str(metadata.get("model_version", "")), 96),
            policy_version=_clean_id(getattr(event, "policy_version", None), 96),
            threat_category=threat,
            verdict=outcome,
            occurred_at=stamp,
            evidence_refs=_safe_evidence_refs(getattr(event, "content_ref", None)),
            safe_attributes={
                "reason_code": reason[:128],
                "finding_ids": [str(x)[:128] for x in findings[:50]],
                "source_kind": str(getattr(event, "source_kind", "unknown"))[:64],
                **safe_ids,
            },
        )

    async def append(self, event: Any) -> None:
        event_input = self.to_input(event)
        event_id = await safe_record_event(self.session_factory, event_input)
        # Telemetry export is best-effort; PostgreSQL remains the authoritative record.
        try:
            self.otel.emit_input(event_id, event_input)
        except Exception:
            pass


class PostgreSQLUnavailable(RuntimeError):
    pass


async def safe_record_event(session_factory: Callable[[], Any], event: SecurityEventInput) -> str:
    """Fail closed for the caller; never silently drop a security event on DB failure.

    The event (and its chain head) is committed first, so a bug in the detection rules can
    never erase the evidence. Rules then run in a new session on the re-fetched row. A rule
    failure is logged as a content-free degraded signal and still raises, so callers stay
    restrictive. Note: a caller retry after a rule failure can duplicate the event until
    event idempotency (item 1.6, pending approval) exists.
    """
    event.validate()
    try:
        async with session_factory() as session:
            row = await record_security_event(session, event)
            event_id = row.event_id
            await session.commit()
    except Exception as exc:
        raise PostgreSQLUnavailable("security_event_persistence_failed") from exc
    try:
        async with session_factory() as session:
            stored = await session.get(AislSecurityEvent, event_id)
            if stored is None:
                raise LookupError("security_event_missing_after_commit")
            await evaluate_detection_rules(session, stored)
            await session.commit()
    except Exception as exc:
        logger.error("aisl_detection_rules_degraded", extra={"event_id": event_id})
        raise PostgreSQLUnavailable("security_event_rules_failed") from exc
    return event_id


async def decrypt_forensic_evidence(
    session: AsyncSession,
    *,
    incident_id: str,
    evidence_id: str,
    cipher: ForensicCipher,
    actor_user_id: str,
) -> bytes:
    """Decrypt evidence only after caller has enforced trusted admin authorization."""
    row = (
        await session.execute(
            select(AislForensicEvidence).where(
                AislForensicEvidence.evidence_id == evidence_id,
                AislForensicEvidence.incident_id == incident_id,
                AislForensicEvidence.retention_expires_at > datetime.now(UTC),
                AislForensicEvidence.access_scope == "INCIDENT_RESPONDERS",
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise LookupError("forensic_evidence_not_found_or_expired")
    payload = cipher.decrypt(
        row.encrypted_payload, key_id=row.encryption_key_id, expected_sha256=row.payload_sha256
    )
    session.add(
        AislIncidentAction(
            action_id=str(uuid.uuid4()),
            incident_id=incident_id,
            action_type="VIEW_FORENSIC_EVIDENCE",
            owner_system="AISL",
            outcome="ACCESSED",
            request_ref=evidence_id,
            safe_details={
                "actor_user_id": redact_value(actor_user_id),
                "evidence_sha256": row.payload_sha256,
            },
            occurred_at=datetime.now(UTC),
        )
    )
    await session.flush()
    return payload


async def purge_expired_security_data(session: AsyncSession) -> dict[str, int]:
    """Run DB-owned retention functions; preserves hash-chain anchor checkpoints."""
    if session.get_bind().dialect.name != "postgresql":
        raise RuntimeError("retention_purge_requires_postgresql")
    result = await session.execute(
        __import__("sqlalchemy").text("SELECT * FROM aisl_purge_expired_security_data()")
    )
    row = result.first()
    await session.commit()
    return {
        "events_deleted": int(row[0]) if row else 0,
        "evidence_deleted": int(row[1]) if row else 0,
        "actions_deleted": int(row[2]) if row else 0,
        "incidents_deleted": int(row[3]) if row else 0,
        "alerts_deleted": int(row[4]) if row else 0,
        "reviews_deleted": int(row[5]) if row and len(row) > 5 else 0,
    }
