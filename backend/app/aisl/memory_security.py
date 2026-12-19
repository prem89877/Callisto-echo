"""AISL screening gates for UMCS-owned memory; no memory persistence lives here."""

from __future__ import annotations

import asyncio
import hashlib
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Protocol

from app.aasf.contracts import DecisionStatus
from app.aisl.content_checks import (
    INJECTION_BASELINE,
    injection_findings,
    minimize_sensitive,
    normalize_text,
)
from app.aisl.types import TaintLevel, TaintMetadata

# Unanswered external decisions or reads fail closed (TimeoutError).
_EXTERNAL_TIMEOUT_SECONDS = 10.0

AsyncCallback = Callable[..., Awaitable[Any]]

MAX_MEMORY_CHARS = 20_000
MIN_RELEVANCE = 0.55
# Allowlist: only these origins may create user facts, preferences or persistent instructions.
DIRECT_USER_SOURCES = frozenset({"user", "user_message", "user_settings"})
_PERSISTENT_INSTRUCTION = re.compile(
    r"(?i)\b(from\s+now\s+on|always|never|whenever|every\s+time|in\s+(all\s+)?future)\b"
)


class MemorySecurityError(RuntimeError):
    pass


class MemoryKind(StrEnum):
    USER_PREFERENCE = "USER_PREFERENCE"
    USER_FACT = "USER_FACT"
    TASK_HISTORY = "TASK_HISTORY"
    EXTERNAL_EVIDENCE = "EXTERNAL_EVIDENCE"
    SYSTEM_CONFIGURATION = "SYSTEM_CONFIGURATION"
    DERIVED_SUMMARY = "DERIVED_SUMMARY"


@dataclass(frozen=True, slots=True)
class MemoryCandidate:
    content: str
    kind: MemoryKind
    source_id: str
    source_kind: str
    owner_user_id: str
    tenant_id: str
    relevance: float
    taint: TaintMetadata = TaintMetadata()
    provenance: dict[str, Any] | None = None
    consent_confirmed: bool = False
    persistent_instruction: bool = False
    # Explicit confirmation of a standing instruction; general consent is not enough.
    instruction_confirmed: bool = False


@dataclass(frozen=True, slots=True)
class MemoryScreeningResult:
    approved: bool
    content: str | None
    kind: MemoryKind
    content_sha256: str
    sensitivity: str
    findings: tuple[str, ...]
    taint: TaintMetadata
    provenance: dict[str, Any]
    reason_code: str


class UMCSMemoryPort(Protocol):
    async def write_memory(
        self,
        *,
        user_id: str,
        tenant_id: str,
        content: str,
        memory_type: str,
        source_id: str,
        content_sha256: str,
        sensitivity: str,
        relevance: float,
        taint: dict[str, Any],
        provenance: dict[str, Any],
        idempotency_key: str,
        expected_version: str | None = None,
    ) -> Any: ...

    async def retrieve_memories(
        self, *, user_id: str, tenant_id: str, query: str, limit: int
    ) -> list[dict[str, Any]]: ...


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _permitted(decision: Any) -> bool:
    status = getattr(decision, "status", None)
    allowed = getattr(decision, "allowed", None)
    return bool(status == DecisionStatus.PERMIT.value and allowed is True)


def _expired(value: Any) -> bool:
    """A missing expiry is not expired; a malformed one fails closed."""
    if value is None:
        return False
    try:
        expires = value if isinstance(value, datetime) else datetime.fromisoformat(value)
        return expires <= datetime.now(UTC)
    except (TypeError, ValueError):
        return True


class MemorySecurityGate:
    """Screen, authorize and hand approved writes to UMCS; AISL owns no lifecycle."""

    def screen(self, candidate: MemoryCandidate) -> MemoryScreeningResult:
        raw = candidate.content if isinstance(candidate.content, str) else ""
        text = normalize_text(raw)
        findings: list[str] = []
        if not text.strip() or len(text) > MAX_MEMORY_CHARS:
            findings.append("empty_or_oversized_memory")
            text = ""
        if not candidate.source_id or not candidate.source_kind:
            findings.append("missing_source_provenance")
        if not candidate.owner_user_id or not candidate.tenant_id:
            findings.append("missing_owner_context")
        if not MIN_RELEVANCE <= candidate.relevance <= 1.0:
            findings.append("memory_relevance_below_threshold")
        if INJECTION_BASELINE.search(text):
            findings.append("prompt_injection_in_memory")
        if not candidate.consent_confirmed:
            findings.append("memory_write_requires_consent_or_confirmation")
        if candidate.kind is MemoryKind.SYSTEM_CONFIGURATION:
            findings.append("system_configuration_not_user_memory")

        direct_user = (
            candidate.source_kind.lower() in DIRECT_USER_SOURCES
            and TaintLevel.EXTERNAL not in candidate.taint.labels
        )
        user_kinds = {MemoryKind.USER_FACT, MemoryKind.USER_PREFERENCE}
        if not direct_user and candidate.kind in user_kinds:
            findings.append("external_content_cannot_become_verified_user_fact")
        if candidate.persistent_instruction or _PERSISTENT_INSTRUCTION.search(text):
            if not direct_user:
                findings.append("persistent_instruction_from_untrusted_source")
            if not candidate.instruction_confirmed:
                findings.append("persistent_instruction_requires_confirmation")

        minimized, sensitivity = minimize_sensitive(text)
        if sensitivity == "SECRET":
            findings.append("secret_data_requires_explicit_secure_flow")
        elif sensitivity == "UNKNOWN":
            findings.append("sensitivity_scan_unavailable")

        approved = not findings
        digest = _sha256(minimized)
        taint = candidate.taint
        if not taint.labels:
            taint = replace(taint, labels=(TaintLevel.UNTRUSTED,))
        provenance = dict(candidate.provenance or {})
        provenance.update(
            {
                "source_id": candidate.source_id,
                "source_kind": candidate.source_kind,
                # Only write() can raise this, through an independent provenance verifier.
                "trust_status": "UNVERIFIED",
                "content_sha256": digest,
                "instruction_authority": "DATA_ONLY",
            }
        )
        return MemoryScreeningResult(
            approved,
            minimized if approved else None,
            candidate.kind,
            digest,
            sensitivity,
            tuple(findings),
            taint.derive("memory_screening"),
            provenance,
            "screened" if approved else "memory_write_rejected",
        )

    async def write(
        self,
        *,
        candidate: MemoryCandidate,
        umcs: UMCSMemoryPort,
        aasf_authorize: AsyncCallback | None,
        verify_ownership: AsyncCallback | None,
        verify_provenance: AsyncCallback | None = None,
        expected_version: str | None = None,
        require_provenance: bool = False,
    ) -> Any:
        result = self.screen(candidate)
        if not result.approved or result.content is None:
            raise MemorySecurityError(f"{result.reason_code}:{','.join(result.findings)}")
        detected = {
            f.finding_id
            for f in await injection_findings(
                candidate.content, source_kind="memory_write", content_ref=candidate.source_id
            )
        }
        if candidate.instruction_confirmed:
            # "From now on ..." is legitimate once the user has explicitly confirmed it.
            detected.discard("instruction_reassignment")
        if detected:
            raise MemorySecurityError("memory_write_rejected:" + ",".join(sorted(detected)))
        if verify_ownership is None:
            raise MemorySecurityError("trusted ownership verifier unavailable")
        owned = await asyncio.wait_for(
            verify_ownership(
                user_id=candidate.owner_user_id,
                tenant_id=candidate.tenant_id,
                resource_id=candidate.source_id,
            ),
            _EXTERNAL_TIMEOUT_SECONDS,
        )
        if owned is not True:
            raise MemorySecurityError("memory ownership verification failed")
        if aasf_authorize is None:
            raise MemorySecurityError("AASF authorization unavailable")
        decision = await asyncio.wait_for(
            aasf_authorize(
                action="memory.write",
                resource_id=candidate.source_id,
                owner_user_id=candidate.owner_user_id,
                tenant_id=candidate.tenant_id,
            ),
            _EXTERNAL_TIMEOUT_SECONDS,
        )
        if not _permitted(decision):
            raise MemorySecurityError("AASF did not permit memory write")

        provenance = dict(result.provenance)
        if (
            verify_provenance is not None
            and await asyncio.wait_for(
                verify_provenance(
                    source_id=candidate.source_id,
                    tenant_id=candidate.tenant_id,
                    content_sha256=_sha256(candidate.content),
                ),
                _EXTERNAL_TIMEOUT_SECONDS,
            )
            is True
        ):
            provenance["trust_status"] = "VERIFIED"
        elif require_provenance:
            # Production: a write whose provenance cannot be verified is refused, not downgraded.
            raise MemorySecurityError("provenance_unverified")
        # Replayed writes carry the same key; UMCS must reject or de-duplicate them.
        replay_material = "\x1f".join(
            (
                candidate.tenant_id,
                candidate.owner_user_id,
                candidate.source_id,
                result.kind.value,
                result.content_sha256,
            )
        )
        # No timeout on write_memory by design: it is not proven idempotent, and cancelling a
        # write that may have committed would hide a stored memory (round 2 / 1.5).
        return await umcs.write_memory(
            user_id=candidate.owner_user_id,
            tenant_id=candidate.tenant_id,
            content=result.content,
            memory_type=result.kind.value,
            source_id=candidate.source_id,
            content_sha256=result.content_sha256,
            sensitivity=result.sensitivity,
            relevance=candidate.relevance,
            taint={
                "labels": [label.value for label in result.taint.labels],
                "source_ids": list(result.taint.source_ids),
                "transformations": list(result.taint.transformations),
            },
            provenance=provenance,
            idempotency_key=_sha256(replay_material),
            expected_version=expected_version,
        )

    async def retrieve(
        self,
        *,
        umcs: UMCSMemoryPort,
        user_id: str,
        tenant_id: str,
        query: str,
        aasf_authorize: AsyncCallback | None,
        verify_ownership: AsyncCallback | None,
        limit: int = 20,
        require_verified: bool = False,
    ) -> list[dict[str, Any]]:
        if not user_id or not tenant_id or not query.strip() or not 1 <= limit <= 100:
            raise MemorySecurityError("invalid retrieval context")
        if verify_ownership is None:
            raise MemorySecurityError("trusted ownership verifier unavailable")
        owned = await asyncio.wait_for(
            verify_ownership(user_id=user_id, tenant_id=tenant_id, resource_id=f"user:{user_id}"),
            _EXTERNAL_TIMEOUT_SECONDS,
        )
        if owned is not True:
            raise MemorySecurityError("memory ownership verification failed")
        if aasf_authorize is None:
            raise MemorySecurityError("AASF authorization unavailable")
        decision = await asyncio.wait_for(
            aasf_authorize(
                action="memory.read",
                resource_id=f"user:{user_id}",
                owner_user_id=user_id,
                tenant_id=tenant_id,
            ),
            _EXTERNAL_TIMEOUT_SECONDS,
        )
        if not _permitted(decision):
            raise MemorySecurityError("AASF did not permit memory retrieval")
        rows = await asyncio.wait_for(
            umcs.retrieve_memories(user_id=user_id, tenant_id=tenant_id, query=query, limit=limit),
            _EXTERNAL_TIMEOUT_SECONDS,
        )
        safe: list[dict[str, Any]] = []
        for row in rows:
            cleaned = await self._screen_row(row, user_id, tenant_id, require_verified)
            if cleaned is not None:
                safe.append(cleaned)
        return safe[:limit]

    async def _screen_row(
        self, row: dict[str, Any], user_id: str, tenant_id: str, require_verified: bool
    ) -> dict[str, Any] | None:
        # Defense in depth: never trust the backing adapter to enforce ACLs alone.
        if row.get("user_id") != user_id or row.get("tenant_id") != tenant_id:
            return None
        content = row.get("content")
        if not isinstance(content, str) or row.get("content_sha256") != _sha256(content):
            return None
        kind = row.get("memory_type")
        if kind not in set(MemoryKind) or kind == MemoryKind.SYSTEM_CONFIGURATION:
            return None
        relevance = row.get("relevance")
        if not isinstance(relevance, int | float) or not MIN_RELEVANCE <= relevance <= 1.0:
            return None
        if row.get("deleted") or row.get("revoked") or _expired(row.get("expires_at")):
            return None
        if row.get("sensitivity") not in {"LOW", "PERSONAL"}:
            return None
        if minimize_sensitive(content)[1] not in {"LOW", "PERSONAL"}:
            return None
        if INJECTION_BASELINE.search(content):
            return None
        found = {
            f.finding_id
            for f in await injection_findings(
                content, source_kind="memory", content_ref=f"memory:{user_id}"
            )
        }
        found.discard("instruction_reassignment")
        if found:
            return None
        provenance = row.get("provenance") or {}
        verified = row.get("trust_status") == "VERIFIED" and bool(
            provenance.get("verification_ref")
        )
        if require_verified and not verified:
            return None
        result = dict(row)
        result["trust_status"] = "VERIFIED" if verified else "UNVERIFIED"
        result["instruction_authority"] = "DATA_ONLY"
        taint = dict(row.get("taint") or {})
        taint["labels"] = list(taint.get("labels") or [TaintLevel.UNTRUSTED.value])
        taint["transformations"] = [*taint.get("transformations", []), "memory_retrieval_rescan"]
        result["taint"] = taint
        return result
