"""Server-side guard for UMCS memory writes (AISL G4).

Every route that creates memory goes through these helpers:

* anonymous sessions are denied;
* a client may only submit ``origin_type=USER``; WEB/EMAIL/SYSTEM are server-controlled;
* content is screened for prompt injection before it is stored (rejections are audited with
  the verified owner; the content itself is never copied into an event, log or response);
* provenance is assigned by the server. A direct user memory gets a USER-source provenance
  record (HMAC-signed and registered in the provenance store when a key ring exists). In
  production a missing key ring or store fails closed (503); it is never skipped.

Nothing here reads provenance, trust or owner from the request body.
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any, NoReturn

from fastapi import Request

from app.aisl.content_checks import injection_findings
from app.aisl.memory_security import MemoryCandidate, MemoryKind, MemorySecurityGate
from app.aisl.types import (
    AISLOutcome,
    AISLSecurityEvent,
    ProvenanceMetadata,
    TaintLevel,
    TaintMetadata,
)
from app.auth.models import AuthenticatedUser
from app.core.config import Settings
from app.core.exceptions import AppError
from app.security.tenancy import derive_tenant_id
from app.umcs.repository import MemorySecurityAttributes
from app.umcs.schemas import MemoryCreate

logger = logging.getLogger(__name__)

CLIENT_ORIGIN = "USER"
POLICY_VERSION = "umcs-memory-write-v1"
# A standing preference the user typed themselves ("from now on ...") is an explicit action,
# not an injection; it is stored flagged as instruction-like (data only) instead of refused.
_USER_CONFIRMED_FINDINGS = frozenset({"instruction_reassignment"})


_MESSAGES = {
    "anonymous_not_allowed": "Anonymous sessions cannot write memory.",
    "origin_type_not_allowed": "This origin type is controlled by the server.",
    "memory_write_rejected": "This content cannot be stored as a memory.",
    "provenance_unavailable": "Memory provenance is unavailable.",
}


def _fail(status_code: int, code: str) -> NoReturn:
    # AppError (not HTTPException): the global handler hides HTTPException codes behind a
    # generic body, and the client needs the code. Messages never contain user content.
    raise AppError(_MESSAGES.get(code, "Request refused."), status_code=status_code, code=code)


def provenance_required(settings: Settings | None) -> bool:
    """``require_provenance`` value for memory writes: strict in production only."""
    return bool(settings is not None and settings.is_production)


def assert_user_may_write(user: AuthenticatedUser) -> None:
    if user.is_anonymous:
        _fail(403, "anonymous_not_allowed")


def assert_client_origin(payload: MemoryCreate) -> None:
    if payload.origin_type != CLIENT_ORIGIN:
        _fail(422, "origin_type_not_allowed")


def _event_sink(request: Request) -> Any:
    gate = getattr(request.app.state, "aisl_gate", None)
    sink = getattr(gate, "event_sink", None)
    return (
        sink if sink is not None else getattr(request.app.state, "aisl_security_event_sink", None)
    )


async def _record_rejection(
    request: Request, user: AuthenticatedUser, finding_ids: tuple[str, ...]
) -> None:
    sink = _event_sink(request)
    if sink is None:
        return
    try:
        await sink.append(
            AISLSecurityEvent(
                str(uuid.uuid4()),
                "MEMORY_WRITE_REJECTED",
                AISLOutcome.BLOCK,
                datetime.now(UTC).isoformat(),
                POLICY_VERSION,
                "memory-write",
                "user",
                finding_ids,
                reason_code="memory_poison_prompt_injection_in_memory",
                user_id=str(user.id),
                tenant_id=derive_tenant_id(user),
            )
        )
    except Exception:
        # The write is refused either way; a lost audit row is logged without any content.
        logger.warning("UMCS memory rejection event could not be recorded")


def _secret_findings(user: AuthenticatedUser, content: str) -> tuple[str, ...]:
    """DLP: credentials / secret data never become a memory (AISL memory gate classification)."""
    tenant = derive_tenant_id(user)
    result = MemorySecurityGate().screen(
        MemoryCandidate(
            content=content,
            kind=MemoryKind.USER_PREFERENCE,
            source_id="umcs-memory-write",
            source_kind="user",
            owner_user_id=str(user.id),
            tenant_id=tenant,
            relevance=1.0,
            taint=TaintMetadata((TaintLevel.USER_SUPPLIED,), ("umcs-memory-write",)),
            consent_confirmed=True,
            instruction_confirmed=True,
        )
    )
    return tuple(sorted(f for f in result.findings if "secret" in f))


async def screen_direct_memory(request: Request, user: AuthenticatedUser, content: str) -> bool:
    """Refuse injection-bearing content. Returns True when the text is instruction-like."""
    findings = await injection_findings(
        content, source_kind="memory_write", content_ref="umcs-memory-write"
    )
    ids = tuple(sorted({f.finding_id for f in findings}))
    blocking = tuple(i for i in ids if i not in _USER_CONFIRMED_FINDINGS)
    blocking += _secret_findings(user, content)
    if blocking:
        await _record_rejection(request, user, blocking)
        _fail(422, "memory_write_rejected")
    return bool(ids)


async def build_user_provenance(
    request: Request, user: AuthenticatedUser, content: str, *, instruction_like: bool
) -> MemorySecurityAttributes:
    """Server-assigned USER-source provenance; trust stays UNVERIFIED (user-asserted)."""
    settings: Settings | None = getattr(request.app.state, "settings", None)
    keyring = settings.provenance_keyring if settings is not None else None
    store = getattr(request.app.state, "aisl_provenance_store", None)
    if provenance_required(settings) and (keyring is None or store is None):
        _fail(503, "provenance_unavailable")
    digest = hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest()
    stamp = datetime.now(UTC).isoformat()
    record = ProvenanceMetadata(
        source_id=f"umcs-user:{uuid.uuid4()}",
        source_kind="user",
        captured_at=stamp,
        integrity_reference=digest,
        asserted_by="UMCS_API",
        trust_status="UNVERIFIED",
        owner=derive_tenant_id(user),
        instruction_authority="DATA_ONLY",
        content_sha256=digest,
    )
    signed = keyring is not None
    if keyring is not None:
        record = keyring.sign(record)
        if store is not None:
            try:
                await store.put(record)
            except Exception:
                # Fail closed in every environment: never claim "signed" for an unregistered record.
                logger.error("UMCS provenance registration failed")
                _fail(503, "provenance_unavailable")
    provenance: dict[str, Any] = {
        "source_id": record.source_id,
        "source_kind": "user",
        "origin": CLIENT_ORIGIN,
        "asserted_by": "UMCS_API",
        "trust_status": "UNVERIFIED",
        "content_sha256": digest,
        "captured_at": stamp,
        "signed": signed,
    }
    return MemorySecurityAttributes(provenance=provenance, is_instruction_like=instruction_like)


async def guard_direct_write(
    request: Request, user: AuthenticatedUser, payload: MemoryCreate
) -> MemorySecurityAttributes:
    """All checks for POST /memories and /memories/save, in order. Raises HTTPException."""
    assert_user_may_write(user)
    assert_client_origin(payload)
    instruction_like = await screen_direct_memory(request, user, payload.content)
    return await build_user_provenance(
        request, user, payload.content, instruction_like=instruction_like
    )


async def guard_update(
    request: Request, user: AuthenticatedUser, content: str
) -> MemorySecurityAttributes:
    """PATCH: screen the new text and give it fresh server-side provenance."""
    assert_user_may_write(user)
    instruction_like = await screen_direct_memory(request, user, content)
    return await build_user_provenance(request, user, content, instruction_like=instruction_like)


def rollback_security_provider(
    request: Request, user: AuthenticatedUser
) -> Callable[[str], Awaitable[MemorySecurityAttributes]]:
    """Rollback: the restored version text is screened again and re-attributed server-side."""
    assert_user_may_write(user)

    async def provide(content: str) -> MemorySecurityAttributes:
        instruction_like = await screen_direct_memory(request, user, content)
        return await build_user_provenance(
            request, user, content, instruction_like=instruction_like
        )

    return provide


def restore_content_guard(
    request: Request, user: AuthenticatedUser
) -> Callable[[str], Awaitable[None]]:
    """Restore (ARCHIVED/OUTDATED -> ACTIVE): the text is screened before it becomes active."""
    assert_user_may_write(user)

    async def guard(content: str) -> None:
        await screen_direct_memory(request, user, content)

    return guard
