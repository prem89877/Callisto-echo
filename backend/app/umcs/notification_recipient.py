"""UMCS/SREM notification recipient boundary.

Platform owner approval (12 Dec 2026): recipients are resolved only through an EXPLICIT,
VERIFIED mapping (``ExplicitRecipientMappingResolver``). Any recipient without a verified
mapping stays DENIED (missing, unverified, ambiguous or invalid ownership all deny).
UMCS still does not invent an identity table; the verified entries are injected by the
composition root. SREM must still authenticate its producer independently and validate
the resolved mapping.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Protocol


class RecipientMappingUnavailable(PermissionError):
    pass


@dataclass(frozen=True, slots=True)
class ResolvedRecipient:
    user_id: str
    tenant_id: str
    mapping_ref: str


@dataclass(frozen=True, slots=True)
class RecipientMappingEntry:
    """One verified authenticated-subject + producer -> recipient mapping."""

    authenticated_platform_subject: str
    producer_identity: str
    user_id: str
    tenant_id: str
    mapping_ref: str
    verified: bool = False


class ExplicitRecipientMappingResolver:
    """Resolver backed only by explicitly verified mapping entries.

    Unverified entries are never used. Duplicate keys are rejected at construction so a
    lookup can never be ambiguous. Anything not mapped resolves to ``[]`` (DENY).
    """

    def __init__(self, entries: Iterable[RecipientMappingEntry]) -> None:
        table: dict[tuple[str, str], ResolvedRecipient] = {}
        for entry in entries:
            if not all(
                (
                    entry.authenticated_platform_subject,
                    entry.producer_identity,
                    entry.user_id,
                    entry.tenant_id,
                    entry.mapping_ref,
                )
            ):
                raise ValueError("Recipient mapping entries must have every field set.")
            if entry.tenant_id != entry.user_id:
                raise ValueError("Recipient mapping tenant_id must equal user_id.")
            key = (entry.authenticated_platform_subject, entry.producer_identity)
            if key in table:
                raise ValueError("Duplicate recipient mapping would be ambiguous.")
            if entry.verified:
                table[key] = ResolvedRecipient(entry.user_id, entry.tenant_id, entry.mapping_ref)
        self._table = table

    async def resolve_authenticated_recipient(
        self, *, authenticated_platform_subject: str, producer_identity: str, event_reference: str
    ) -> list[ResolvedRecipient]:
        found = self._table.get((authenticated_platform_subject, producer_identity))
        return [found] if found is not None else []


class PlatformRecipientResolver(Protocol):
    async def resolve_authenticated_recipient(
        self, *, authenticated_platform_subject: str, producer_identity: str, event_reference: str
    ) -> list[ResolvedRecipient]: ...


async def resolve_notification_recipient(
    *,
    resolver: PlatformRecipientResolver | None,
    authenticated_platform_subject: str | None,
    producer_identity: str | None,
    event_reference: str | None,
    claimed_user_id: str | None = None,
) -> ResolvedRecipient:
    """Resolve from authenticated platform context; producer-supplied user IDs are ignored."""
    if (
        not resolver
        or not authenticated_platform_subject
        or not producer_identity
        or not event_reference
    ):
        raise RecipientMappingUnavailable(
            "Notification recipient mapping is not configured; recipient is denied."
        )
    try:
        matches = await resolver.resolve_authenticated_recipient(
            authenticated_platform_subject=authenticated_platform_subject,
            producer_identity=producer_identity,
            event_reference=event_reference,
        )
    except Exception:
        raise RecipientMappingUnavailable(
            "Notification recipient mapping is unavailable."
        ) from None
    if not isinstance(matches, list) or len(matches) != 1:
        raise RecipientMappingUnavailable("Notification recipient mapping is missing or ambiguous.")
    recipient = matches[0]
    if (
        not recipient.user_id
        or not recipient.tenant_id
        or not recipient.mapping_ref
        or recipient.tenant_id != recipient.user_id
    ):
        raise RecipientMappingUnavailable("Resolved notification recipient ownership is invalid.")
    # claimed_user_id is intentionally not used as evidence or as a resolver input.
    return recipient


SREM_REQUIRED_INDEPENDENT_CHECKS = (
    "authenticate source identity independently",
    "validate source-to-recipient mapping independently",
    "enforce tenant scope and reject missing/ambiguous mappings",
    "do not treat SREM as a universal identity authority",
)

UNRESOLVED_PLATFORM_REFERENCES = "[VALIDATE WITH UMCS/platform owner]"
