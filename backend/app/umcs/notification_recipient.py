"""UMCS/SREM notification recipient boundary (unresolved platform contract).

UMCS deliberately does not invent the identity table or producer-to-recipient mapping.
Until the platform owner supplies the contract, notification dispatch is denied.
SREM must still authenticate its producer independently and validate the resolved mapping.
"""
from __future__ import annotations
from dataclasses import dataclass
from typing import Protocol


class RecipientMappingUnavailable(PermissionError):
    pass


@dataclass(frozen=True, slots=True)
class ResolvedRecipient:
    user_id: str
    tenant_id: str
    mapping_ref: str


class PlatformRecipientResolver(Protocol):
    async def resolve_authenticated_recipient(self, *, authenticated_platform_subject: str,
                                              producer_identity: str,
                                              event_reference: str) -> list[ResolvedRecipient]: ...


async def resolve_notification_recipient(*, resolver: PlatformRecipientResolver | None,
                                         authenticated_platform_subject: str | None,
                                         producer_identity: str | None,
                                         event_reference: str | None,
                                         claimed_user_id: str | None = None) -> ResolvedRecipient:
    """Resolve from authenticated platform context; producer-supplied user IDs are ignored."""
    if not resolver or not authenticated_platform_subject or not producer_identity or not event_reference:
        raise RecipientMappingUnavailable(
            "Notification recipient mapping is unresolved; validate with UMCS/platform owner."
        )
    try:
        matches = await resolver.resolve_authenticated_recipient(
            authenticated_platform_subject=authenticated_platform_subject,
            producer_identity=producer_identity, event_reference=event_reference,
        )
    except Exception:
        raise RecipientMappingUnavailable("Notification recipient mapping is unavailable.") from None
    if not isinstance(matches, list) or len(matches) != 1:
        raise RecipientMappingUnavailable("Notification recipient mapping is missing or ambiguous.")
    recipient = matches[0]
    if (not recipient.user_id or not recipient.tenant_id or not recipient.mapping_ref
            or recipient.tenant_id != recipient.user_id):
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
