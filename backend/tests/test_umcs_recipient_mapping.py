import uuid

import pytest

from app.umcs.notification_recipient import (
    ExplicitRecipientMappingResolver,
    RecipientMappingEntry,
    RecipientMappingUnavailable,
    resolve_notification_recipient,
)

USER = str(uuid.uuid4())


def _entry(**kw) -> RecipientMappingEntry:
    base = dict(
        authenticated_platform_subject="srem-svc",
        producer_identity="wore",
        user_id=USER,
        tenant_id=USER,
        mapping_ref="map-1",
        verified=True,
    )
    base.update(kw)
    return RecipientMappingEntry(**base)


async def _resolve(resolver, **kw):
    args = dict(
        resolver=resolver,
        authenticated_platform_subject="srem-svc",
        producer_identity="wore",
        event_reference="evt-1",
    )
    args.update(kw)
    return await resolve_notification_recipient(**args)


@pytest.mark.asyncio
async def test_verified_mapping_resolves_and_ignores_claimed_user() -> None:
    resolver = ExplicitRecipientMappingResolver([_entry()])
    got = await _resolve(resolver, claimed_user_id=str(uuid.uuid4()))
    assert got.user_id == USER and got.tenant_id == USER and got.mapping_ref == "map-1"


@pytest.mark.asyncio
async def test_unmapped_or_unverified_recipient_is_denied() -> None:
    resolver = ExplicitRecipientMappingResolver([_entry(verified=False)])
    with pytest.raises(RecipientMappingUnavailable):
        await _resolve(resolver)
    with pytest.raises(RecipientMappingUnavailable):
        await _resolve(ExplicitRecipientMappingResolver([_entry()]), producer_identity="other")
    with pytest.raises(RecipientMappingUnavailable):
        await _resolve(None)


def test_invalid_or_ambiguous_mapping_entries_are_rejected_at_construction() -> None:
    with pytest.raises(ValueError):
        ExplicitRecipientMappingResolver([_entry(tenant_id=str(uuid.uuid4()))])
    with pytest.raises(ValueError):
        ExplicitRecipientMappingResolver([_entry(mapping_ref="")])
    with pytest.raises(ValueError):
        ExplicitRecipientMappingResolver([_entry(), _entry(mapping_ref="map-2")])
