"""Typed boundaries to other architectures. None is implemented or installed here.

Protected operations fail closed when a port is missing or raises. Exact upstream contracts
are NOT_SPECIFIED_IN_DOCUMENT / [VALIDATE]; these shapes are TOME's side only.
"""

import logging
import uuid
from dataclasses import dataclass
from typing import Literal, Protocol

logger = logging.getLogger("callisto.tome.ports")

SubmitOutcome = Literal["accepted", "rejected", "transient", "uncertain"]
RefState = Literal["available", "unavailable", "unverified"]


class AuthorizationPort(Protocol):
    """AASF, the sole platform PDP."""

    async def allows(self, user_id: uuid.UUID, action: str) -> bool: ...


class ConsentPort(Protocol):
    """Current Google consent and granted scopes, as (account_ref, object_kind) pairs."""

    async def permitted(self, user_id: uuid.UUID) -> set[tuple[str, str]]: ...


class AislClassifierPort(Protocol):
    """AISL DLP/sensitivity signal. Only "clear" text may be stored or shown."""

    async def classify(self, user_id: uuid.UUID, text: str) -> str: ...


class CimsContentPort(Protocol):
    async def fetch(
        self, user_id: uuid.UUID, account_ref: str, object_kind: str, external_id: str
    ) -> str: ...


@dataclass(frozen=True)
class NotificationIntent:
    """No titles or content: SREM renders from the authorized task interface."""

    event_id: uuid.UUID
    schema_version: int
    idempotency_key: str
    event_type: str
    recipient_ref: uuid.UUID
    task_uid: uuid.UUID


class SremNotificationPort(Protocol):
    """[VALIDATE] SREM Notification Service is not implemented."""

    async def submit(self, intent: NotificationIntent) -> SubmitOutcome: ...

    async def lookup(self, idempotency_key: str) -> SubmitOutcome | None:
        """Reconciliation; return None when the contract cannot answer."""
        ...


class ReferenceVerifierPort(Protocol):
    """WORE (run_id) or SREM (occurrence_id) confirms the caller may reference it."""

    async def verify(self, user_id: uuid.UUID, ref_type: str, ref_value: str) -> bool: ...


class ReferenceResolverPort(Protocol):
    async def state(self, user_id: uuid.UUID, ref_type: str, ref_value: str) -> RefState: ...


async def authorized(port: AuthorizationPort | None, user_id: uuid.UUID, action: str) -> bool:
    """Fail closed. TOME holds no policy of its own."""
    if port is None:
        return False
    try:
        return await port.allows(user_id, action) is True
    except Exception as exc:  # the upstream failure detail is not logged
        logger.warning("tome integration_failure port=aasf error=%s", type(exc).__name__)
        return False
