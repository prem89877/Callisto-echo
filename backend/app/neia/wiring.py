"""Production construction point for ``NEIABridge`` (Integration, Step 4).

One place builds a bridge, so no caller can forget a handler or pass ``approve=``:

* ``NEIAHandlers``: the three upstream handlers (CIMS ``capability_handler``, AASF
  ``aasf_handler``, ``audit_sink``) plus an optional UI ``handoff_handler``. A bridge is never
  built unless all three are present.
* ``construct_bridge``: the only function here that calls ``NEIABridge(...)``. It has no
  ``approve`` parameter, so the legacy approval path cannot be opened from here. With
  ``production=True`` it refuses to build when a NEIA dev flag is set (``app/neia/flags.py``).
* ``neia_user_session``: one bridge, one user, one browser profile. Leaving the block stops the
  session (browser) and then the child process, also when the block raised.
* ``NEIASessionRegistry``: many users, at most one live session per user, every session closed
  on ``aclose()`` (call it from the owner's shutdown).
* ``build_db_handlers``: the handlers on top of the existing PostgreSQL-backed classes
  (``DatabaseApprovalBackend``, ``NEIAAuditSink``). Use it only in a process that holds the
  database access. A local agent without database credentials passes its own handlers instead
  (see docs/neia/INTEGRATION_DESIGN.md); ``neia_user_session`` does not care how they are built.

The bridge is local-only (Python, Node and Chrome on one machine). This module does not run it
inside the cloud FastAPI lifespan.
"""

from __future__ import annotations

import asyncio
import logging
import re
import uuid
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from typing import Any, Final

from app.neia.approvals import ApprovalBackend, NEIAApprovalHandler
from app.neia.audit_sink import NEIAAuditSink
from app.neia.bridge import (
    AASFHandler,
    AuditHandler,
    CapabilityHandler,
    HandoffHandler,
    NEIABridge,
    PermitCheck,
)
from app.neia.capabilities import CapabilityReviewStore, ReviewedCapabilityHandler
from app.neia.flags import assert_safe_neia_flags
from app.neia.permit import NEIAPermitAdapter
from app.neia.run_ids import is_valid_run_id, new_run_id

_LOG = logging.getLogger(__name__)

# Same pattern as ``ProfileManager`` in neia/src/infra/profile.ts: the profile directory is
# <root>/<userId>/<profileId>, so a different user can never share a browser profile.
_PROFILE_ID_RE: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$")
_STOP_TIMEOUT: Final = 20.0


class NEIAWiringError(RuntimeError):
    """Fixed ``code`` only; never carries page text or secrets."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class NEIAHandlers:
    capability: CapabilityHandler
    aasf: AASFHandler
    audit: AuditHandler
    handoff: HandoffHandler | None = None
    # AASF permit for action.execute; None keeps every execute denied (fail closed).
    permit: PermitCheck | None = None


def canonical_user_id(user_id: str | uuid.UUID) -> str:
    """The verified login id as a canonical UUID string (also a valid profile path segment)."""
    try:
        return str(user_id if isinstance(user_id, uuid.UUID) else uuid.UUID(str(user_id)))
    except ValueError as error:
        raise ValueError("user_id must be a UUID") from error


def validate_profile_id(profile_id: str) -> str:
    if not isinstance(profile_id, str) or not _PROFILE_ID_RE.fullmatch(profile_id):
        raise ValueError("profile_id must match [A-Za-z0-9][A-Za-z0-9_-]{0,63}")
    return profile_id


def build_db_handlers(
    *,
    session_factory: Any,
    user_id: str | uuid.UUID,
    review_store: CapabilityReviewStore,
    signing_key: str | None,
    run_id: str | None = None,
    approval_backend: ApprovalBackend | None = None,
    handoff_handler: HandoffHandler | None = None,
    own_urls: Sequence[str] = (),
    user_instruction: str | None = None,
) -> NEIAHandlers:
    """Handlers for ONE user and ONE run, all bound to the same ``user_id``.

    ``signing_key`` is ``settings.approval_signing_key.get_secret_value()``; a missing or short
    key makes every approval fail closed inside the handler. ``run_id`` defaults to a new
    ``neia:<uuid>`` per session; a given one must have that exact form (the local agent never
    chooses it). ``own_urls`` are CALLISTO's frontend URLs (never a valid
    NEIA target). ``approval_backend`` exists for tests; production leaves it
    ``None`` and gets ``DatabaseApprovalBackend``.
    """
    user = canonical_user_id(user_id)
    run = run_id if run_id is not None else new_run_id()
    if not is_valid_run_id(run):
        raise ValueError("run_id must be a neia:<uuid> run id")
    if approval_backend is None:
        from app.neia.approvals_db import DatabaseApprovalBackend  # needs SQLAlchemy

        approval_backend = DatabaseApprovalBackend(
            session_factory, uuid.UUID(user), signing_key, own_urls=own_urls
        )
    permit: NEIAPermitAdapter | None = None
    if user_instruction is not None and user_instruction.strip():
        # No instruction -> no permit -> every action.execute stays denied (fail closed).
        permit = NEIAPermitAdapter(
            user_id=user,
            run_id=run,
            original_user_instruction=user_instruction,
            approval_evidence=_approval_evidence_from(approval_backend, user, run),
        )
    return NEIAHandlers(
        capability=ReviewedCapabilityHandler(review_store),
        aasf=NEIAApprovalHandler(
            approval_backend,
            user_id=user,
            run_id=run,
            signing_key=signing_key,
        ),
        audit=NEIAAuditSink(session_factory, user, run_id=run),
        handoff=handoff_handler,
        permit=permit,
    )


def _approval_evidence_from(backend: ApprovalBackend, user: str, run: str) -> Any:
    """Approval evidence for the PDP from this user's own approval row; never from the request."""

    async def provider(action: str, target: str, fingerprint: str, step_id: str) -> Any:
        from app.aasf.contracts import ApprovalEvidence

        row = await backend.find(run, step_id)
        if row is None or row.get("status") not in ("APPROVED", "CONSUMED"):
            return None
        if str(row.get("user_id")) != user:
            return None
        return ApprovalEvidence(
            required=True,
            approved_by_user_id=user,
            approved_at_epoch=float(row["issued_at"]),
            expires_at_epoch=float(row["expires_at"]),
            parameter_fingerprint=fingerprint,
            approval_id=str(row.get("id")),
        )

    return provider


def construct_bridge(
    handlers: NEIAHandlers,
    *,
    production: bool,
    command: list[str] | None = None,
    env: Mapping[str, str] | None = None,
    timeout: float = 120.0,
    action_timeout: float = 600.0,
) -> NEIABridge:
    """The one production ``NEIABridge(...)`` call. No ``approve=``: AASF decides.

    ``production`` is required on purpose (``settings.is_production``): with it, a dev flag in
    ``os.environ`` or in ``env`` stops the build (``NEIAUnsafeFlagsError``, Step 5).
    """
    if handlers.capability is None or handlers.aasf is None or handlers.audit is None:
        raise NEIAWiringError("HANDLER_MISSING")
    assert_safe_neia_flags(production=production, env=env)
    return NEIABridge(
        capability_handler=handlers.capability,
        aasf_handler=handlers.aasf,
        audit_sink=handlers.audit,
        handoff_handler=handlers.handoff,
        permit_check=handlers.permit,
        command=command,
        env=env,
        timeout=timeout,
        action_timeout=action_timeout,
    )


@asynccontextmanager
async def neia_user_session(
    *,
    user_id: str | uuid.UUID,
    profile_id: str,
    handlers: NEIAHandlers,
    production: bool,
    headless: bool = False,
    command: list[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> AsyncIterator[NEIABridge]:
    """Start one user's bridge and browser session; stop both when the block ends.

    ``user_id`` must be the verified login id (token-derived), never a request field. The
    handlers must have been built for that same user.
    """
    user = canonical_user_id(user_id)
    profile = validate_profile_id(profile_id)
    bridge = construct_bridge(handlers, production=production, command=command, env=env)
    async with bridge:
        await bridge.start_session(user, profile, headless=headless)
        try:
            yield bridge
        finally:
            try:
                await asyncio.wait_for(bridge.stop_session(), _STOP_TIMEOUT)
            except Exception as error:  # leaving the block must still close the child below
                _LOG.warning("NEIA session stop failed: %s", type(error).__name__)


class NEIASessionRegistry:
    """At most one live NEIA session per user; every one is closed on ``aclose()``."""

    def __init__(self) -> None:
        self._stacks: dict[str, AsyncExitStack] = {}
        self._bridges: dict[str, NEIABridge] = {}
        self._reserved: set[str] = set()

    def get(self, user_id: str | uuid.UUID) -> NEIABridge | None:
        return self._bridges.get(canonical_user_id(user_id))

    async def open(
        self,
        *,
        user_id: str | uuid.UUID,
        profile_id: str,
        handlers: NEIAHandlers,
        production: bool,
        headless: bool = False,
        command: list[str] | None = None,
        env: Mapping[str, str] | None = None,
    ) -> NEIABridge:
        user = canonical_user_id(user_id)
        validate_profile_id(profile_id)
        if user in self._reserved:  # reserved before the first await: no double start
            raise NEIAWiringError("SESSION_EXISTS")
        self._reserved.add(user)
        stack = AsyncExitStack()
        try:
            bridge = await stack.enter_async_context(
                neia_user_session(
                    user_id=user,
                    profile_id=profile_id,
                    handlers=handlers,
                    production=production,
                    headless=headless,
                    command=command,
                    env=env,
                )
            )
        except BaseException:
            self._reserved.discard(user)
            await stack.aclose()
            raise
        self._stacks[user] = stack
        self._bridges[user] = bridge
        return bridge

    async def close(self, user_id: str | uuid.UUID) -> None:
        user = canonical_user_id(user_id)
        stack = self._stacks.pop(user, None)
        self._bridges.pop(user, None)
        try:
            if stack is not None:
                await stack.aclose()
        finally:
            self._reserved.discard(user)

    async def aclose(self) -> None:
        """Shutdown: close every session even if one of them fails."""
        for user in list(self._stacks):
            try:
                await self.close(user)
            except Exception as error:
                _LOG.warning("NEIA session close failed: %s", type(error).__name__)

    async def __aenter__(self) -> NEIASessionRegistry:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.aclose()
