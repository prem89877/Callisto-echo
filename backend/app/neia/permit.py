"""AASF permit adapter for ``action.execute``: maps a NEIA action request to the AASF PDP.

``NEIAPermitAdapter`` is the ``permit_check`` the bridge calls before anything reaches the
browser. It returns True only when ``app.aasf.pdp.authorize`` answers PERMIT for this exact
request. Every other status, every error and every malformed request is False (fail closed).

Trust rules: identity, run id, instruction, scope and session state come from the server-side
constructor, never from the request. Only ``id``, ``targetId``, ``kind`` and ``consequential``
are read from the request; page-influenced target/param content is not forwarded to the PDP.
"""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable, Collection, Mapping
from dataclasses import dataclass
from typing import Any, Final

from app.aasf.approvals import parameter_fingerprint
from app.aasf.contracts import (
    ApprovalEvidence,
    AuthorizationDecision,
    AuthorizationRequest,
    DecisionStatus,
)
from app.aasf.pdp import authorize
from app.neia.actions import KINDS

ACTION_PREFIX: Final = "neia."
DEFAULT_SCOPE: Final[tuple[str, ...]] = tuple(sorted(ACTION_PREFIX + kind for kind in KINDS))

# (action, target, parameter fingerprint, step id) -> approval evidence or None
ApprovalEvidenceProvider = Callable[[str, str, str, str], Awaitable[ApprovalEvidence | None]]
Authorizer = Callable[[AuthorizationRequest], AuthorizationDecision]
DecisionSink = Callable[[str, AuthorizationDecision], None]


@dataclass(frozen=True, slots=True)
class NEIAPermitAdapter:
    user_id: str
    run_id: str
    original_user_instruction: str
    authorization_scope: Collection[str] = DEFAULT_SCOPE
    session_state: str = "ACTIVE"
    approval_evidence: ApprovalEvidenceProvider | None = None
    authorizer: Authorizer = authorize
    on_decision: DecisionSink | None = None

    async def __call__(self, request: Mapping[str, Any]) -> bool:
        try:
            decision = await self._decide(request)
        except Exception:
            return False
        if self.on_decision is not None:
            try:
                self.on_decision(str(request.get("id", "")), decision)
            except Exception:  # an audit hook must never turn a deny into an error
                pass
        return decision.status is DecisionStatus.PERMIT and decision.allowed is True

    async def _decide(self, request: Mapping[str, Any]) -> AuthorizationDecision:
        step_id, target, kind = request.get("id"), request.get("targetId"), request.get("kind")
        if not (isinstance(step_id, str) and isinstance(target, str) and isinstance(kind, str)):
            raise ValueError("malformed request")
        if not step_id or not target or kind not in KINDS:
            raise ValueError("malformed request")
        action = ACTION_PREFIX + kind
        parameters = {"kind": kind, "consequential": request.get("consequential") is True}
        fingerprint = parameter_fingerprint(action, target, parameters)
        evidence: ApprovalEvidence | None = None
        if self.approval_evidence is not None:
            evidence = await self.approval_evidence(action, target, fingerprint, step_id)
        return self.authorizer(
            AuthorizationRequest(
                authenticated_user_id=self.user_id,
                resource_owner_id=self.user_id,
                original_user_instruction=self.original_user_instruction,
                authorization_scope=tuple(self.authorization_scope),
                wore_run_id=self.run_id,
                execution_step_id=step_id,
                action=action,
                target=target,
                parameters=parameters,
                approval=evidence or ApprovalEvidence(),
                session_state=self.session_state,
                now_epoch=time.time(),
                requester_type="neia_adapter",
            )
        )
