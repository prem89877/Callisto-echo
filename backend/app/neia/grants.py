"""Just-in-time AASF grant for one NEIA approval request (owner decision 6).

``POST /aasf/approvals`` refuses a request without an ``aasf_authorization_grants`` row that
matches ``(user_id, run_id, step_id, target)`` and lists the action. NEIA's ``requestId`` (the
``step_id``) only exists when an action asks for approval, so the grant cannot exist earlier.
The NEIA backend therefore issues it itself, server-side, immediately before it creates the
approval request, in the SAME transaction:

* bound to the exact ``(user_id, run_id, step_id, target)`` tuple, with ``step_id`` equal to the
  NEIA ``requestId``; ``user_id`` is the verified login of the handler, never request input;
* scoped to exactly that one action (``neia.<kind>``), no parameters pinned beyond the target;
* short expiry (never longer than the approval itself, at most 15 minutes);
* never issued for CALLISTO's own UI as target (an agent must not approve its own approvals);
* afterwards the grant is read back through the same ``DatabaseAuthorizationContextProvider``
  the web endpoint uses; if it is not there and in scope, nothing is created (fail closed).

A grant is NOT an approval. The user still has to approve in the web app (AAL2), and the
signed single-use approval is still required before anything runs. A grant cannot be reused
for a second approval: ``NEIAApprovalHandler`` only creates a request when none exists for the
step, and a consumed approval for the step is never replaced.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from typing import Final

from sqlalchemy.ext.asyncio import AsyncSession

from app.aasf.persistence import DatabaseAuthorizationContextProvider, issue_authorization_grant
from app.aasf.signing import targets_own_ui
from app.neia.run_ids import is_valid_run_id
from app.neia.security import NEIASecurityError
from app.security.audit import stage as stage_audit

GRANT_FLOW: Final = "neia"
GRANT_INSTRUCTION: Final = (
    "NEIA browser action on the user's own device; approval is requested from the user "
    "(server-issued grant for this one step)."
)
MAX_GRANT_TTL_SECONDS: Final = 900


async def ensure_step_grant(
    session: AsyncSession,
    *,
    user_id: uuid.UUID,
    run_id: str,
    step_id: str,
    action: str,
    target: str,
    ttl_seconds: int,
    own_urls: Sequence[str] = (),
) -> None:
    """Make sure a live grant for exactly this step and action exists (added, not committed).

    The caller commits it together with the approval request. Raises ``NEIASecurityError``
    when the run id is not a NEIA run id, the target is CALLISTO's own UI, or the grant cannot
    be read back afterwards.
    """
    if not is_valid_run_id(run_id):
        raise NEIASecurityError("NEIA_RUN_ID_INVALID")
    if not step_id.strip() or not action.startswith("neia.") or not target.strip():
        raise NEIASecurityError("AASF_GRANT_REQUEST_INVALID")
    if targets_own_ui(target, list(own_urls)):
        raise NEIASecurityError("AASF_SELF_TARGET_FORBIDDEN")

    provider = DatabaseAuthorizationContextProvider(session)
    lookup = {"user_id": str(user_id), "run_id": run_id, "step_id": step_id, "target": target}
    existing = await provider.context_for(**lookup)
    if existing is None or action not in existing[1]:
        grant = await issue_authorization_grant(
            session,
            user_id=user_id,
            run_id=run_id,
            step_id=step_id,
            original_instruction=GRANT_INSTRUCTION,
            authorized_actions=[action],
            authorized_parameters={},
            target=target,
            flow=GRANT_FLOW,
            ttl_seconds=max(1, min(ttl_seconds, MAX_GRANT_TTL_SECONDS)),
        )
        stage_audit(
            session,
            user_id=user_id,
            action="aasf_authorization_grant_issued",
            resource_type="aasf_authorization_grant",
            resource_id=grant.id,
            outcome="success",
            details={
                "run_id": run_id,
                "step_id": step_id,
                "authorized_actions": [action],
                "target": target,
                "expires_at": grant.expires_at.isoformat(),
                "issuer": "neia_backend",
            },
        )
    current = await provider.context_for(**lookup)
    if current is None or action not in current[1]:
        raise NEIASecurityError("AASF_GRANT_MISSING")
