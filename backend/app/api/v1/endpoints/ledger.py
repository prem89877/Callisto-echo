"""Read and reconcile the caller's own ledger. No client can create or set a state."""
import uuid
from typing import Any

from fastapi import APIRouter, HTTPException, Request

from app.api.deps import SensitiveUserDep, UserDbSessionDep
from app.ledger.core import ActionLedger
from app.ledger.store import DatabaseLedgerStore

router = APIRouter(prefix="/ledger", tags=["ledger"])


@router.get("/actions")
async def list_actions(
    user: SensitiveUserDep, session: UserDbSessionDep
) -> list[dict[str, Any]]:
    return await DatabaseLedgerStore(session).recent(str(user.id))


@router.post("/actions/{action_id}/reconcile")
async def reconcile_action(action_id: uuid.UUID, request: Request,
                           user: SensitiveUserDep, session: UserDbSessionDep) -> dict[str, Any]:
    verifier = getattr(request.app.state, "ledger_verifier", None)
    if verifier is None:
        raise HTTPException(503, detail={"code": "outcome_verifier_not_configured"})
    store = DatabaseLedgerStore(session)
    record = await store.get(str(user.id), str(action_id))
    if record is None:
        raise HTTPException(404, detail={"code": "action_not_found"})
    # SENT may still be executing; only UNKNOWN is safe to reconcile from outside.
    if record["state"] != "UNKNOWN":
        return {"state": record["state"]}
    state = await ActionLedger(store, verifier).reconcile(str(user.id), str(action_id))
    return {"state": state, "user_intervention_required": state == "UNKNOWN"}
