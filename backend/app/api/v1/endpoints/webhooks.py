"""Provider webhooks. Razorpay: signature check on the raw bytes, then DB-level idempotency.

The route only authenticates and records the event id (``webhook_events`` UNIQUE constraint).
It does not change any payment state: the MVP has the user pay on the merchant page, so a
payment-state integration needs its own approval. A duplicate delivery is a 200 no-op so the
provider stops retrying; any storage failure is a 503 so the provider retries.
"""

from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

from app.api.deps import DbSessionDep
from app.cims.razorpay_contract import parse_webhook_event, valid_event_id, verify_webhook
from app.cims.webhook_events import record_webhook_event
from app.cims.webhooks import EnvSecretResolver, WebhookGateway, default_verifiers
from app.cims.webhooks.gateway import MAX_BODY_BYTES as CIMS_MAX_BODY_BYTES

router = APIRouter(prefix="/webhooks", tags=["webhooks"])

MAX_BODY_BYTES = 256_000
PROVIDER = "razorpay"


def _reject(status: int, code: str) -> HTTPException:
    return HTTPException(status, detail={"code": code})


@router.post("/razorpay")
async def razorpay_webhook(request: Request, session: DbSessionDep) -> dict[str, Any]:
    secret = request.app.state.settings.razorpay_webhook_secret
    if secret is None:
        raise _reject(503, "webhook_not_configured")
    declared = request.headers.get("content-length")
    if declared is not None and (not declared.isdigit() or int(declared) > MAX_BODY_BYTES):
        raise _reject(413, "webhook_body_too_large")
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY_BYTES:
            raise _reject(413, "webhook_body_too_large")
    signature = request.headers.get("x-razorpay-signature", "")
    if not verify_webhook(body, signature, secret.get_secret_value()):
        raise _reject(401, "invalid_webhook_signature")  # nothing parsed before this point
    event = parse_webhook_event(body)
    event_id = request.headers.get("x-razorpay-event-id", "")
    if event is None or not valid_event_id(event_id):
        raise _reject(400, "invalid_webhook_event")
    try:
        first = await record_webhook_event(
            session, provider=PROVIDER, event_id=event_id, event_type=str(event["event"])
        )
        await session.commit()
    except ValueError:
        raise _reject(400, "invalid_webhook_event") from None
    except SQLAlchemyError:
        await session.rollback()
        raise _reject(503, "webhook_storage_unavailable") from None
    return {"status": "accepted" if first else "duplicate"}


_cims_gateway = WebhookGateway(default_verifiers(), EnvSecretResolver())


@router.post("/cims/{endpoint_id}")
async def cims_webhook(endpoint_id: str, request: Request, session: DbSessionDep) -> JSONResponse:
    """CM9 central gateway. Endpoints are unknown (404) until an admin registers them."""
    declared = request.headers.get("content-length")
    if declared is not None and (not declared.isdigit() or int(declared) > CIMS_MAX_BODY_BYTES):
        raise _reject(413, "body_too_large")
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > CIMS_MAX_BODY_BYTES:
            raise _reject(413, "body_too_large")
    try:
        result = await _cims_gateway.receive(session, endpoint_id, request.headers, body)
        await session.commit()
    except SQLAlchemyError:
        await session.rollback()
        raise _reject(503, "webhook_storage_unavailable") from None
    if result.outcome in ("rejected", "conflict"):
        raise _reject(result.http_status, result.code)
    return JSONResponse({"status": result.outcome}, status_code=result.http_status)
