"""AASF ``aasf_handler`` for the NEIA bridge (Integration, Step 2).

``request_approval(request)`` and ``verify_receipt(receipt, request)``.

NEIA never approves or verifies anything itself. This handler only maps a NEIA request onto
the existing AASF signed single-use approval (``app/aasf/approval_store.py``,
``app/aasf/signing.py``):

* ``request_approval`` creates (or finds) a PENDING AASF approval. The user decides in the
  Callisto web app through ``POST /aasf/approvals/{id}/{approve|reject|revoke}`` (AAL2, own
  frontend origin). The handler has no way to approve; its backend interface has no such call.
* ``verify_receipt`` re-checks the stored approval (status, HMAC signature, expiry, user, run,
  request id, target fingerprint, request content) and only then consumes it. An approval can
  be consumed once, so a replayed receipt is denied.

Fail closed: ``pending``, ``denied``, ``expired``, a missing or short signing key, a malformed
receipt, a store error and a timeout never let an action run.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import Awaitable, Mapping
from datetime import UTC, datetime
from typing import Any, Final, Protocol, TypeVar

from app.aasf.approvals import parameter_fingerprint
from app.aasf.signing import rejection_reason
from app.neia.run_ids import is_valid_run_id
from app.neia.security import NEIASecurityError, _normalize_http_origin, redact_security_payload

T = TypeVar("T")

# Names the mechanism (AASF signed single-use approval), not a reviewed policy document.
POLICY_VERSION: Final = "aasf-approval-store/1"
ACTION_PREFIX: Final = "neia."
DEFAULT_TTL_SECONDS: Final = 300
DEFAULT_TIMEOUT: Final = 8.0
MIN_KEY_LENGTH: Final = 32  # same minimum as ``app.aasf.signing.sign``
_SUMMARY_LIMIT: Final = 200
_MAX_ACTION: Final = 100 - len(ACTION_PREFIX)


class ApprovalBackend(Protocol):
    """Per-user store of AASF approval records, in ``approval_store.as_record`` shape.

    Every method is bound to ONE user: another user's record is simply not found.
    """

    async def find(self, run_id: str, step_id: str) -> Mapping[str, Any] | None: ...

    async def get(self, approval_id: str) -> Mapping[str, Any] | None: ...

    async def create(
        self,
        *,
        run_id: str,
        step_id: str,
        action: str,
        target: str,
        parameters: dict[str, Any],
        ttl_seconds: int,
    ) -> Mapping[str, Any]: ...

    async def consume(self, approval_id: str) -> bool: ...


class NEIAApprovalHandler:
    """Pass as ``NEIABridge(aasf_handler=NEIAApprovalHandler(...))``: one per user and run."""

    def __init__(
        self,
        backend: ApprovalBackend,
        *,
        user_id: str,
        run_id: str,
        signing_key: str | None,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        if not user_id.strip() or not run_id.strip():
            raise ValueError("user_id and run_id are required")
        if not is_valid_run_id(run_id):
            # Run ids are made by the cloud side as neia:<uuid>; never a caller-chosen string.
            raise ValueError("run_id must be a neia:<uuid> run id")
        self._backend = backend
        self._user_id = user_id
        self._run_id = run_id
        self._key = signing_key if signing_key and len(signing_key) >= MIN_KEY_LENGTH else None
        self._ttl = ttl_seconds
        self._timeout = timeout

    async def request_approval(self, request: Mapping[str, Any]) -> dict[str, Any]:
        if self._key is None:
            raise NEIASecurityError("AASF_SIGNING_KEY_MISSING")
        return await self._bounded(self._request(request))

    async def verify_receipt(self, receipt: Mapping[str, Any], request: Mapping[str, Any]) -> bool:
        if self._key is None:
            return False
        return await self._bounded(self._verify(receipt, request))

    async def _bounded(self, work: Awaitable[T]) -> T:
        return await asyncio.wait_for(work, self._timeout)

    async def _request(self, request: Mapping[str, Any]) -> dict[str, Any]:
        action, origin, params, request_id, fingerprint = self._derive(request)
        row = await self._backend.find(self._run_id, request_id)
        if row is None:
            row = await self._backend.create(
                run_id=self._run_id,
                step_id=request_id,
                action=action,
                target=origin,
                parameters=params,
                ttl_seconds=self._ttl,
            )
        elif row.get("parameter_fingerprint") != fingerprint:
            # The same request id with other content is a tampered or reused id.
            raise NEIASecurityError("AASF_RECEIPT_MISMATCH")
        decision = self._decision(row, action, origin, params, request_id)
        return _receipt(row, decision, request_id, params["targetFingerprint"])

    def _decision(
        self,
        row: Mapping[str, Any],
        action: str,
        origin: str,
        params: dict[str, Any],
        request_id: str,
    ) -> str:
        status = row.get("status")
        if status in ("PENDING", "APPROVED") and _now() >= _epoch(row.get("expires_at")):
            return "expired"
        if status == "PENDING":
            return "pending"
        if status == "APPROVED" and self._intact(row, action, origin, params, request_id):
            return "approved"
        return "denied"  # REJECTED, REVOKED, CONSUMED (replay), SUPERSEDED, bad signature, ...

    def _intact(
        self,
        row: Mapping[str, Any],
        action: str,
        origin: str,
        params: dict[str, Any],
        request_id: str,
    ) -> bool:
        assert self._key is not None
        reason = rejection_reason(
            dict(row),
            key=self._key,
            user_id=self._user_id,
            run_id=self._run_id,
            step_id=request_id,
            action=action,
            target=origin,
            parameters=params,
            now=_now(),
        )
        return reason is None

    async def _verify(self, receipt: Mapping[str, Any], request: Mapping[str, Any]) -> bool:
        action, origin, params, request_id, fingerprint = self._derive(request)
        approval_id = receipt.get("approvalId")
        if not isinstance(approval_id, str) or not _plain_uuid(approval_id):
            return False  # also rejects "standing:<id>", which would reach the standing path
        row = await self._backend.get(approval_id)
        if row is None:
            return False
        try:
            expires_at = _epoch(row.get("expires_at"))
            held_expiry = _parse_expiry(receipt.get("expiresAt"))
        except NEIASecurityError:
            return False
        bound = (
            receipt.get("decision") == "approved"
            and receipt.get("requestId") == request_id
            and receipt.get("targetFingerprint") == params["targetFingerprint"]
            and receipt.get("authorizationRef") == _authorization_ref(approval_id)
            and held_expiry == expires_at
            and row.get("id") == approval_id
            and row.get("step_id") == request_id
            and row.get("parameter_fingerprint") == fingerprint
        )
        if not bound or not self._intact(row, action, origin, params, request_id):
            return False
        return await self._backend.consume(approval_id) is True

    def _derive(self, request: Mapping[str, Any]) -> tuple[str, str, dict[str, Any], str, str]:
        request_id = _text(request.get("requestId"), 128)
        action = _text(request.get("action"), _MAX_ACTION)
        risk = _text(request.get("risk"), 16)
        fingerprint = _text(request.get("targetFingerprint"), 128)
        origin = _normalize_http_origin(request.get("origin"), error_code="AASF_PORT_MALFORMED")
        summary = request.get("summary", "")
        if not isinstance(summary, str):
            raise NEIASecurityError("AASF_PORT_MALFORMED")
        # The summary is page-influenced text shown to the user: redact first, then cap.
        safe_summary = str(redact_security_payload(summary))[:_SUMMARY_LIMIT]
        params: dict[str, Any] = {
            "targetFingerprint": fingerprint,
            "risk": risk,
            "summary": safe_summary,
        }
        full_action = ACTION_PREFIX + action
        return (
            full_action,
            origin,
            params,
            request_id,
            parameter_fingerprint(full_action, origin, params),
        )


def _text(value: object, limit: int) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise NEIASecurityError("AASF_PORT_MALFORMED")
    return value


def _now() -> float:
    return datetime.now(UTC).timestamp()


def _epoch(value: object) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise NEIASecurityError("AASF_RECEIPT_INVALID")
    return float(value)


def _parse_expiry(value: object) -> float:
    if not isinstance(value, str) or not value.strip():
        raise NEIASecurityError("AASF_RECEIPT_INVALID")
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as error:
        raise NEIASecurityError("AASF_RECEIPT_INVALID") from error
    if parsed.tzinfo is None:
        raise NEIASecurityError("AASF_RECEIPT_INVALID")
    return parsed.timestamp()


def _plain_uuid(value: str) -> bool:
    try:
        return str(uuid.UUID(value)) == value
    except ValueError:
        return False


def _authorization_ref(approval_id: str) -> str:
    return f"aasf:approval:{approval_id}"  # a reference only: never the signature


def _receipt(
    row: Mapping[str, Any], decision: str, request_id: str, target_fingerprint: str
) -> dict[str, Any]:
    approval_id = str(row["id"])
    receipt: dict[str, Any] = {
        "decision": decision,
        "approvalId": approval_id,
        "requestId": request_id,
        "policyVersion": POLICY_VERSION,
        "targetFingerprint": target_fingerprint,
        "expiresAt": datetime.fromtimestamp(_epoch(row.get("expires_at")), UTC).isoformat(),
    }
    if decision == "approved":
        receipt["authorizationRef"] = _authorization_ref(approval_id)
    return receipt
