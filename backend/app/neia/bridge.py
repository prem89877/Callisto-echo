"""Runs the TypeScript NEIA layer as a child process and talks neia.bridge/1 over stdio.

Local use only: the orchestrator and the user's browser are on the same machine.
Page-derived strings in captures and results stay UNTRUSTED (scan with AISL).
"""

from __future__ import annotations

import asyncio
import itertools
import json
import logging
import os
import shutil
from collections.abc import Awaitable, Callable, Coroutine, Mapping
from pathlib import Path
from typing import Any, Protocol

from app.aisl.neia_adapter import NEIAPageSnapshot, snapshot_from_wire
from app.neia.security import (
    NEIASecurityError,
    redact_security_payload,
    validate_aasf_receipt,
    validate_cims_decision,
)

SERVER = Path(__file__).resolve().parents[3] / "neia" / "src" / "bridge" / "server.ts"
_LINE_LIMIT = 16 * 1024 * 1024
_LOG = logging.getLogger(__name__)

ApprovalHandler = Callable[[str], Awaitable[bool]]
# (origin, operation) -> CIMS decision in the camelCase CIMSOperationCapability shape, or None.
CapabilityHandler = Callable[[str, str], Awaitable[Mapping[str, Any] | None]]
AuditHandler = Callable[[dict[str, Any]], Awaitable[None]]
# AASF permit for ``action.execute``: parsed request -> True only for a valid, unconsumed PERMIT.
PermitCheck = Callable[[dict[str, Any]], Awaitable[bool]]
# UI notice about a human handoff: type, correlationId, step, state and (at begin) page.
HandoffHandler = Callable[[dict[str, Any]], Awaitable[None]]


class AASFHandler(Protocol):
    """Upstream AASF. NEIA never creates or verifies a receipt itself."""

    async def request_approval(self, request: Mapping[str, Any]) -> Mapping[str, Any]: ...

    async def verify_receipt(
        self, receipt: Mapping[str, Any], request: Mapping[str, Any]
    ) -> bool: ...


_CAPABILITY_KEYS = {
    "providerRef": "provider_ref",
    "origin": "origin",
    "automation": "automation",
    "allowedOperations": "allowed_operations",
    "restrictedOperations": "restricted_operations",
    "requiredAuthentication": "required_authentication",
    "route": "route",
    "humanSteps": "human_steps",
    "limitations": "limitations",
    "policyReference": "policy_reference",
    "reviewedAt": "reviewed_at",
    "reviewStatus": "review_status",
}
_REQUEST_KEYS = {
    "requestId": "request_id",
    "action": "action",
    "origin": "origin",
    "risk": "risk",
    "targetFingerprint": "target_fingerprint",
    "summary": "summary",
}
_RECEIPT_KEYS = {
    "decision": "decision",
    "approvalId": "approval_id",
    "requestId": "request_id",
    "policyVersion": "policy_version",
    "approvedAt": "approved_at",
    "expiresAt": "expires_at",
    "targetFingerprint": "target_fingerprint",
    "authorizationRef": "authorization_ref",
}
_DECISIONS = {"approved", "denied", "expired", "pending"}
_UPSTREAM_METHODS = {"capability.request", "aasf.request", "aasf.verify"}


def _pick(value: object, keys: Mapping[str, str], code: str) -> dict[str, Any]:
    """Keep only contract fields."""
    if not isinstance(value, Mapping):
        raise NEIASecurityError(code)
    return {name: value[name] for name in keys if name in value}


def _snake(value: Mapping[str, Any], keys: Mapping[str, str]) -> dict[str, Any]:
    return {keys[name]: item for name, item in value.items()}


class NEIABridgeError(RuntimeError):
    """``outcome_unknown`` means an action may have run: never retry it blindly."""

    def __init__(self, code: str, message: str, *, outcome_unknown: bool = False) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.outcome_unknown = outcome_unknown


def default_command() -> list[str]:
    node = shutil.which("node")
    if node is None:
        raise NEIABridgeError("NODE_MISSING", "Node.js 22.6+ is required")
    return [node, "--no-warnings", "--experimental-strip-types", str(SERVER)]


class NEIABridge:
    """Implements ``NEIAActionPort`` and ``NEIACapturePort``.

    Without ``capability_handler`` every website action is denied, and without
    ``aasf_handler`` every consequential action is denied. ``approve`` is only used
    when the child runs with ``NEIA_ALLOW_LEGACY_APPROVALS=1`` (development).
    """

    def __init__(
        self,
        *,
        approve: ApprovalHandler | None = None,
        capability_handler: CapabilityHandler | None = None,
        aasf_handler: AASFHandler | None = None,
        audit_sink: AuditHandler | None = None,
        handoff_handler: HandoffHandler | None = None,
        permit_check: PermitCheck | None = None,
        command: list[str] | None = None,
        env: Mapping[str, str] | None = None,
        timeout: float = 120.0,
        action_timeout: float = 600.0,
    ) -> None:
        self._approve = approve
        self._capability_handler = capability_handler
        self._aasf_handler = aasf_handler
        self._audit_sink = audit_sink
        self._handoff_handler = handoff_handler
        self._permit_check = permit_check
        self._audits: set[asyncio.Task[None]] = set()
        self._command = command
        self._env = dict(env or {})
        self._timeout = timeout
        self._action_timeout = action_timeout
        self._process: asyncio.subprocess.Process | None = None
        self._reader: asyncio.Task[None] | None = None
        self._pending: dict[int, asyncio.Future[Any]] = {}
        self._approvals: set[asyncio.Task[None]] = set()
        self._ids = itertools.count(1)

    async def __aenter__(self) -> NEIABridge:
        self._process = await asyncio.create_subprocess_exec(
            *(self._command or default_command()),
            stdin=asyncio.subprocess.PIPE,
            stdout=asyncio.subprocess.PIPE,
            env={**os.environ, **self._env},
            limit=_LINE_LIMIT,
        )
        self._reader = asyncio.create_task(self._read())
        return self

    async def __aexit__(self, *_: object) -> None:
        process, self._process = self._process, None
        if process is None:
            return
        for task in self._approvals:
            task.cancel()
        if process.stdin is not None:
            process.stdin.close()  # the server stops the browser and exits
        try:
            await asyncio.wait_for(process.wait(), 15)
        except TimeoutError:
            process.kill()
            await process.wait()
        if self._reader is not None:
            await self._reader
        if self._audits:
            _done, unfinished = await asyncio.wait(self._audits, timeout=2)
            for task in unfinished:
                task.cancel()

    async def start_session(self, user_id: str, profile_id: str, *, headless: bool = False) -> None:
        await self._call(
            "session.start", {"userId": user_id, "profileId": profile_id, "headless": headless}
        )

    async def stop_session(self) -> None:
        for task in self._approvals:  # pending decisions are void once the session stops
            task.cancel()
        await self._call("session.stop", {})

    async def new_tab(self) -> str:
        return str((await self._call("tab.new", {}))["targetId"])

    async def handoff_begin(self, step: str, request_id: str) -> None:
        """``step`` is captcha, otp or authentication. The user acts in the browser only."""
        await self._call("handoff.begin", {"step": step, "requestId": request_id})

    async def handoff_complete(self) -> None:
        """Takes no value on purpose: NEIA judges completion from the page."""
        await self._call("handoff.complete", {})

    async def capture(self, target_id: str, query: str | None = None) -> dict[str, Any]:
        params: dict[str, Any] = {"targetId": target_id}
        if query is not None:
            params["query"] = query
        result: dict[str, Any] = await self._call("context.capture", params)
        return result

    async def capture_and_inspect(self, source_id: str) -> NEIAPageSnapshot:
        """``source_id`` is the tab's targetId."""
        return snapshot_from_wire(source_id, (await self.capture(source_id))["wire"])

    async def execute(self, request_json: str) -> str:
        """Send a ``build_request`` payload; validate the reply with ``parse_result``.

        Fail closed: without a ``permit_check`` that returns True for this exact request,
        nothing is sent to the browser (``NO_PERMIT``, outcome known: not executed).
        """
        request = json.loads(request_json)
        if self._permit_check is None or not isinstance(request, dict):
            raise NEIABridgeError("NO_PERMIT", "action.execute requires an AASF permit")
        try:
            permitted = await self._permit_check(request) is True
        except Exception as error:
            raise NEIABridgeError("NO_PERMIT", "AASF permit check failed") from error
        if not permitted:
            raise NEIABridgeError("NO_PERMIT", "AASF did not permit this action")
        result = await self._call(
            "action.execute",
            {"request": request},
            timeout=self._action_timeout,
            mutating=True,
        )
        return json.dumps(result)

    async def _call(
        self,
        method: str,
        params: dict[str, Any],
        *,
        timeout: float | None = None,
        mutating: bool = False,
    ) -> Any:
        if self._process is None or self._reader is None or self._reader.done():
            raise NEIABridgeError("BRIDGE_CLOSED", "NEIA process is not running")
        request_id = next(self._ids)
        future: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        self._pending[request_id] = future
        try:
            await self._write({"id": request_id, "method": method, "params": params})
            return await asyncio.wait_for(future, timeout or self._timeout)
        except TimeoutError as error:
            raise NEIABridgeError(
                "TIMEOUT", f"{method} got no reply", outcome_unknown=mutating
            ) from error
        except (ConnectionError, NEIABridgeError) as error:
            code = error.code if isinstance(error, NEIABridgeError) else "BRIDGE_CLOSED"
            unknown = mutating and code in {"BRIDGE_CLOSED", "INTERNAL"}
            raise NEIABridgeError(code, str(error), outcome_unknown=unknown) from error
        finally:
            self._pending.pop(request_id, None)

    async def _write(self, message: dict[str, Any]) -> None:
        if self._process is None or self._process.stdin is None:
            raise NEIABridgeError("BRIDGE_CLOSED", "NEIA process is not running")
        self._process.stdin.write(json.dumps(message).encode() + b"\n")
        await self._process.stdin.drain()

    async def _read(self) -> None:
        assert self._process is not None and self._process.stdout is not None
        stdout = self._process.stdout
        try:
            while line := await stdout.readline():
                self._receive(line)
        finally:
            for future in self._pending.values():
                if not future.done():
                    future.set_exception(NEIABridgeError("BRIDGE_CLOSED", "NEIA process exited"))

    def _receive(self, line: bytes) -> None:
        try:
            message = json.loads(line)
            method = message.get("method")
            if method == "audit.event":
                self._record(message)
                return
            if method == "handoff.notice":
                self._notify_handoff(message)
                return
            message_id = message["id"]
        except (ValueError, KeyError, TypeError, AttributeError):
            return
        if method == "approval.request":
            summary = str(message.get("params", {}).get("summary", ""))
            self._spawn(self._answer(message_id, summary))
            return
        if method in _UPSTREAM_METHODS:
            self._spawn(self._serve(message_id, method, message.get("params")))
            return
        future = self._pending.get(message_id)
        if future is None or future.done():
            return
        if "error" in message:
            error = message["error"]
            detail = str(redact_security_payload(str(error["message"])))
            future.set_exception(NEIABridgeError(str(error["code"]), detail))
        else:
            future.set_result(message.get("result"))

    def _spawn(self, work: Coroutine[Any, Any, None]) -> None:
        task = asyncio.create_task(work)
        self._approvals.add(task)
        task.add_done_callback(self._approvals.discard)

    def _record(self, message: Mapping[str, Any]) -> None:
        params = message.get("params")
        event = params.get("event") if isinstance(params, Mapping) else None
        if self._audit_sink is None or not isinstance(event, dict):
            return
        task = asyncio.create_task(self._deliver(redact_security_payload(event)))
        self._audits.add(task)
        task.add_done_callback(self._audits.discard)

    def _notify_handoff(self, message: Mapping[str, Any]) -> None:
        params = message.get("params")
        notice = params.get("notice") if isinstance(params, Mapping) else None
        if self._handoff_handler is not None and isinstance(notice, dict):
            self._spawn(self._deliver_handoff(redact_security_payload(notice)))

    async def _deliver_handoff(self, notice: dict[str, Any]) -> None:
        assert self._handoff_handler is not None
        try:
            await self._handoff_handler(notice)
        except Exception:  # a UI listener cannot change the handoff
            _LOG.warning("NEIA handoff handler failed")

    async def _deliver(self, event: dict[str, Any]) -> None:
        assert self._audit_sink is not None
        try:
            await self._audit_sink(event)
        except Exception:  # an audit failure never changes or blocks an action
            _LOG.warning("NEIA audit sink failed")

    async def _answer(self, approval_id: object, summary: str) -> None:
        approved = False
        try:
            if self._approve is not None:
                approved = await self._approve(summary) is True
        except Exception:  # a broken approval handler must never approve
            approved = False
        decision = "approved" if approved else "denied"
        await self._reply({"id": approval_id, "result": {"decision": decision}})

    async def _serve(self, request_id: object, method: str, params: object) -> None:
        """Answer a CIMS/AASF request from the child. Any problem is a denial."""
        prefix = "CIMS_LOOKUP" if method == "capability.request" else "AASF_PORT"
        try:
            if not isinstance(params, Mapping):
                raise NEIASecurityError(f"{prefix}_MALFORMED")
            if method == "capability.request":
                result: Any = await self._capability(params)
            elif method == "aasf.request":
                result = await self._approval(params)
            else:
                result = await self._verify(params)
            reply = {"id": request_id, "result": result}
            json.dumps(reply)  # a handler may return something that cannot be sent
        except NEIASecurityError as error:
            reply = {"id": request_id, "error": {"code": error.code}}
        except Exception:  # handler text may hold secrets: only a fixed code leaves
            reply = {"id": request_id, "error": {"code": f"{prefix}_FAILED"}}
        await self._reply(reply)

    async def _capability(self, params: Mapping[str, Any]) -> dict[str, Any] | None:
        if self._capability_handler is None:
            raise NEIASecurityError("CIMS_ADAPTER_REQUIRED")
        origin, operation = params.get("origin"), params.get("operation")
        if not isinstance(origin, str) or not isinstance(operation, str):
            raise NEIASecurityError("CIMS_LOOKUP_MALFORMED")
        decision = await self._capability_handler(origin, operation)
        if decision is None:
            return None
        picked = _pick(decision, _CAPABILITY_KEYS, "CIMS_CAPABILITY_MISSING")
        # Reviewed decisions with only captcha/otp/authentication human steps are forwarded so the
        # TypeScript engine can stop the action (human_step_required), start the local handoff
        # and resume only after it verified those steps. Python cannot verify a step itself;
        # any other human step, and every other check, still denies here.
        validate_cims_decision(
            _snake(picked, _CAPABILITY_KEYS),
            origin=origin,
            operation=operation,
            allow_verifiable_human_steps=True,
        )
        return picked

    async def _approval(self, params: Mapping[str, Any]) -> dict[str, Any]:
        if self._aasf_handler is None:
            raise NEIASecurityError("AASF_PORT_REQUIRED")
        request = _pick(params.get("request"), _REQUEST_KEYS, "AASF_PORT_MALFORMED")
        receipt = _pick(
            await self._aasf_handler.request_approval(request),
            _RECEIPT_KEYS,
            "AASF_RECEIPT_INVALID",
        )
        if receipt.get("decision") not in _DECISIONS:
            raise NEIASecurityError("AASF_RECEIPT_INVALID")
        return receipt

    async def _verify(self, params: Mapping[str, Any]) -> dict[str, bool]:
        if self._aasf_handler is None:
            raise NEIASecurityError("AASF_PORT_REQUIRED")
        request = _pick(params.get("request"), _REQUEST_KEYS, "AASF_PORT_MALFORMED")
        receipt = _pick(params.get("receipt"), _RECEIPT_KEYS, "AASF_RECEIPT_INVALID")
        # Verification comes only from the upstream handler; NEIA never asserts it.
        verified = await self._aasf_handler.verify_receipt(receipt, request) is True
        validate_aasf_receipt(
            _snake(receipt, _RECEIPT_KEYS), _snake(request, _REQUEST_KEYS), verified=verified
        )
        return {"valid": True}

    async def _reply(self, message: dict[str, Any]) -> None:
        try:
            await self._write(message)
        except (ConnectionError, NEIABridgeError):
            pass  # the child is gone; it cannot act on the reply anyway
