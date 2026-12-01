"""Request ID, request logging and last-resort error handling (pure ASGI)."""

import logging
import re
import time
import uuid
from typing import Final

from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.core.exceptions import internal_error_response

REQUEST_ID_HEADER: Final = "X-Request-ID"
_REQUEST_ID_PATTERN: Final = re.compile(r"^[A-Za-z0-9._-]{8,64}$")

request_logger = logging.getLogger("callisto.request")
error_logger = logging.getLogger("callisto.errors")


class RequestContextMiddleware:
    """Assigns ``X-Request-ID``, logs each request, and turns crashes into safe 500s."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = self._resolve_request_id(scope)
        scope.setdefault("state", {})["request_id"] = request_id
        status_code = 500
        response_started = False
        started_at = time.perf_counter()

        async def send_with_request_id(message: Message) -> None:
            nonlocal status_code, response_started
            if message["type"] == "http.response.start":
                response_started = True
                status_code = message["status"]
                message.setdefault("headers", [])
                MutableHeaders(scope=message)[REQUEST_ID_HEADER] = request_id
            await send(message)

        try:
            await self.app(scope, receive, send_with_request_id)
        except Exception:
            # Full traceback goes to the server log only, never to the client.
            error_logger.exception("Unhandled exception request_id=%s", request_id)
            if response_started:
                raise
            response = internal_error_response(request_id)
            await response(scope, receive, send_with_request_id)
        finally:
            duration_ms = (time.perf_counter() - started_at) * 1000
            request_logger.info(
                "%s %r -> %s (%.1f ms) request_id=%s",
                scope["method"],
                scope["path"],
                status_code,
                duration_ms,
                request_id,
            )

    @staticmethod
    def _resolve_request_id(scope: Scope) -> str:
        incoming = Headers(scope=scope).get(REQUEST_ID_HEADER)
        if incoming and _REQUEST_ID_PATTERN.fullmatch(incoming):
            return incoming
        return uuid.uuid4().hex
