"""Centralised exception handling with a consistent JSON error envelope."""

import logging
import re
from http import HTTPStatus

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import exc as sa_exc
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.schemas.common import ErrorBody, ErrorDetail, ErrorResponse

logger = logging.getLogger("callisto.errors")

INTERNAL_ERROR_MESSAGE = "An unexpected error occurred. Please try again later."


class AppError(Exception):
    """Domain error that is safe to show to API clients."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int = 400,
        code: str = "bad_request",
        details: list[ErrorDetail] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.code = code
        self.details = details
        self.headers = headers


def _request_id(request: Request) -> str | None:
    return getattr(request.state, "request_id", None)


def _status_code_slug(status_code: int) -> str:
    try:
        phrase = HTTPStatus(status_code).phrase
    except ValueError:
        return "http_error"
    return re.sub(r"\W+", "_", phrase.lower()).strip("_")


def error_response(
    status_code: int,
    code: str,
    message: str,
    *,
    request_id: str | None,
    details: list[ErrorDetail] | None = None,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    body = ErrorResponse(
        error=ErrorBody(code=code, message=message, details=details, request_id=request_id)
    )
    return JSONResponse(
        status_code=status_code,
        content=body.model_dump(mode="json", exclude_none=True),
        headers=headers,
    )


def internal_error_response(request_id: str | None) -> JSONResponse:
    """Generic 500 body. Never includes exception text or stack traces."""
    return error_response(
        500, "internal_server_error", INTERNAL_ERROR_MESSAGE, request_id=request_id
    )


async def app_error_handler(request: Request, exc: AppError) -> JSONResponse:
    logger.warning("AppError %s (%s): %s", exc.code, exc.status_code, exc.message)
    return error_response(
        exc.status_code,
        exc.code,
        exc.message,
        request_id=_request_id(request),
        details=exc.details,
        headers=exc.headers,
    )


async def http_exception_handler(request: Request, exc: StarletteHTTPException) -> JSONResponse:
    status_code = exc.status_code
    if status_code >= 500:
        logger.error("HTTP %s raised: %r", status_code, exc.detail)
        message = INTERNAL_ERROR_MESSAGE
    elif isinstance(exc.detail, str):
        message = exc.detail
    else:
        message = HTTPStatus(status_code).phrase
    return error_response(
        status_code,
        _status_code_slug(status_code),
        message,
        request_id=_request_id(request),
        headers=dict(exc.headers) if exc.headers else None,
    )


async def validation_exception_handler(
    request: Request, exc: RequestValidationError
) -> JSONResponse:
    # Only loc/msg/type are exposed; the submitted input is deliberately omitted.
    details = [
        ErrorDetail(
            field=".".join(str(part) for part in error["loc"]),
            message=str(error["msg"]),
            type=str(error["type"]),
        )
        for error in exc.errors()
    ]
    return error_response(
        422,
        "validation_error",
        "Request validation failed.",
        request_id=_request_id(request),
        details=details,
    )


async def database_error_handler(request: Request, exc: sa_exc.SQLAlchemyError) -> JSONResponse:
    """Map database errors to safe responses; never expose SQL, parameters or hosts."""
    settings = request.app.state.settings
    # SQLAlchemy error text embeds the SQL statement, so only the class name is logged
    # in production. Elsewhere the traceback is kept to help debugging.
    logger.error(
        "Database error (%s)", type(exc).__name__, exc_info=None if settings.is_production else exc
    )
    if isinstance(exc, sa_exc.OperationalError | sa_exc.InterfaceError | sa_exc.TimeoutError):
        return error_response(
            503,
            "database_unavailable",
            "The database is temporarily unavailable. Please try again later.",
            request_id=_request_id(request),
        )
    return error_response(
        500, "database_error", "A database error occurred.", request_id=_request_id(request)
    )


def register_exception_handlers(app: FastAPI) -> None:
    """Register handlers.

    Unhandled exceptions (500) are intentionally handled in
    ``RequestContextMiddleware`` rather than via ``add_exception_handler(Exception)``:
    Starlette runs that handler outside the CORS middleware, so browsers would lose the
    CORS headers on 500 responses.
    """
    app.add_exception_handler(
        AppError,
        app_error_handler,  # type: ignore[arg-type]
    )
    app.add_exception_handler(
        StarletteHTTPException,
        http_exception_handler,  # type: ignore[arg-type]
    )
    app.add_exception_handler(
        RequestValidationError,
        validation_exception_handler,  # type: ignore[arg-type]
    )
    app.add_exception_handler(
        sa_exc.SQLAlchemyError,
        database_error_handler,  # type: ignore[arg-type]
    )
