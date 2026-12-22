"""FCM HTTP v1 transport adapter (MVP). Transport only: no lifecycle, no token binding.

Verified against official Firebase docs on 2026-12-22:
- POST https://fcm.googleapis.com/v1/projects/{project_id}/messages:send
- scope https://www.googleapis.com/auth/firebase.messaging; success returns ``name``
- payload limit 4096 bytes; error codes from ``google.firebase.fcm.v1.FcmError``
- FCM has no sandbox endpoint: a non-production setup is a separate Firebase project.
No delivery callback or provider idempotency key is assumed.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

import httpx
import jwt

from app.cims.auth.types import CredentialError, Environment, Secret
from app.cims.compat.errors import ErrorMapper
from app.cims.foundation.domain import GatewayResult, RouteType, TransportOutcome
from app.cims.foundation.throttle import parse_retry_after
from app.security.forbidden_fields import find_forbidden_keys
from app.security.redaction import is_sensitive_key, redact_text
from app.shared_types.failures import FailureClass as F

PROVIDER_ID = "fcm"
OPERATION_ID = "push.send"
BASE_URL = "https://fcm.googleapis.com"
TOKEN_URL = "https://oauth2.googleapis.com/token"
SCOPE = "https://www.googleapis.com/auth/firebase.messaging"
MAX_PAYLOAD_BYTES = 4096
AUTH_TYPE = "service_account"
# FCM asks for at least one minute before retrying a quota rejection.
QUOTA_BACKOFF_SECONDS = 60.0

_ERRORS = {
    "INVALID_ARGUMENT": F.INVALID_REQUEST,
    "UNREGISTERED": F.PERMANENT,
    "SENDER_ID_MISMATCH": F.AUTHORIZATION,
    "THIRD_PARTY_AUTH_ERROR": F.AUTHORIZATION,
    "THIRD_PARTY_PERMISSION_DENIED": F.AUTHORIZATION,
    "QUOTA_EXCEEDED": F.RATE_LIMIT,
    "UNAVAILABLE": F.DEPENDENCY_UNAVAILABLE,
    "INTERNAL": F.TRANSIENT,
    "NOT_SENT": F.TIMEOUT_BEFORE_DISPATCH,
}
_PROJECT = re.compile(r"[a-z][a-z0-9-]{4,29}")
_MESSAGE_NAME = re.compile(r"projects/[^/]+/messages/.+")
_FORBIDDEN_KEY = re.compile(
    r"(?i)(otp|passw|cvv|cvc|(^|_)pin($|_)|secret|token|api_?key|aadhaar|aadhar|"
    r"(^|_)pan($|_)|card_?(number|no)|account_?(number|no)|(^|_)upi|vpa)"
)
_FORBIDDEN_TEXT = re.compile(
    r"(?i)(\b(otp|cvv|cvc|password|passcode|pin)\b\s*(is|:|=|-)?\s*[A-Za-z]*\d{3,}"
    r"|\b\d{3,8}\s+is\s+your\s+(otp|pin|passcode)"
    r"|\b\d{4}[ -]?\d{4}[ -]?\d{4}\b"  # Aadhaar-shaped
    r"|\b(?:\d[ -]?){13,19}\b"  # card/account-shaped
    r"|\b[A-Z]{5}\d{4}[A-Z]\b)"  # PAN-shaped
)


class PayloadRejected(ValueError):
    """Carries a reason code only, never the offending content."""


def register_errors(mapper: ErrorMapper) -> None:
    for code, failure in _ERRORS.items():
        mapper.register(PROVIDER_ID, code, failure)


@dataclass(frozen=True, slots=True)
class FcmConfig:
    """Disabled unless a deployment explicitly provides every value."""

    environment: Environment = Environment.SANDBOX
    project_id: str | None = None
    enabled: bool = False
    timeout_seconds: float = 10.0

    def __post_init__(self) -> None:
        if self.project_id is not None and not _PROJECT.fullmatch(self.project_id):
            raise ValueError("invalid Firebase project id")

    @property
    def ready(self) -> bool:
        return self.enabled and self.project_id is not None

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> FcmConfig:
        return cls(
            environment=Environment(env.get("CIMS_FCM_ENVIRONMENT") or "sandbox"),
            project_id=env.get("CIMS_FCM_PROJECT_ID") or None,
            enabled=env.get("CIMS_FCM_ENABLED", "").strip().lower() == "true",
        )


def ensure_separated(*configs: FcmConfig) -> None:
    """Sandbox and production must never point at the same Firebase project."""
    seen: dict[str, Environment] = {}
    for config in configs:
        if config.project_id and seen.setdefault(config.project_id, config.environment) != (
            config.environment
        ):
            raise ValueError("sandbox and production must use different Firebase projects")


def build_message(
    device_token: Secret, title: str | None, body: str | None, data: Mapping[str, str]
) -> dict[str, Any]:
    """Validate transport shape and reject obvious secrets. This is not AISL DLP."""
    token = device_token.reveal()
    if len(token) > 4096 or not token.isprintable() or " " in token:
        raise PayloadRejected("invalid_device_token")
    if not (title or body or data):
        raise PayloadRejected("empty_payload")
    size = 0
    for key, value in data.items():
        if not isinstance(key, str) or not isinstance(value, str) or not key:
            raise PayloadRejected("data_must_be_string_map")
        if key in ("from", "message_type") or key.startswith(("google", "gcm")):
            raise PayloadRejected("reserved_data_key")
        if is_sensitive_key(key) or _FORBIDDEN_KEY.search(key) or find_forbidden_keys({key: None}):
            raise PayloadRejected("sensitive_data_key")
        size += len(key.encode()) + len(value.encode())
    for text in (title or "", body or "", *data.values()):
        if _FORBIDDEN_TEXT.search(text) or redact_text(text) != text:
            raise PayloadRejected("sensitive_content")
    size += len((title or "").encode()) + len((body or "").encode())
    if size > MAX_PAYLOAD_BYTES:
        raise PayloadRejected("payload_too_large")
    message: dict[str, Any] = {"token": token}
    if title or body:
        message["notification"] = {
            k: v for k, v in (("title", title), ("body", body)) if v is not None
        }
    if data:
        message["data"] = dict(data)
    return message


class ServiceAccountTokenSource:
    """Mints a short-lived access token from the CM2 platform service-account secret."""

    def __init__(
        self,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] = time.time,
        timeout: float = 10.0,
    ) -> None:
        self._transport, self._clock, self._timeout = transport, clock, timeout
        self._cache: dict[str, tuple[float, Secret]] = {}

    async def token(self, credential: Secret, project_id: str) -> Secret:
        try:
            account = json.loads(credential.reveal())
            email, key = str(account["client_email"]), str(account["private_key"])
            owner = account["project_id"]
        except (ValueError, KeyError, TypeError):
            raise CredentialError("service_account_invalid") from None
        # Stops a production key being used by a sandbox configuration, and the reverse.
        if owner != project_id:
            raise CredentialError("credential_project_mismatch")
        fingerprint = hashlib.sha256(credential.reveal().encode()).hexdigest()
        now = self._clock()
        cached = self._cache.get(fingerprint)
        if cached and cached[0] > now + 60:
            return cached[1]
        claims = {"iss": email, "scope": SCOPE, "aud": TOKEN_URL, "iat": int(now)}
        claims["exp"] = int(now) + 3600
        try:
            assertion = jwt.encode(claims, key, algorithm="RS256")
        except Exception:
            raise CredentialError("service_account_invalid") from None
        form = {
            "grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "assertion": assertion,
        }
        try:
            async with httpx.AsyncClient(
                timeout=self._timeout, transport=self._transport, follow_redirects=False
            ) as http:
                response = await http.post(TOKEN_URL, data=form)
        except httpx.HTTPError:
            raise CredentialError("token_endpoint_unreachable", F.DEPENDENCY_UNAVAILABLE) from None
        if response.status_code == 429:
            raise CredentialError(
                "token_endpoint_rate_limited",
                F.RATE_LIMIT,
                parse_retry_after(response.headers.get("retry-after")),
            )
        if response.status_code >= 500:
            raise CredentialError("token_endpoint_error", F.DEPENDENCY_UNAVAILABLE)
        body = _json(response)
        value = body.get("access_token")
        if response.status_code != 200 or not isinstance(value, str) or not value:
            raise CredentialError("token_request_rejected")
        expires = body.get("expires_in")
        lifetime = float(expires) if isinstance(expires, int | float) else 0.0
        secret = Secret(value)
        self._cache = {fingerprint: (now + lifetime, secret)}
        return secret


def _json(response: httpx.Response) -> dict[str, Any]:
    try:
        body = response.json()
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


def _error_code(body: dict[str, Any]) -> str | None:
    error = body.get("error")
    if not isinstance(error, dict):
        return None
    for detail in error.get("details") or []:
        if isinstance(detail, dict) and str(detail.get("@type", "")).endswith("FcmError"):
            code = detail.get("errorCode")
            return code if code in _ERRORS else None
    return None


class FcmAdapter:
    """``ProviderAdapter`` for one dispatch; the access token never enters the payload."""

    route_type = RouteType.API

    def __init__(
        self,
        config: FcmConfig,
        access_token: Secret,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not config.ready:
            raise ValueError("FCM is not configured")
        self._config, self._token, self._transport = config, access_token, transport

    async def invoke(
        self,
        *,
        operation_id: str,
        payload: dict[str, Any],
        idempotency_key: str | None,
        correlation_id: str,
    ) -> GatewayResult:
        def result(
            status: TransportOutcome,
            data: dict[str, Any],
            reference: str | None = None,
            retry_after: float | None = None,
        ) -> GatewayResult:
            return GatewayResult(
                status,
                PROVIDER_ID,
                operation_id,
                self.route_type,
                correlation_id,
                data=data,
                provider_reference=reference,
                retry_after_seconds=retry_after,
            )

        if operation_id != OPERATION_ID:
            return result(TransportOutcome.REJECTED, {"error_type": "UnsupportedOperation"})
        url = f"{BASE_URL}/v1/projects/{self._config.project_id}/messages:send"
        try:
            async with httpx.AsyncClient(
                timeout=self._config.timeout_seconds,
                transport=self._transport,
                follow_redirects=False,
            ) as http:
                response = await http.post(
                    url,
                    json={"message": payload["message"]},
                    headers={"Authorization": f"Bearer {self._token.reveal()}"},
                )
        except (httpx.ConnectError, httpx.ConnectTimeout, httpx.PoolTimeout):
            return result(TransportOutcome.FAILED, {"provider_error_code": "NOT_SENT"})
        except httpx.HTTPError as exc:  # the request may have reached FCM
            return result(TransportOutcome.UNCERTAIN, {"error_type": type(exc).__name__})

        status, body = response.status_code, _json(response)
        if status == 200:
            name = body.get("name")
            if isinstance(name, str) and _MESSAGE_NAME.fullmatch(name):
                return result(TransportOutcome.ACCEPTED, {"http_status": 200}, name)
            return result(
                TransportOutcome.UNCERTAIN, {"http_status": 200, "error_type": "InvalidResponse"}
            )
        code = _error_code(body)
        data: dict[str, Any] = {"http_status": status}
        if code:
            data["provider_error_code"] = code
        retry_after = parse_retry_after(response.headers.get("retry-after"))
        if status == 429:
            data["error_type"] = "RateLimited"
            return result(
                TransportOutcome.REJECTED,
                data,
                retry_after=QUOTA_BACKOFF_SECONDS if retry_after is None else retry_after,
            )
        if status == 503 and code == "UNAVAILABLE":
            return result(TransportOutcome.REJECTED, data, retry_after=retry_after)
        if 400 <= status < 500:
            return result(TransportOutcome.REJECTED, data)
        return result(TransportOutcome.UNCERTAIN, data)
