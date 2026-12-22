"""Redaction and the AASF admin-access port shared by the webhook gateway and usage ledger."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import Any, Final, Protocol

from app.security.forbidden_fields import find_forbidden_keys

REDACTED: Final = "[redacted]"
_MAX_TEXT: Final = 256
_MAX_ITEMS: Final = 32
_BODY_KEYS: Final = frozenset(
    {"prompt", "response", "completion", "messages", "content", "body", "payload", "text"}
)
_PII_KEYS: Final = frozenset({"email", "phone", "contact", "mobile", "vpa", "address", "name"})
_SENSITIVE_VALUE: Final = re.compile(
    r"(?i)(bearer\s+\S+|eyJ[\w-]+\.[\w-]+\.[\w-]+|[\w.+-]+@[\w-]+(\.[\w-]+)*|\b\d{10,19}\b"
    r"|(access_token|refresh_token|client_secret|api_key)=[^&\s]+"
    r"|\b(sk|rzp|whsec)[_-][A-Za-z0-9_-]{8,})"
)


class AdminAccessPort(Protocol):
    """AASF decides admin RBAC. CIMS only asks."""

    async def allowed(self, *, actor_id: str, action: str) -> bool: ...


class AdminAccessDenied(PermissionError):
    pass


async def require_admin(access: AdminAccessPort | None, actor_id: str, action: str) -> None:
    """Fail closed when AASF is not wired, the actor is empty or AASF says no."""
    if access is None or not actor_id or not await access.allowed(actor_id=actor_id, action=action):
        raise AdminAccessDenied(f"admin action not permitted: {action}")


def redact_text(value: str) -> str:
    return _SENSITIVE_VALUE.sub(REDACTED, value)[:_MAX_TEXT]


def redact(value: Any, _depth: int = 0) -> Any:
    """Bounded copy with secrets, bodies and obvious personal data removed."""
    if _depth > 4:
        return None
    if isinstance(value, Mapping):
        clean: dict[str, Any] = {}
        for key, item in list(value.items())[:_MAX_ITEMS]:
            name = str(key)[:64]
            lowered = name.lower()
            if lowered in _BODY_KEYS or lowered in _PII_KEYS or find_forbidden_keys({name: None}):
                clean[name] = REDACTED
            else:
                clean[name] = redact(item, _depth + 1)
        return clean
    if isinstance(value, list | tuple):
        return [redact(item, _depth + 1) for item in value[:_MAX_ITEMS]]
    if isinstance(value, str):
        return redact_text(value)
    if value is None or isinstance(value, bool | int | float):
        return value
    return REDACTED
