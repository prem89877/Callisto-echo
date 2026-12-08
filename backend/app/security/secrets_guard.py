"""Recognises Supabase service-role / secret keys so they can be refused. Standard library only."""

import base64
import json
from typing import Final

SECRET_KEY_PREFIX: Final = "sb_secret_"


def _jwt_role(value: str) -> str | None:
    parts = value.split(".")
    if len(parts) != 3:
        return None
    payload = parts[1]
    try:
        raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
        data = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None
    role = data.get("role") if isinstance(data, dict) else None
    return role if isinstance(role, str) else None


def looks_like_service_role_key(value: str) -> bool:
    """True for ``sb_secret_...`` keys and for legacy JWT API keys whose role is service_role.

    Only the (unverified) payload is inspected; this is a safety net against configuring the
    wrong key, not an authentication check.
    """
    candidate = value.strip()
    if candidate.startswith(SECRET_KEY_PREFIX):
        return True
    return _jwt_role(candidate) == "service_role"
