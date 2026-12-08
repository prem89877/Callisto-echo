"""Detects field names that must never carry browser/session secrets to the server (A1).

The server stores *metadata* about a local browser profile only. Cookies, storage dumps,
passwords and OTP codes never leave the user's device. Standard library only.
"""

import re
from collections.abc import Mapping
from typing import Any, Final

_FORBIDDEN_FRAGMENTS: Final = (
    "cookie",
    "localstorage",
    "sessionstorage",
    "indexeddb",
    "storagestate",
    "password",
    "passwd",
    "passphrase",
    "otp",
    "totp",
    "mfacode",
    "captcha",
    "accesstoken",
    "refreshtoken",
    "sessiontoken",
    "authtoken",
    "bearer",
    "secret",
    "privatekey",
    "apikey",
    "cardnumber",
    "cvv",
    "cvc",
    "upipin",
    "mpin",
    "atmpin",
    "cardpin",
    "userdatadir",
    "profilepath",
    "profiledir",
)
_MAX_DEPTH: Final = 10


def _squash(key: str) -> str:
    """``Local-Storage`` / ``localStorage`` / ``local_storage`` all become ``localstorage``."""
    return re.sub(r"[^a-z0-9]", "", str(key).lower())


def is_forbidden_key(key: str) -> bool:
    squashed = _squash(key)
    return any(fragment in squashed for fragment in _FORBIDDEN_FRAGMENTS)


def find_forbidden_keys(value: Any, _path: str = "", _depth: int = 0) -> list[str]:
    """Dotted paths of every forbidden key in a nested structure."""
    if _depth > _MAX_DEPTH:
        return [_path or "<too deep>"]
    found: list[str] = []
    if isinstance(value, Mapping):
        for key, item in value.items():
            path = f"{_path}.{key}" if _path else str(key)
            if is_forbidden_key(str(key)):
                found.append(path)
            else:
                found.extend(find_forbidden_keys(item, path, _depth + 1))
    elif isinstance(value, list | tuple):
        for index, item in enumerate(value):
            found.extend(find_forbidden_keys(item, f"{_path}[{index}]", _depth + 1))
    return found


def strip_forbidden_keys(value: Any, _depth: int = 0) -> Any:
    """Copy of ``value`` without forbidden keys (used before persisting audit details)."""
    if _depth > _MAX_DEPTH:
        return None
    if isinstance(value, Mapping):
        return {
            str(k): strip_forbidden_keys(v, _depth + 1)
            for k, v in value.items()
            if not is_forbidden_key(str(k))
        }
    if isinstance(value, list | tuple):
        return [strip_forbidden_keys(v, _depth + 1) for v in value]
    return value
