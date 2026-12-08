"""Server-side policy for Local Browser sessions (A1). Standard library only.

The authenticated browser profile (cookies, storage, login state) lives ONLY on the user's
device. The server records metadata and lifecycle state so it can decide whether a browser
session may be used, and tells the local client when it must re-authenticate or wipe data.
"""

import re
from enum import StrEnum
from typing import Final


class BrowserProfileStatus(StrEnum):
    ACTIVE = "active"
    NEEDS_REAUTH = "needs_reauth"
    DISCONNECTED = "disconnected"
    CLEARED = "cleared"


class ReauthReason(StrEnum):
    INITIAL_LOGIN = "initial_login"
    SESSION_REVOKED = "session_revoked"
    BROWSER_DATA_CLEARED = "browser_data_cleared"
    DEVICE_BINDING_CHANGED = "device_binding_changed"
    BROWSER_BINDING_CHANGED = "browser_binding_changed"
    FRESH_VERIFICATION_REQUIRED = "fresh_verification_required"
    SESSION_EXPIRED = "session_expired"


S = BrowserProfileStatus
_ALLOWED: Final[dict[BrowserProfileStatus, frozenset[BrowserProfileStatus]]] = {
    S.ACTIVE: frozenset({S.NEEDS_REAUTH, S.DISCONNECTED, S.CLEARED}),
    S.NEEDS_REAUTH: frozenset({S.ACTIVE, S.NEEDS_REAUTH, S.DISCONNECTED, S.CLEARED}),
    S.DISCONNECTED: frozenset({S.NEEDS_REAUTH, S.DISCONNECTED, S.CLEARED}),
    S.CLEARED: frozenset({S.NEEDS_REAUTH, S.CLEARED}),
}


class InvalidTransitionError(ValueError):
    """The requested lifecycle change is not allowed from the current status."""


def can_transition(current: BrowserProfileStatus, target: BrowserProfileStatus) -> bool:
    return target in _ALLOWED[current]


def require_transition(current: BrowserProfileStatus, target: BrowserProfileStatus) -> None:
    if not can_transition(current, target):
        raise InvalidTransitionError(f"Cannot change status from {current} to {target}.")


def is_usable(status: BrowserProfileStatus) -> bool:
    """Only an ``active`` profile may be used for browser actions. Never assume otherwise."""
    return status is BrowserProfileStatus.ACTIVE


_LABEL: Final = re.compile(r"^[A-Za-z0-9.-]+$")


def normalize_site_domain(value: str) -> str:
    """Lower-cased bare hostname. Rejects schemes, paths, ports, credentials and IPs."""
    host = value.strip().lower().rstrip(".")
    if not host or len(host) > 253 or "." not in host:
        raise ValueError("site_domain must be a hostname such as 'example.com'.")
    labels = host.split(".")
    if any(not label or len(label) > 63 or not _LABEL.match(label) for label in labels):
        raise ValueError("site_domain must be a plain hostname without scheme, path or port.")
    if any(label.startswith("-") or label.endswith("-") for label in labels):
        raise ValueError("site_domain contains an invalid label.")
    if all(label.isdigit() for label in labels):
        raise ValueError("site_domain must not be an IP address.")
    return host
