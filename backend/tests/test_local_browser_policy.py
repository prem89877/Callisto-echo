"""Local Browser lifecycle policy (A1). Pure: no FastAPI/SQLAlchemy needed."""

import pytest

from app.security.local_browser_policy import (
    BrowserProfileStatus as S,
)
from app.security.local_browser_policy import (
    InvalidTransitionError,
    ReauthReason,
    can_transition,
    is_usable,
    normalize_site_domain,
    require_transition,
)


def test_only_active_profile_is_usable() -> None:
    assert is_usable(S.ACTIVE)
    for status in (S.NEEDS_REAUTH, S.DISCONNECTED, S.CLEARED):
        assert not is_usable(status)


def test_cleared_profile_cannot_become_active_without_relogin() -> None:
    assert not can_transition(S.CLEARED, S.ACTIVE)
    assert not can_transition(S.DISCONNECTED, S.ACTIVE)
    assert can_transition(S.CLEARED, S.NEEDS_REAUTH)


def test_login_confirmation_only_from_needs_reauth() -> None:
    assert can_transition(S.NEEDS_REAUTH, S.ACTIVE)
    assert not can_transition(S.ACTIVE, S.ACTIVE)


def test_require_transition_raises() -> None:
    with pytest.raises(InvalidTransitionError):
        require_transition(S.CLEARED, S.ACTIVE)


def test_every_reauth_reason_from_the_spec_exists() -> None:
    assert {r.value for r in ReauthReason} == {
        "initial_login",
        "session_revoked",
        "browser_data_cleared",
        "device_binding_changed",
        "browser_binding_changed",
        "fresh_verification_required",
        "session_expired",
    }


def test_site_domain_is_normalized() -> None:
    assert normalize_site_domain(" Shop.Example.COM. ") == "shop.example.com"


@pytest.mark.parametrize(
    "value",
    [
        "https://example.com",
        "example.com/path",
        "example.com:8443",
        "user@example.com",
        "localhost",
        "10.0.0.1",
        "-bad.example.com",
        "exa mple.com",
        "",
    ],
)
def test_bad_site_domain_rejected(value: str) -> None:
    with pytest.raises(ValueError):
        normalize_site_domain(value)
