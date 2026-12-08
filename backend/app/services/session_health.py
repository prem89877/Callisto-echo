"""Deterministic third-party browser session health evaluation (A7).

Consumes allow-listed observations from a trusted Local Browser runtime. It does not inspect
browser storage, receive credentials, make network requests, or call an LLM. The LLM may be
*told* the final state; it never produces it. Standard library only.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, fields
from enum import StrEnum
from fnmatch import fnmatchcase
from urllib.parse import urlsplit


class SessionState(StrEnum):
    ACTIVE = "ACTIVE"
    EXPIRED = "EXPIRED"
    UNKNOWN = "UNKNOWN"


class Condition(StrEnum):
    NONE = "NONE"
    NETWORK_FAILURE = "NETWORK_FAILURE"
    WEBSITE_OUTAGE = "WEBSITE_OUTAGE"
    CAPTCHA = "CAPTCHA"
    OTP_REQUIRED = "OTP_REQUIRED"
    ACCOUNT_RESTRICTED = "ACCOUNT_RESTRICTED"
    MAINTENANCE = "MAINTENANCE"
    AUTH_STATUS_UNKNOWN = "AUTH_STATUS_UNKNOWN"


@dataclass(frozen=True, slots=True)
class BrowserSignals:
    """Non-secret observations. Never carry cookies, headers, query strings or page text.

    Field names deliberately avoid the fragments blocked by ``security.forbidden_fields``
    (``otp``, ``captcha`` ...), so this contract can cross the server boundary unchanged.
    """

    site: str
    current_url: str = ""
    previous_url: str = ""
    navigation_redirected: bool = False
    http_status: int | None = None
    network_failed: bool = False
    browser_crashed: bool = False
    login_indicator: bool = False
    authenticated_indicator: bool = False
    logout_indicator: bool = False
    auth_error_indicator: bool = False
    second_factor_indicator: bool = False  # OTP / MFA prompt
    bot_challenge_indicator: bool = False  # CAPTCHA and similar
    restriction_indicator: bool = False
    maintenance_indicator: bool = False
    explicit_expiry_signal: bool = False


@dataclass(frozen=True, slots=True)
class SiteDetectionAdapter:
    """Versioned, website-specific rules. Paths are matched against the URL path only."""

    site_pattern: str
    version: str
    login_path_patterns: tuple[str, ...] = ()
    authenticated_path_patterns: tuple[str, ...] = ()
    login_hosts: tuple[str, ...] = ()  # external SSO hosts this site redirects to for login
    expiry_status_codes: frozenset[int] = frozenset({401})
    expiry_message_indicator: bool = True
    logout_indicator_supported: bool = True

    def matches(self, site: str) -> bool:
        return fnmatchcase(site.lower(), self.site_pattern.lower())


@dataclass(frozen=True, slots=True)
class SessionAssessment:
    state: SessionState
    condition: Condition = Condition.NONE
    reason_code: str = "insufficient_signals"
    adapter_version: str | None = None


class AdapterRegistry:
    """Versioned per-site rules. Missing or ambiguous matches deliberately fail closed."""

    def __init__(self, adapters: Iterable[SiteDetectionAdapter] = ()) -> None:
        self._adapters = tuple(adapters)

    def resolve(self, site: str) -> SiteDetectionAdapter | None:
        matches = [a for a in self._adapters if a.matches(site)]
        return matches[0] if len(matches) == 1 else None


def _host_and_path(url: str) -> tuple[str | None, str]:
    """Host (None if the URL has none) and normalised lowercase path; query/fragment dropped."""
    try:
        parts = urlsplit(url.strip())
        host = (parts.hostname or "").lower() or None
    except ValueError:
        return None, ""
    path = parts.path.lower()
    if len(path) > 1:
        path = path.rstrip("/")
    return host, path


def _host_belongs_to_site(host: str, site: str) -> bool:
    site = site.lower()
    return host == site or host.endswith("." + site)


def _matches_any(path: str, patterns: Iterable[str]) -> bool:
    return any(fnmatchcase(path, p.lower().rstrip("/") or "/") for p in patterns)


def _unknown(condition: Condition, reason: str, version: str | None) -> SessionAssessment:
    return SessionAssessment(SessionState.UNKNOWN, condition, reason, version)


class SessionHealthMonitor:
    """Pure function of (adapter rules, signals). No state, no I/O, no cached assessments."""

    def __init__(self, registry: AdapterRegistry) -> None:
        self.registry = registry

    def evaluate(self, signals: BrowserSignals) -> SessionAssessment:
        adapter = self.registry.resolve(signals.site)
        version = adapter.version if adapter else None
        unk = _unknown

        # Challenges, restrictions, maintenance and outages are NOT proof of expiry.
        if signals.second_factor_indicator:
            return unk(Condition.OTP_REQUIRED, "otp_required", version)
        if signals.bot_challenge_indicator:
            return unk(Condition.CAPTCHA, "captcha_required", version)
        if signals.restriction_indicator:
            return unk(Condition.ACCOUNT_RESTRICTED, "account_restricted", version)
        if signals.maintenance_indicator or signals.http_status == 503:
            return unk(Condition.MAINTENANCE, "site_maintenance", version)
        if signals.browser_crashed or signals.network_failed or signals.http_status == 408:
            return unk(Condition.NETWORK_FAILURE, "transport_unavailable", version)
        if signals.http_status in {500, 502, 504}:
            return unk(Condition.WEBSITE_OUTAGE, "website_unavailable", version)
        if adapter is None:
            return unk(Condition.AUTH_STATUS_UNKNOWN, "no_unique_site_adapter", None)

        host, path = _host_and_path(signals.current_url)
        on_login_host = host is not None and host in {h.lower() for h in adapter.login_hosts}
        if host is not None and not on_login_host and not _host_belongs_to_site(host, signals.site):
            # Never attribute another website's page to this site's session.
            return unk(Condition.AUTH_STATUS_UNKNOWN, "site_mismatch", version)

        login_path = on_login_host or _matches_any(path, adapter.login_path_patterns)
        authenticated_path = not on_login_host and _matches_any(
            path, adapter.authenticated_path_patterns
        )
        prev_host, prev_path = _host_and_path(signals.previous_url)
        came_from_authenticated_page = (
            prev_host is not None
            and _host_belongs_to_site(prev_host, signals.site)
            and _matches_any(prev_path, adapter.authenticated_path_patterns)
            and not _matches_any(prev_path, adapter.login_path_patterns)
        )
        redirected_to_login = (
            signals.navigation_redirected and login_path and came_from_authenticated_page
        )
        expired_status = signals.http_status in adapter.expiry_status_codes
        explicit_logout = signals.logout_indicator and adapter.logout_indicator_supported
        auth_error = signals.auth_error_indicator and adapter.expiry_message_indicator

        if signals.explicit_expiry_signal or explicit_logout or expired_status or auth_error:
            return SessionAssessment(
                SessionState.EXPIRED, Condition.NONE, "confirmed_expiry_signal", version
            )
        if (signals.login_indicator and login_path) or redirected_to_login:
            return SessionAssessment(
                SessionState.EXPIRED, Condition.NONE, "site_login_redirect", version
            )
        if signals.authenticated_indicator and authenticated_path and not login_path:
            if host is None:
                # Correct-website verification is mandatory before ACTIVE.
                return unk(Condition.AUTH_STATUS_UNKNOWN, "site_not_verified", version)
            return SessionAssessment(
                SessionState.ACTIVE, Condition.NONE, "authenticated_site_indicator", version
            )
        return unk(Condition.AUTH_STATUS_UNKNOWN, "ambiguous_authentication", version)


def sensitive_action_allowed(assessment: SessionAssessment) -> bool:
    """ACTIVE is necessary, never sufficient, for the separate action-authorization policy."""
    return assessment.state is SessionState.ACTIVE


def auth_required_status(assessment: SessionAssessment) -> str:
    """AASF session-status interface. BREM must not notify when this returns AUTH_REQUIRED."""
    return "AUTH_REQUIRED" if assessment.state is SessionState.EXPIRED else assessment.state.value


@dataclass(frozen=True, slots=True)
class RecoveryCheck:
    """Facts WORE gathers after re-authentication. Each must be True before resuming."""

    authenticated_account_verified: bool
    correct_site_verified: bool
    checkpoint_retrieved: bool
    external_state_rechecked: bool
    time_sensitive_data_revalidated: bool  # prices, availability, deadlines
    approvals_revalidated: bool  # re-approved if any action parameter changed
    intent_ledger_checked: bool
    unknown_external_actions_resolved: bool  # no submitted action left with unknown outcome
    fresh_authorization: bool
    pending_steps_only: bool


def recovery_blockers(assessment: SessionAssessment, check: RecoveryCheck) -> tuple[str, ...]:
    """Names of every unmet guard (empty tuple = may resume). Safe to write to the audit log."""
    blockers = [] if assessment.state is SessionState.ACTIVE else ["session_not_active"]
    blockers += [
        f.name
        for f in fields(check)
        if not getattr(check, f.name)
    ]
    return tuple(blockers)


def may_resume_recovered_task(assessment: SessionAssessment, check: RecoveryCheck) -> bool:
    """WORE-facing precondition; does not own or mutate run/checkpoint state."""
    return not recovery_blockers(assessment, check)
