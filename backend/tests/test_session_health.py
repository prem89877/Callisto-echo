import ast
import dataclasses
from pathlib import Path

import pytest

from app.security.forbidden_fields import strip_forbidden_keys
from app.security.session_enforcement import (
    AUDIT_ACTION_ALLOWED,
    AUDIT_ACTION_BLOCKED,
    AUDIT_ACTION_RECOVERY,
    SessionBlockedError,
    brem_may_create_session_notification,
    enforce_session,
    notification_owner,
    reauth_dedupe_key,
    recovery_audit,
    recovery_audit_details,
    require_active_session,
    session_decision_audit,
)
from app.services.session_health import (
    AdapterRegistry,
    BrowserSignals,
    Condition,
    RecoveryCheck,
    SessionHealthMonitor,
    SessionState,
    SiteDetectionAdapter,
    auth_required_status,
    may_resume_recovered_task,
    recovery_blockers,
)

SITE = "shop.example"
ADAPTER = SiteDetectionAdapter(
    site_pattern=SITE,
    version="1.0.0",
    login_path_patterns=("/login", "/account/sign-in"),
    authenticated_path_patterns=("/account/*", "/dashboard"),
    login_hosts=("sso.idp.example",),
)
MONITOR = SessionHealthMonitor(AdapterRegistry([ADAPTER]))
DASH = f"https://{SITE}/dashboard"
LOGIN = f"https://{SITE}/login"


def assess(monitor=MONITOR, **kwargs):
    return monitor.evaluate(BrowserSignals(site=SITE, **kwargs))


def active():
    return assess(current_url=DASH, authenticated_indicator=True)


def full_check(**override):
    base = {f.name: True for f in dataclasses.fields(RecoveryCheck)}
    base.update(override)
    return RecoveryCheck(**base)


# 1-3 core states -----------------------------------------------------------------------
def test_active_session():
    result = active()
    assert result.state is SessionState.ACTIVE
    require_active_session(result)
    assert enforce_session(result).allowed


def test_expired_session_blocks_everything_and_notifies_via_aasf():
    result = assess(explicit_expiry_signal=True, current_url=DASH)
    assert result.state is SessionState.EXPIRED
    assert auth_required_status(result) == "AUTH_REQUIRED"
    assert notification_owner(result) == "AASF"
    for sensitive in (True, False):
        decision = enforce_session(result, sensitive=sensitive)
        assert not decision.allowed and decision.wore_should_pause
        assert decision.request_reauth_notification
    with pytest.raises(SessionBlockedError):
        require_active_session(result)


def test_unknown_session_blocks_sensitive_only():
    result = assess(current_url=f"https://{SITE}/")
    assert result.state is SessionState.UNKNOWN
    with pytest.raises(PermissionError):
        require_active_session(result)
    assert not enforce_session(result, sensitive=True).allowed
    assert enforce_session(result, sensitive=False).allowed
    assert notification_owner(result) is None
    assert not enforce_session(result).request_reauth_notification


# 4-5 redirect / logout -----------------------------------------------------------------
def test_login_redirect_with_query_string_stripped_path_matching():
    result = assess(current_url=f"{LOGIN}/", login_indicator=True, navigation_redirected=True)
    assert result.state is SessionState.EXPIRED
    assert result.reason_code == "site_login_redirect"


def test_login_redirect_to_registered_sso_host():
    result = assess(current_url="https://sso.idp.example/auth", login_indicator=True)
    assert result.state is SessionState.EXPIRED


def test_redirect_from_authenticated_page_to_login_uses_redirect_and_previous_url():
    redirected = assess(
        current_url=LOGIN,
        previous_url=f"{DASH}?tab=orders",
        navigation_redirected=True,
    )
    assert redirected.state is SessionState.EXPIRED
    assert redirected.reason_code == "site_login_redirect"

    # Fail closed if redirect flag is False or previous_url is from another site.
    not_redirected = assess(current_url=LOGIN, previous_url=DASH, navigation_redirected=False)
    assert not_redirected.state is SessionState.UNKNOWN
    foreign_prev = assess(
        current_url=LOGIN,
        previous_url="https://evil.example/dashboard",
        navigation_redirected=True,
    )
    assert foreign_prev.state is SessionState.UNKNOWN


def test_website_logout():
    assert assess(current_url=DASH, logout_indicator=True).state is SessionState.EXPIRED


def test_auth_error_message_expires_only_when_adapter_supports_it():
    assert assess(current_url=DASH, auth_error_indicator=True).state is SessionState.EXPIRED
    strict = SiteDetectionAdapter(SITE, "1.0.1", expiry_message_indicator=False)
    result = assess(SessionHealthMonitor(AdapterRegistry([strict])), auth_error_indicator=True)
    assert result.state is SessionState.UNKNOWN


# 6-10 conditions that are NOT expiry ----------------------------------------------------
@pytest.mark.parametrize(
    ("kwargs", "condition"),
    [
        ({"second_factor_indicator": True}, Condition.OTP_REQUIRED),
        ({"bot_challenge_indicator": True}, Condition.CAPTCHA),
        ({"restriction_indicator": True}, Condition.ACCOUNT_RESTRICTED),
        ({"network_failed": True}, Condition.NETWORK_FAILURE),
        ({"browser_crashed": True}, Condition.NETWORK_FAILURE),
        ({"http_status": 408}, Condition.NETWORK_FAILURE),
        ({"maintenance_indicator": True}, Condition.MAINTENANCE),
        ({"http_status": 503}, Condition.MAINTENANCE),
        ({"http_status": 500}, Condition.WEBSITE_OUTAGE),
        ({"http_status": 502}, Condition.WEBSITE_OUTAGE),
        ({"http_status": 504}, Condition.WEBSITE_OUTAGE),
    ],
)
def test_non_expiry_conditions_are_unknown_with_distinct_condition(kwargs, condition):
    result = assess(current_url=LOGIN, login_indicator=True, **kwargs)
    assert (result.state, result.condition) == (SessionState.UNKNOWN, condition)
    assert not enforce_session(result).allowed


def test_retry_later_conditions_do_not_ask_user_to_intervene():
    outage = enforce_session(assess(http_status=502))
    otp = enforce_session(assess(second_factor_indicator=True))
    assert not outage.requires_user_intervention
    assert otp.requires_user_intervention and not otp.request_reauth_notification


# 11-12 expiry during navigation / after an external action --------------------------------
def test_session_expiry_during_navigation():
    result = assess(
        current_url=LOGIN,
        login_indicator=True,
        navigation_redirected=True,
        previous_url=DASH,
    )
    assert result.state is SessionState.EXPIRED
    assert enforce_session(result).wore_should_pause


def test_session_expiry_after_external_action_blocks_followup():
    result = assess(current_url=f"https://{SITE}/account/orders", http_status=401)
    assert result.state is SessionState.EXPIRED
    assert not enforce_session(result, sensitive=False).allowed


def test_expiry_or_unknown_after_submission_marks_outcome_unknown():
    expired = assess(current_url=LOGIN, login_indicator=True)
    unknown = assess(current_url=f"https://{SITE}/")

    dec_expired = enforce_session(expired, external_action_in_flight=True)
    assert dec_expired.external_action_outcome_unknown
    assert not dec_expired.allowed and dec_expired.wore_should_pause

    dec_unknown = enforce_session(unknown, sensitive=False, external_action_in_flight=True)
    assert dec_unknown.external_action_outcome_unknown
    assert not dec_unknown.allowed and dec_unknown.wore_should_pause

    dec_active = enforce_session(active(), external_action_in_flight=True)
    assert not dec_active.external_action_outcome_unknown
    assert dec_active.allowed and not dec_active.wore_should_pause

    assert not enforce_session(expired).external_action_outcome_unknown


def test_expiry_before_cancellation_blocks_and_returns_auth_required():
    expired = assess(current_url=f"https://{SITE}/account/orders", http_status=401)
    for sensitive in (True, False):
        decision = enforce_session(expired, sensitive=sensitive)
        assert not decision.allowed
        assert decision.wore_should_pause
        assert decision.session_status == "AUTH_REQUIRED"
        assert decision.request_reauth_notification
    with pytest.raises(SessionBlockedError):
        require_active_session(expired)


# 13 re-authentication -------------------------------------------------------------------
def test_reauthentication_needs_fresh_site_evidence_on_correct_host():
    assert active().state is SessionState.ACTIVE
    # Authenticated indicator on a different website must never become ACTIVE.
    other = assess(current_url="https://evil.example/dashboard", authenticated_indicator=True)
    assert other.state is SessionState.UNKNOWN and other.reason_code == "site_mismatch"
    # Lookalike suffix is not a subdomain.
    lookalike = assess(
        current_url="https://notshop.example/dashboard",
        authenticated_indicator=True,
    )
    assert lookalike.state is SessionState.UNKNOWN
    # A bare path cannot prove the correct website.
    bare = assess(current_url="/dashboard", authenticated_indicator=True)
    assert bare.state is SessionState.UNKNOWN and bare.reason_code == "site_not_verified"
    # Indicator without an authenticated path is not enough.
    assert (
        assess(current_url=f"https://{SITE}/", authenticated_indicator=True).state
        is SessionState.UNKNOWN
    )


def test_login_page_with_authenticated_indicator_is_not_active():
    result = assess(current_url=LOGIN, authenticated_indicator=True)
    assert result.state is not SessionState.ACTIVE


def test_failed_reauthentication_blocks_resume():
    still_expired = assess(current_url=LOGIN, login_indicator=True)
    still_unknown = assess(current_url=f"https://{SITE}/")
    for result in (still_expired, still_unknown):
        assert not may_resume_recovered_task(result, full_check())
        assert recovery_blockers(result, full_check()) == ("session_not_active",)
        assert not enforce_session(result).allowed


def test_otp_and_captcha_during_reauth_stay_unknown_never_active():
    otp = assess(
        current_url=DASH,
        authenticated_indicator=True,
        second_factor_indicator=True,
    )
    captcha = assess(
        current_url=DASH,
        authenticated_indicator=True,
        bot_challenge_indicator=True,
    )
    assert (otp.state, otp.condition) == (SessionState.UNKNOWN, Condition.OTP_REQUIRED)
    assert (captcha.state, captcha.condition) == (SessionState.UNKNOWN, Condition.CAPTCHA)
    for result in (otp, captcha):
        assert not may_resume_recovered_task(result, full_check())
        decision = enforce_session(result)
        assert not decision.allowed
        assert not decision.request_reauth_notification


# 14 application restart / crash recovery ------------------------------------------------
def test_application_restart_has_no_cached_state():
    before = active()
    restarted = SessionHealthMonitor(AdapterRegistry([ADAPTER]))  # fresh process
    assert before.state is SessionState.ACTIVE
    assert restarted.evaluate(BrowserSignals(site=SITE)).state is SessionState.UNKNOWN
    assert (
        restarted.evaluate(
            BrowserSignals(site=SITE, current_url=DASH, authenticated_indicator=True)
        ).state
        is SessionState.ACTIVE
    )


def test_recovery_after_browser_crash_requires_fresh_active_assessment():
    crashed = assess(current_url=DASH, authenticated_indicator=True, browser_crashed=True)
    assert (crashed.state, crashed.condition) == (SessionState.UNKNOWN, Condition.NETWORK_FAILURE)
    assert not may_resume_recovered_task(crashed, full_check())
    assert recovery_blockers(crashed, full_check()) == ("session_not_active",)

    post_crash_no_evidence = SessionHealthMonitor(AdapterRegistry([ADAPTER])).evaluate(
        BrowserSignals(site=SITE)
    )
    assert not may_resume_recovered_task(post_crash_no_evidence, full_check())

    fresh_active = active()
    assert may_resume_recovered_task(fresh_active, full_check())


# 15-16 safe resume / no duplicate actions ---------------------------------------------------
def test_safe_task_resume_requires_every_guard():
    ok = active()
    assert may_resume_recovered_task(ok, full_check())
    assert recovery_blockers(ok, full_check()) == ()
    for f in dataclasses.fields(RecoveryCheck):
        check = full_check(**{f.name: False})
        assert not may_resume_recovered_task(ok, check), f.name
        assert recovery_blockers(ok, check) == (f.name,)


def test_resume_blocked_unless_session_active_again():
    for result in (assess(explicit_expiry_signal=True), assess(current_url=f"https://{SITE}/")):
        assert recovery_blockers(result, full_check()) == ("session_not_active",)


def test_no_duplicate_external_action_without_ledger_and_resolved_unknowns():
    ok = active()
    assert not may_resume_recovered_task(ok, full_check(intent_ledger_checked=False))
    assert not may_resume_recovered_task(ok, full_check(unknown_external_actions_resolved=False))
    assert not may_resume_recovered_task(ok, full_check(pending_steps_only=False))
    assert not may_resume_recovered_task(ok, full_check(time_sensitive_data_revalidated=False))
    assert not may_resume_recovered_task(ok, full_check(approvals_revalidated=False))


def test_recovery_audit_details_list_blockers_without_secrets():
    details = recovery_audit_details(active(), full_check(intent_ledger_checked=False))
    assert details == {"may_resume": False, "blockers": ["intent_ledger_checked"]}


def test_audit_helpers_build_safe_payloads_without_urls_or_secrets():
    blocked_decision = enforce_session(
        assess(current_url=f"{LOGIN}?token=secret", login_indicator=True),
        external_action_in_flight=True,
    )
    blocked_payload = session_decision_audit(blocked_decision)
    assert blocked_payload["action"] == AUDIT_ACTION_BLOCKED
    assert blocked_payload["outcome"] == "denied"
    assert blocked_payload["details"]["external_action_outcome_unknown"] is True

    allowed_payload = session_decision_audit(enforce_session(active()))
    assert allowed_payload["action"] == AUDIT_ACTION_ALLOWED
    assert allowed_payload["outcome"] == "success"

    rec_blocked = recovery_audit(active(), full_check(intent_ledger_checked=False))
    assert rec_blocked["action"] == AUDIT_ACTION_RECOVERY
    assert rec_blocked["outcome"] == "denied"
    assert rec_blocked["details"] == {"may_resume": False, "blockers": ["intent_ledger_checked"]}

    rec_allowed = recovery_audit(active(), full_check())
    assert rec_allowed["action"] == AUDIT_ACTION_RECOVERY
    assert rec_allowed["outcome"] == "success"

    for payload in (blocked_payload, allowed_payload, rec_blocked, rec_allowed):
        assert strip_forbidden_keys(payload) == payload
        assert strip_forbidden_keys(payload["details"]) == payload["details"]
        text = repr(payload)
        assert "http" not in text
        assert SITE not in text
        assert "secret" not in text


# Notification ownership -------------------------------------------------------------------
def test_brem_does_not_duplicate_auth_required_notifications():
    expired = auth_required_status(assess(explicit_expiry_signal=True))
    assert not brem_may_create_session_notification(expired)
    assert brem_may_create_session_notification("ACTIVE")
    assert reauth_dedupe_key("run-1", "Shop.Example") == reauth_dedupe_key("run-1", SITE)
    assert reauth_dedupe_key("run-1", SITE) != reauth_dedupe_key("run-2", SITE)


# Adapter behaviour ------------------------------------------------------------------------
def test_unmatched_site_is_unknown():
    monitor = SessionHealthMonitor(AdapterRegistry())
    result = monitor.evaluate(BrowserSignals(site="unknown.example", login_indicator=True))
    assert result.state is SessionState.UNKNOWN
    assert result.reason_code == "no_unique_site_adapter"


def test_ambiguous_adapter_matches_are_unknown():
    registry = AdapterRegistry([ADAPTER, SiteDetectionAdapter("shop.*", "2.0.0")])
    result = SessionHealthMonitor(registry).evaluate(BrowserSignals(site=SITE))
    assert result.state is SessionState.UNKNOWN


def test_adapters_are_per_site_and_versioned():
    other = SiteDetectionAdapter(
        "bank.example",
        "3.1.0",
        login_path_patterns=("/signin",),
        expiry_status_codes=frozenset({403}),
    )
    monitor = SessionHealthMonitor(AdapterRegistry([ADAPTER, other]))
    # 403 is expiry only for the site whose adapter says so.
    assert (
        monitor.evaluate(BrowserSignals(site="bank.example", http_status=403)).state
        is SessionState.EXPIRED
    )
    assert (
        monitor.evaluate(BrowserSignals(site=SITE, http_status=403)).state
        is SessionState.UNKNOWN
    )
    assert (
        monitor.evaluate(BrowserSignals(site="bank.example", http_status=403)).adapter_version
        == "3.1.0"
    )


# LLM is not the authority -----------------------------------------------------------------
def test_llm_is_not_in_detection_or_enforcement_path():
    root = Path(__file__).resolve().parents[1] / "app"
    banned = ("anthropic", "openai", "llm", "langchain", "httpx", "requests", "socket")
    for rel in ("services/session_health.py", "security/session_enforcement.py"):
        tree = ast.parse((root / rel).read_text())
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom):
                names = [node.module or ""]
            for name in names:
                assert not any(b in name.lower() for b in banned), (rel, name)


def test_result_depends_only_on_signals_not_on_any_free_text():
    signals = BrowserSignals(site=SITE, current_url=DASH, authenticated_indicator=True)
    assert MONITOR.evaluate(signals) == MONITOR.evaluate(signals)
    url_fields = {"site", "current_url", "previous_url"}
    free_text = {
        f.name
        for f in dataclasses.fields(BrowserSignals)
        if f.type in (str, "str") and f.name not in url_fields
    }
    assert free_text == set()


# Contract safety ----------------------------------------------------------------------------
def test_signal_and_audit_fields_pass_the_server_forbidden_field_guard():
    names = {f.name: True for f in dataclasses.fields(BrowserSignals)}
    assert strip_forbidden_keys(names) == names
    details = enforce_session(assess(second_factor_indicator=True)).audit_details()
    assert strip_forbidden_keys(details) == details
    assert "http" not in repr(details)


def test_audit_outcomes_match_database_constraint():
    allowed_values = {"success", "denied", "error"}  # audit_logs outcome CHECK constraint
    expired = assess(current_url=LOGIN, login_indicator=True)
    payloads = (
        session_decision_audit(enforce_session(expired)),
        session_decision_audit(enforce_session(active())),
        recovery_audit(active(), full_check()),
        recovery_audit(active(), full_check(intent_ledger_checked=False)),
    )
    for payload in payloads:
        assert payload["outcome"] in allowed_values


def test_session_enforcement_does_not_import_database_or_web_framework():
    root = Path(__file__).resolve().parents[1] / "app"
    banned = ("sqlalchemy", "fastapi", "app.security.audit", "app.db")
    tree = ast.parse((root / "security/session_enforcement.py").read_text())
    for node in ast.walk(tree):
        names = []
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or ""]
        for name in names:
            assert not any(name.lower().startswith(b) for b in banned), name
