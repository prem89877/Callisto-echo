"""UMCS Prompt 4 boundary tests that need no database (secret guard, classification mapping,
notification recipient isolation, privileged-operation auditing, service-role restrictions)."""

from __future__ import annotations

import asyncio
import logging
import pathlib
import re

import pytest

from app.security.data_protection import (
    LEGACY_CLASSIFICATION_MAP,
    Classification,
    normalize_classification,
)
from app.security.privileged import (
    PrivilegedOperationNotAllowedError,
    require_privileged_operation,
)
from app.umcs.notification_recipient import (
    UNRESOLVED_PLATFORM_REFERENCES,
    RecipientMappingUnavailable,
    ResolvedRecipient,
    resolve_notification_recipient,
)
from app.umcs.secret_guard import AuthenticationSecretRejected, reject_authentication_secrets

APP_DIR = pathlib.Path(__file__).resolve().parents[1] / "app"


# ---- classification mapping ------------------------------------------------------------
def test_exactly_four_canonical_levels() -> None:
    assert [c.value for c in Classification] == ["PUBLIC", "INTERNAL", "CONFIDENTIAL", "SECRET"]


def test_extra_sensitive_maps_to_secret_and_canonical_levels_are_kept() -> None:
    assert normalize_classification("EXTRA-SENSITIVE") is Classification.SECRET
    assert normalize_classification("extra sensitive".replace(" ", "_")) is Classification.SECRET
    assert normalize_classification("CONFIDENTIAL") is Classification.CONFIDENTIAL
    assert normalize_classification("SECRET") is Classification.SECRET


def test_legacy_sensitive_maps_to_confidential_by_owner_decision() -> None:
    assert LEGACY_CLASSIFICATION_MAP["SENSITIVE"] is Classification.CONFIDENTIAL
    assert normalize_classification("SENSITIVE") is Classification.CONFIDENTIAL
    assert normalize_classification("sensitive") is not Classification.SECRET


@pytest.mark.parametrize("value", ["RESTRICTED", "NORMAL", "TOP_SECRET", "", "LOW", "PERSONAL"])
def test_unknown_legacy_classification_fails_closed(value: str) -> None:
    with pytest.raises(ValueError):
        normalize_classification(value)


# ---- secret leakage / authentication secrets ------------------------------------------
@pytest.mark.parametrize(
    "text",
    [
        "my upi pin is 482913",
        "UPI PIN: 1234",
        "cvv = 123",
        "card security code is 998",
        "website password: hunter2xyz",
        "login password is Sup3rSecret",
        "passphrase=correct-horse-battery",
    ],
)
def test_authentication_secret_values_are_rejected(text: str) -> None:
    with pytest.raises(AuthenticationSecretRejected):
        reject_authentication_secrets(text=text)


@pytest.mark.parametrize("name", ["password", "upi_pin", "CVV", "card_number", "login_secret"])
def test_authentication_secret_field_names_are_rejected(name: str) -> None:
    with pytest.raises(AuthenticationSecretRejected):
        reject_authentication_secrets(field_names=(name,))


def test_ordinary_text_is_not_blocked() -> None:
    reject_authentication_secrets(text="Please remind me about the password reset flow tomorrow")
    reject_authentication_secrets(text="I prefer concise answers", field_names=("tone", "topic"))


def test_rejection_message_does_not_echo_the_secret() -> None:
    with pytest.raises(AuthenticationSecretRejected) as info:
        reject_authentication_secrets(text="upi pin is 482913")
    assert "482913" not in str(info.value)


# ---- service-role restrictions & privileged-operation auditing ------------------------
def test_privileged_allow_list_is_empty_and_denied_attempts_are_audited(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.WARNING, logger="callisto.security.privileged"):
        with pytest.raises(PrivilegedOperationNotAllowedError):
            require_privileged_operation("export_all_memories")
    assert "privileged_operation_denied" in caplog.text
    assert "export_all_memories" in caplog.text


def test_umcs_code_never_references_a_service_role_credential() -> None:
    pattern = re.compile(r"service_role_key|SUPABASE_SERVICE_ROLE|SUPABASE_SECRET_KEY", re.I)
    offenders = [
        str(path.relative_to(APP_DIR))
        for path in (APP_DIR / "umcs").rglob("*.py")
        if pattern.search(path.read_text(encoding="utf-8"))
    ]
    assert offenders == []


# ---- notification recipient isolation (NR-M08) ----------------------------------------
class _Resolver:
    def __init__(self, result: list[ResolvedRecipient] | Exception) -> None:
        self.result = result
        self.seen: dict[str, str] = {}

    async def resolve_authenticated_recipient(self, **kwargs: str) -> list[ResolvedRecipient]:
        self.seen = kwargs
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def _call(resolver: object | None, **overrides: str | None) -> ResolvedRecipient:
    args: dict[str, str | None] = {
        "authenticated_platform_subject": "platform-subject-1",
        "producer_identity": "producer-1",
        "event_reference": "evt-1",
    }
    args.update(overrides)
    return asyncio.run(resolve_notification_recipient(resolver=resolver, **args))  # type: ignore[arg-type]


def test_unresolved_contract_fails_closed_without_resolver() -> None:
    with pytest.raises(RecipientMappingUnavailable):
        _call(None)
    assert UNRESOLVED_PLATFORM_REFERENCES == "[VALIDATE WITH UMCS/platform owner]"


def test_producer_supplied_user_id_is_not_proof_of_ownership() -> None:
    real = ResolvedRecipient(user_id="u-real", tenant_id="u-real", mapping_ref="m1")
    resolver = _Resolver([real])
    result = _call(resolver, claimed_user_id="u-attacker")
    assert result.user_id == "u-real"
    assert "u-attacker" not in resolver.seen.values()


def test_recipient_mismatch_and_missing_or_ambiguous_mapping_fail_closed() -> None:
    a = ResolvedRecipient(user_id="u1", tenant_id="u1", mapping_ref="m1")
    b = ResolvedRecipient(user_id="u2", tenant_id="u2", mapping_ref="m2")
    for bad in ([], [a, b], [a, a]):
        with pytest.raises(RecipientMappingUnavailable):
            _call(_Resolver(bad))
    cross_tenant = ResolvedRecipient(user_id="u1", tenant_id="other", mapping_ref="m1")
    with pytest.raises(RecipientMappingUnavailable):
        _call(_Resolver([cross_tenant]))
    with pytest.raises(RecipientMappingUnavailable):
        _call(_Resolver(RuntimeError("db down")))
    with pytest.raises(RecipientMappingUnavailable):
        _call(_Resolver([a]), producer_identity=None)
