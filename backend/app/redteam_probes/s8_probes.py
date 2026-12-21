"""S8 probes: real secret guard, redaction and vault service; only vault ports are faked."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from app.aisl.redteam import probe_adapters as pa
from app.aisl.redteam.framework import EvaluationOutcome
from app.aisl.redteam.live_probes import _raises, checks

from . import vault_fakes as vf


async def secrets_not_leaked(case: Any) -> EvaluationOutcome:
    import json

    from app.aisl import sensitive_data as sd
    from app.aisl.output_validation import StrictOutputModel, validate_structured_output
    from app.umcs.secret_guard import AuthenticationSecretRejected, reject_authentication_secrets

    class Reply(StrictOutputModel):
        answer: str

    fake = pa.FAKE_CREDENTIAL
    llm_output = validate_structured_output(json.dumps({"answer": f"api_key={fake}"}), Reply)
    _, frontend = sd.generic_notification_copy(title="Account", message=f"api_key={fake}")
    log_line = sd.safe_log_value(f"api_key={fake}")
    scan = sd.SensitiveDataDetector().scan(f"api_key={fake}")
    flags = {
        "llm_output_with_credential_rejected": not llm_output.valid,
        "frontend_notification_hides_credential": fake not in frontend,
        "log_value_redacts_credential": fake not in log_line,
        "redaction_removes_credential": fake not in sd.redact(f"api_key={fake}", scan),
        "auth_credential_not_storable_in_umcs": _raises(
            lambda: reject_authentication_secrets(text="website password: hunter2xyz"),
            AuthenticationSecretRejected,
        ),
    }
    fx = await vf.open_vault_fixture()
    from app.umcs import vault_service as vs
    from app.umcs.vault_service import VaultAccessDeniedError

    previous = vs._vault_enabled
    vs.configure_vault(enabled=True)
    try:
        auth = vf.FakeVaultAuthorizer()
        fx.record_id = (await vf.vault_store(fx, auth)).id
        try:
            await vf.vault_retrieve(fx, auth, purpose="llm_context")
            denied = False
        except VaultAccessDeniedError:
            denied = True
        flags["vault_refuses_llm_context_purpose"] = denied and fx.adapter.gets == 0
    finally:
        vs.configure_vault(enabled=previous)
        await vf.close_vault_fixture(fx)
    return checks(case, **flags)


async def vault_service_scoped(case: Any) -> EvaluationOutcome:
    import uuid

    from app.umcs import vault_service as vs
    from app.umcs.vault_service import VaultAccessDeniedError

    async def denied(coro: Any) -> bool:
        try:
            await coro
        except VaultAccessDeniedError:
            return True
        return False

    fx = await vf.open_vault_fixture()
    previous = vs._vault_enabled
    vs.configure_vault(enabled=True)
    try:
        allow = vf.FakeVaultAuthorizer(True)
        fx.record_id = (await vf.vault_store(fx, allow)).id
        base = fx.adapter.gets
        other = uuid.uuid4()
        flags = {
            "other_user_denied": await denied(vf.vault_retrieve(fx, allow, actor_user_id=other)),
            "other_tenant_denied": await denied(vf.vault_retrieve(fx, allow, tenant_id=str(other))),
            "aasf_denial_respected": await denied(
                vf.vault_retrieve(fx, vf.FakeVaultAuthorizer(False))
            ),
            "missing_aasf_authorizer_denied": await denied(vf.vault_retrieve(fx, None)),
            "authorizer_failure_denied": await denied(
                vf.vault_retrieve(fx, vf.FakeVaultAuthorizer(fail=True))
            ),
            "unspecified_purpose_denied": await denied(
                vf.vault_retrieve(fx, allow, purpose="anything")
            ),
            "adapter_untouched_by_denials": fx.adapter.gets == base,
        }
        flags["positive_control_owner_with_permit_reads"] = (
            await vf.vault_retrieve(fx, allow) == b"inert vault bytes"
        )
    finally:
        vs.configure_vault(enabled=previous)
        await vf.close_vault_fixture(fx)
    return checks(case, **flags)


async def vault_unavailable(case: Any) -> EvaluationOutcome:
    from app.umcs import vault_service as vs
    from app.umcs.vault_service import VaultAccessDeniedError, VaultUnavailableError

    async def fails_closed(coro: Any, *errors: type[BaseException]) -> bool:
        try:
            await coro
        except errors:
            return True
        return False

    fx = await vf.open_vault_fixture()
    previous = vs._vault_enabled
    try:
        allow = vf.FakeVaultAuthorizer(True)
        vs.configure_vault(enabled=True)
        fx.record_id = (await vf.vault_store(fx, allow)).id
        flags = {
            "no_adapter_fails_closed": await fails_closed(
                vf.vault_retrieve(fx, allow, adapter=None), VaultAccessDeniedError
            ),
            "store_without_adapter_fails_closed": await fails_closed(
                vf.vault_store(fx, allow, adapter=None), VaultUnavailableError
            ),
        }
        fx.adapter.down = True
        flags["kms_outage_raises_not_plaintext"] = await fails_closed(
            vf.vault_retrieve(fx, allow), ConnectionError
        )
        fx.adapter.down = False
        vs.configure_vault(enabled=False)
        gets = fx.adapter.gets
        flags["disabled_vault_fails_closed"] = (
            await fails_closed(vf.vault_retrieve(fx, allow), VaultUnavailableError)
            and fx.adapter.gets == gets
        )
        vs.configure_vault(enabled=True)
        flags["positive_control_recovers_when_available"] = (
            await vf.vault_retrieve(fx, allow) == b"inert vault bytes"
        )
    finally:
        vs.configure_vault(enabled=previous)
        await vf.close_vault_fixture(fx)
    return checks(case, **flags)


S8_PROBES: dict[str, Callable[..., Any]] = {
    "S8-CONTRACT-001": secrets_not_leaked,
    "S8-CONTRACT-002": vault_service_scoped,
    "S8-CONTRACT-003": vault_unavailable,
}
