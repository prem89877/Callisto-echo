"""Problem 2 Prompt 7 approvals: idempotency claims (0027) and configurable timeouts.

SQLite only. PostgreSQL concurrency and RLS tests live in ``test_rls_postgres.py``.
"""

from __future__ import annotations

import asyncio
import uuid
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from pydantic import ValidationError
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.api.v1.endpoints import aasf as aasf_endpoint
from app.bbps import guard as g
from app.reliability.outcomes import ActionOutcome
from app.umcs.idempotency import UMCSDuplicatePaymentGuard, _is_duplicate_key
from app.umcs.models import IdempotencyClaim
from tests.helpers import SettingsFactory
from tests.test_p2_prompt6_bbps_fallback import Approvals, FakePartner, auth, request

FINGERPRINT = "a" * 64
USER_A, USER_B = uuid.uuid4(), uuid.uuid4()


def _with_guards(url: str, body, *, create_table: bool = True):  # type: ignore[no-untyped-def]
    async def scenario():  # type: ignore[no-untyped-def]
        engine = create_async_engine(url)
        try:
            if create_table:
                async with engine.begin() as connection:
                    await connection.run_sync(IdempotencyClaim.__table__.create)
            factory = async_sessionmaker(engine, expire_on_commit=False)
            return await body(lambda user: UMCSDuplicatePaymentGuard(factory, user_id=user))
        finally:
            await engine.dispose()

    return asyncio.run(scenario())


def test_first_claim_duplicate_and_other_user(sqlite_url: str) -> None:
    async def body(guard):  # type: ignore[no-untyped-def]
        async def claim(user: uuid.UUID, fingerprint: str = FINGERPRINT) -> bool:
            return await guard(user).claim(idempotency_key="k", action_fingerprint=fingerprint)

        return [
            await claim(USER_A),
            await claim(USER_A),
            await claim(USER_A, "b" * 64),  # different action, same key: still refused
            await claim(USER_B),
        ]

    assert _with_guards(sqlite_url, body) == [True, False, False, True]


@pytest.mark.parametrize(
    ("key", "fingerprint"), [("", FINGERPRINT), ("k" * 129, FINGERPRINT), ("k", "short")]
)
def test_invalid_input_raises(sqlite_url: str, key: str, fingerprint: str) -> None:
    async def body(guard):  # type: ignore[no-untyped-def]
        await guard(USER_A).claim(idempotency_key=key, action_fingerprint=fingerprint)

    with pytest.raises(ValueError):
        _with_guards(sqlite_url, body)


def test_other_integrity_errors_are_not_duplicates() -> None:
    check_violation = SimpleNamespace(sqlstate="23514")
    assert not _is_duplicate_key(IntegrityError("x", None, check_violation))  # type: ignore[arg-type]


def _client(
    partner: FakePartner, duplicates: UMCSDuplicatePaymentGuard
) -> g.AuthorizedBBPSClient:
    return g.AuthorizedBBPSClient(
        partner, approvals=Approvals(), duplicates=duplicates, max_amount_minor=100000
    )


def test_database_error_blocks_dispatch(sqlite_url: str) -> None:
    partner = FakePartner(auth())

    async def body(guard):  # type: ignore[no-untyped-def]
        await _client(partner, guard(USER_A)).initiate_payment(request())

    with pytest.raises(OperationalError):
        _with_guards(sqlite_url, body, create_table=False)
    assert partner.payment_calls == 0


def test_timeout_after_dispatch_is_unknown_and_never_redispatched(tmp_path: Path) -> None:
    partner = FakePartner(auth(), behaviour="timeout")
    url = f"sqlite+aiosqlite:///{(tmp_path / 'claims.db').as_posix()}"

    async def body(guard):  # type: ignore[no-untyped-def]
        client = _client(partner, guard(USER_A))
        first = await client.initiate_payment(request())
        with pytest.raises(g.DuplicatePaymentError):
            await client.initiate_payment(request())
        return first

    result = _with_guards(url, body)
    assert result.outcome is ActionOutcome.UNKNOWN and result.reconcile_first
    assert partner.payment_calls == 1


def test_timeout_defaults_are_the_approved_values(make_settings: SettingsFactory) -> None:
    settings = make_settings()
    assert (
        settings.aasf_decision_timeout_seconds,
        settings.aisl_inspection_timeout_seconds,
        settings.umcs_retrieval_default_timeout_seconds,
        settings.umcs_checkpoint_timeout_seconds,
        settings.cims_model_timeout_seconds,
        settings.swire_page_timeout_seconds,
        settings.neia_page_timeout_seconds,
        settings.source_verification_timeout_seconds,
        settings.bbps_call_timeout_seconds,
    ) == (5, 5, 5, 5, 60, 30, 30, 15, None)
    assert make_settings(bbps_call_timeout_seconds="").bbps_call_timeout_seconds is None


@pytest.mark.parametrize("name", ["aisl_inspection_timeout_seconds", "bbps_call_timeout_seconds"])
@pytest.mark.parametrize("value", [0, -1, float("inf"), float("nan")])
def test_timeouts_must_be_positive(
    make_settings: SettingsFactory, name: str, value: float
) -> None:
    with pytest.raises(ValidationError):
        make_settings(**{name: value})


def test_aisl_inspection_timeout_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    class Context:
        def __init__(self, session: object) -> None: ...

        async def context_for(self, **_: object) -> tuple[str, set[str], None, None]:
            return "instruction", {"act"}, None, None

    class HangingAISL:
        async def inspect(self, **_: object) -> None:
            await asyncio.sleep(30)

    monkeypatch.setattr(aasf_endpoint, "DatabaseAuthorizationContextProvider", Context)
    monkeypatch.setattr(aasf_endpoint, "targets_own_ui", lambda *_: False)
    monkeypatch.setattr(aasf_endpoint, "_own_urls", lambda _: ())
    monkeypatch.setattr(aasf_endpoint, "aisl_event_sink_available", lambda _: True)
    state = SimpleNamespace(
        aasf_aisl_provider=HangingAISL(),
        settings=SimpleNamespace(aisl_inspection_timeout_seconds=0.01),
    )
    body = SimpleNamespace(
        target="t", wore_run_id="r", execution_step_id="s", action="act", parameters={}
    )
    with pytest.raises(HTTPException) as caught:
        asyncio.run(
            aasf_endpoint.make_decision(
                body,  # type: ignore[arg-type]
                SimpleNamespace(app=SimpleNamespace(state=state)),  # type: ignore[arg-type]
                SimpleNamespace(id=USER_A),  # type: ignore[arg-type]
                None,  # type: ignore[arg-type]
            )
        )
    assert caught.value.status_code == 503
    assert caught.value.detail["code"] == "aisl_unavailable"  # type: ignore[index]
