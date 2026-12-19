"""Admin gate audits every attempt; Razorpay webhook verifies, dedupes and fails closed."""

import hashlib
import hmac
import json
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from app.api.admin_gate import require_admin_operation
from app.api.deps import get_current_user, get_db_session
from app.main import create_app
from app.security.admin_access import AdminGrant
from tests.helpers import SettingsFactory

SECRET = "whsec_test_" + "x" * 24
ACTOR = uuid.uuid4()


# ---- admin gate ------------------------------------------------------------------------
class FakeSession:
    def __init__(self, log):
        self.log, self.commits = log, 0

    def add(self, row):
        self.log.append(row)

    async def flush(self):
        pass

    async def commit(self):
        self.commits += 1

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


def _grant(**kw) -> AdminGrant:
    base = dict(
        actor_user_id=ACTOR,
        role="security_admin",
        permitted_operations=frozenset({"view_security_monitoring"}),
        subject_user_id=None,
        expires_at=datetime.now(UTC) + timedelta(minutes=10),
        mfa_verified=True,
    )
    return AdminGrant(**(base | kw))


def _request(grant, log, *, factory=True, provider=True):
    class Provider:
        async def grant_for(self, **kw):
            if isinstance(grant, Exception):
                raise grant
            return grant

    state = SimpleNamespace(
        aasf_admin_policy_provider=Provider() if provider else None,
        db_session_factory=(lambda: FakeSession(log)) if factory else None,
    )
    return SimpleNamespace(app=SimpleNamespace(state=state))


USER = SimpleNamespace(id=ACTOR, authentication_level="aal2")


async def _gate(request, user=USER, op="view_security_monitoring"):
    return await require_admin_operation(request, user, op, denied_code="admin_required")


async def _status(request, user=USER, op="view_security_monitoring") -> int:
    from fastapi import HTTPException

    try:
        await _gate(request, user, op)
    except HTTPException as error:
        return error.status_code
    return 200


@pytest.mark.asyncio
async def test_allowed_attempt_is_audited() -> None:
    log: list = []
    assert await _status(_request(_grant(), log)) == 200
    assert [r.result for r in log] == ["ALLOWED"]


@pytest.mark.asyncio
async def test_denied_attempts_are_audited_and_403() -> None:
    cases = [
        (None, USER),  # no grant
        (_grant(), SimpleNamespace(id=ACTOR, authentication_level="aal1")),  # no MFA level
        (_grant(mfa_verified=False), USER),
        (_grant(expires_at=datetime.now(UTC) - timedelta(seconds=1)), USER),
        (_grant(permitted_operations=frozenset({"other"})), USER),
    ]
    for grant, user in cases:
        log: list = []
        assert await _status(_request(grant, log), user) == 403
        assert [r.result for r in log] == ["DENIED"]


@pytest.mark.asyncio
async def test_denied_row_is_committed_before_403() -> None:
    sessions: list[FakeSession] = []
    log: list = []

    def factory():
        s = FakeSession(log)
        sessions.append(s)
        return s

    request = _request(None, log)
    request.app.state.db_session_factory = factory
    assert await _status(request) == 403
    assert sessions[0].commits == 1


@pytest.mark.asyncio
async def test_missing_provider_factory_or_provider_error_is_503() -> None:
    assert await _status(_request(_grant(), [], provider=False)) == 503
    assert await _status(_request(_grant(), [], factory=False)) == 503
    assert await _status(_request(RuntimeError("idp down"), [])) == 503


@pytest.mark.asyncio
async def test_audit_write_failure_refuses_access() -> None:
    class Broken(FakeSession):
        async def flush(self):
            raise RuntimeError("db down")

    request = _request(_grant(), [])
    request.app.state.db_session_factory = lambda: Broken([])
    assert await _status(request) == 503


def test_security_monitoring_route_uses_the_gate(make_settings: SettingsFactory) -> None:
    app = create_app(make_settings())
    log: list = []
    app.state.db_session_factory = lambda: FakeSession(log)
    app.state.aasf_admin_policy_provider = _request(None, log).app.state.aasf_admin_policy_provider
    app.dependency_overrides[get_current_user] = lambda: USER
    app.dependency_overrides[get_db_session] = lambda: FakeSession([])
    with TestClient(app) as client:
        response = client.get("/api/v1/security-monitoring/alerts")
    assert response.status_code == 403
    assert response.json()["error"]["code"] == "forbidden"  # envelope hides the inner code
    assert [r.result for r in log] == ["DENIED"]


# ---- webhook ---------------------------------------------------------------------------
class WebhookSession:
    def __init__(self, store: set, fail: bool = False):
        self.store, self.fail, self.commits, self.rollbacks = store, fail, 0, 0

    async def execute(self, statement, params=None):
        if self.fail:
            raise OperationalError("x", {}, Exception("db down"))
        key = (params["provider"], params["event_id"])
        new = key not in self.store
        self.store.add(key)
        return SimpleNamespace(rowcount=1 if new else 0)

    async def commit(self):
        self.commits += 1

    async def rollback(self):
        self.rollbacks += 1


def _sign(body: bytes, secret: str = SECRET) -> str:
    return hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


def _client(make_settings, session, *, secret: str | None = SECRET) -> TestClient:
    app: FastAPI = create_app(make_settings(razorpay_webhook_secret=secret))
    app.dependency_overrides[get_db_session] = lambda: session
    return TestClient(app)


BODY = json.dumps({"event": "payment.captured", "payload": {"payment": {}}}).encode()
URL = "/api/v1/webhooks/razorpay"


def _post(client, body=BODY, sig=None, event_id="evt_1"):
    headers = {"x-razorpay-signature": sig if sig is not None else _sign(body)}
    if event_id is not None:
        headers["x-razorpay-event-id"] = event_id
    return client.post(URL, content=body, headers=headers)


def test_valid_event_recorded_then_duplicate_is_noop(make_settings) -> None:
    store: set = set()
    session = WebhookSession(store)
    with _client(make_settings, session) as client:
        first, second = _post(client), _post(client)
    assert first.status_code == 200 and first.json() == {"status": "accepted"}
    assert second.status_code == 200 and second.json() == {"status": "duplicate"}
    assert store == {("razorpay", "evt_1")} and session.commits == 2


def test_bad_or_missing_signature_is_401_and_stores_nothing(make_settings) -> None:
    store: set = set()
    with _client(make_settings, WebhookSession(store)) as client:
        assert _post(client, sig="0" * 64).status_code == 401
        assert _post(client, sig=_sign(BODY, "other-secret")).status_code == 401
        assert (
            client.post(URL, content=BODY, headers={"x-razorpay-event-id": "e"}).status_code == 401
        )
        tampered = BODY.replace(b"captured", b"refunded")
        assert _post(client, body=tampered, sig=_sign(BODY)).status_code == 401
    assert store == set()


def test_not_configured_is_503(make_settings) -> None:
    with _client(make_settings, WebhookSession(set()), secret=None) as client:
        assert _post(client).status_code == 503


def test_malformed_event_and_missing_event_id_are_400(make_settings) -> None:
    store: set = set()
    with _client(make_settings, WebhookSession(store)) as client:
        assert _post(client, event_id=None).status_code == 400
        assert _post(client, event_id="bad id\x01").status_code == 400
        bad = b'{"event": 5, "payload": {}}'
        assert _post(client, body=bad).status_code == 400
        long_type = json.dumps({"event": "e" * 100, "payload": {}}).encode()
        assert _post(client, body=long_type).status_code == 400
    assert store == set()


def test_oversized_body_is_413(make_settings) -> None:
    big = b'{"event":"x","payload":{},"pad":"' + b"a" * 300_000 + b'"}'
    with _client(make_settings, WebhookSession(set())) as client:
        assert _post(client, body=big).status_code == 413


def test_storage_failure_is_503_so_provider_retries(make_settings) -> None:
    session = WebhookSession(set(), fail=True)
    with _client(make_settings, session) as client:
        assert _post(client).status_code == 503
    assert session.rollbacks == 1
