"""CIMS Prompt 7: module contracts, fail-closed adapters, SSRF, admin reads, redaction."""

import asyncio

import pytest

from app.cims.compat.errors import ErrorMapper
from app.cims.contracts.adapters import (
    GuardedAdminAccess,
    GuardedAuthorization,
    GuardedBrowserEvidence,
    GuardedBrowserRuntime,
    GuardedModelSecurity,
    wore_outcome,
)
from app.cims.contracts.specs import SPECS
from app.cims.foundation.domain import GatewayResult, RouteType, TransportOutcome
from app.cims.ops.admin import AdminReadService, AdminViewName
from app.cims.redaction import AdminAccessDenied, redact_text
from app.cims.security.egress import UnsafeUrl, check_public_url, check_resolved_url

run = asyncio.run
ASK = {"provider_id": "p", "operation_id": "o", "subject_id": "u1", "correlation_id": "c"}


class Port:
    def __init__(self, value=True, *, error=None, delay=0.0):
        self.value, self.error, self.delay, self.calls = value, error, delay, []

    async def _answer(self, **kwargs):
        self.calls.append(kwargs)
        await asyncio.sleep(self.delay)
        if self.error:
            raise self.error
        return self.value

    authorize = allowed = model_approved = is_available = inspect = record = _answer


def test_every_module_has_a_complete_contract():
    owners = " ".join(f"{s.caller} {s.receiver}" for s in SPECS)
    for module in ("AASF", "WORE", "NEIA", "BREM", "AISL", "IARE", "DREM", "TOME", "SREM", "Admin"):
        assert module in owners
    assert len({s.name for s in SPECS}) == len(SPECS)
    assert all(s.errors and s.purpose and s.retry and s.owner and s.ids for s in SPECS)


@pytest.mark.parametrize(
    "inner",
    [None, Port(False), Port("yes"), Port(1), Port(error=RuntimeError()), Port(delay=1)],
)
def test_authorization_fails_closed(inner):
    assert run(GuardedAuthorization(inner, timeout=0.01).authorize(**ASK)) is False


def test_authorization_allows_only_literal_true_with_a_subject():
    port = Port(True)
    guard = GuardedAuthorization(port)
    assert run(guard.authorize(**ASK)) is True
    assert run(guard.authorize(**{**ASK, "subject_id": None})) is False
    assert len(port.calls) == 1


def test_other_guards_fail_closed():
    down = Port(error=ConnectionError())
    assert run(GuardedAdminAccess(down).allowed(actor_id="a", action="x")) is False
    model = GuardedModelSecurity(None)
    assert run(model.model_approved(provider_id="p", model_id="m", version="1")) is False
    assert run(GuardedBrowserRuntime(down).is_available(correlation_id="c")) is False


def test_evidence_must_match_the_request():
    ids = {"provider_id": "p", "operation_id": "o", "correlation_id": "c"}
    ok = GuardedBrowserEvidence(Port({**ids, "elements": []}))
    assert run(ok.inspect(**ids))["elements"] == []
    stale = GuardedBrowserEvidence(Port({**ids, "correlation_id": "old"}))
    assert run(stale.inspect(**ids)) == {}
    assert run(GuardedBrowserEvidence(Port("<html>")).inspect(**ids)) == {}


def _result(status, **data):
    return GatewayResult(status, "p", "o", RouteType.API, "c", data=data)


@pytest.mark.parametrize(
    ("status", "data", "needs"),
    [
        (TransportOutcome.UNCERTAIN, {}, True),
        (TransportOutcome.FAILED, {"http_status": 500}, True),
        (TransportOutcome.ACCEPTED, {}, True),
        (TransportOutcome.REJECTED, {"http_status": 400}, False),
    ],
)
def test_side_effect_reconciliation_flag(status, data, needs):
    out = wore_outcome(_result(status, **data), ErrorMapper(), side_effecting=True,
                       idempotency_key="r:s")
    assert out.needs_reconciliation is needs


def test_side_effect_requires_idempotency_key():
    with pytest.raises(ValueError):
        wore_outcome(_result(TransportOutcome.ACCEPTED), ErrorMapper(), side_effecting=True)


@pytest.mark.parametrize(
    "url",
    [
        "http://api.example.com", "https://127.0.0.1", "https://127.1", "https://2130706433",
        "https://0x7f.0.0.1", "https://[::1]", "https://[::ffff:10.0.0.1]",
        "https://169.254.169.254/latest", "https://localhost", "https://db.internal",
        "https://intranet", "https://u:pw@api.example.com", "https://api.example.com\\@10.0.0.1",
    ],
)
def test_ssrf_static_block(url):
    with pytest.raises(UnsafeUrl):
        check_public_url(url)


def test_ssrf_dns_and_allowlist():
    async def private(host, port):
        return ["93.184.216.34", "10.0.0.5"]

    async def public(host, port):
        return ["93.184.216.34"]

    with pytest.raises(UnsafeUrl):
        run(check_resolved_url("https://a.example.com", resolver=private))
    assert run(check_resolved_url("https://a.example.com", resolver=public))
    with pytest.raises(UnsafeUrl):
        check_public_url("https://evil.example.com", allowed_hosts=frozenset({"a.example.com"}))


class Source:
    def __init__(self, count=1):
        self.count, self.called = count, False

    async def rows(self, view, *, provider_id, limit, offset):
        self.called = True
        row = {"api_key": "k-123", "note": "Bearer abc.def", "email": "a@b.com"}
        return [dict(row) for _ in range(min(self.count, limit))]


def _read(service):
    return run(service.read(AdminViewName.HEALTH, actor_id="a", correlation_id="c"))


@pytest.mark.parametrize(
    ("access", "audit"),
    [(None, Port()), (Port(False), Port()), (Port(), None), (Port(), Port(error=OSError()))],
)
def test_admin_read_denied_leaks_nothing(access, audit):
    source = Source()
    with pytest.raises((AdminAccessDenied, PermissionError, OSError)):
        _read(AdminReadService(source, access=access, audit=audit))
    assert source.called is False


def test_admin_read_redacts_and_pages():
    view = _read(AdminReadService(Source(40), access=Port(), audit=Port()))
    assert len(view.rows) == 32 and view.next_offset == 32
    text = str(view.rows)
    assert "k-123" not in text and "abc.def" not in text and "a@b.com" not in text


def test_query_string_tokens_are_redacted():
    text = redact_text("GET /cb?access_token=ya29.zzz&client_secret=s3cr3t")
    assert "ya29" not in text and "s3cr3t" not in text
