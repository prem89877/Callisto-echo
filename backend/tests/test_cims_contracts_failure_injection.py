"""Cross-component failure injection through the real IntegrationGateway (needs repo deps)."""

import asyncio

import pytest

from app.cims.contracts.adapters import GuardedAuthorization
from app.cims.contracts.specs import CONTRACT_VERSION
from app.cims.foundation.domain import GatewayResult, RouteType, TransportOutcome
from app.cims.foundation.gateway import IntegrationGateway
from app.cims.foundation.rate_limit import Reservation
from app.contracts.enums import SCHEMA_VERSION


class Allow:
    async def authorize(self, **_):
        return True


class Limits:
    def __init__(self):
        self.released = []

    async def reserve(self, provider_id, operation_id):
        return Reservation(allowed=True, lease_id="l1")

    async def release(self, lease_id, *, succeeded=False):
        self.released.append(succeeded)

    async def penalize(self, *args):
        return 0.0


class Adapter:
    route_type = RouteType.API

    def __init__(self, result=None, error=None):
        self.result, self.error, self.calls = result, error, 0

    async def invoke(self, **_):
        self.calls += 1
        if self.error:
            raise self.error
        return self.result


def _call(adapter, limits, *, auth=None, side_effecting=True):
    gateway = IntegrationGateway(
        {("p", RouteType.API): adapter}, GuardedAuthorization(auth), limits
    )
    return asyncio.run(
        gateway.invoke(
            provider_id="p", operation_id="o", route_type=RouteType.API, payload={},
            correlation_id="c", subject_id="u1", idempotency_key="r:s",
            side_effecting=side_effecting,
        )
    )


def test_contract_version_matches_shared_contracts():
    assert CONTRACT_VERSION == SCHEMA_VERSION


def test_missing_aasf_never_reaches_the_provider():
    adapter = Adapter()
    with pytest.raises(PermissionError):
        _call(adapter, Limits())
    assert adapter.calls == 0


@pytest.mark.parametrize("error", [TimeoutError(), ConnectionError("Bearer secret")])
def test_timeout_or_outage_after_dispatch_is_uncertain(error):
    adapter, limits = Adapter(error=error), Limits()
    result = _call(adapter, limits, auth=Allow())
    assert result.status == TransportOutcome.UNCERTAIN and adapter.calls == 1
    assert "secret" not in str(result.data) and limits.released == [False]


def test_malformed_response_is_rejected_and_lease_released():
    limits = Limits()
    with pytest.raises(TypeError):
        _call(Adapter(result={"ok": True}), limits, auth=Allow(), side_effecting=False)
    assert limits.released == [False]


def test_response_for_another_request_is_rejected():
    other = GatewayResult(TransportOutcome.ACCEPTED, "p", "o", RouteType.API, "other")
    with pytest.raises(ValueError):
        _call(Adapter(result=other), Limits(), auth=Allow(), side_effecting=False)
