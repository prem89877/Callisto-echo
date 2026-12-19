"""F2, F3 (approval verifier), F5 and F9."""

import asyncio
from types import SimpleNamespace

import pytest

from app.aasf import approvals as aasf_approvals
from app.bbps import guard
from app.cims.model_context_config import get_model_config
from app.cims.provider_status import InMemoryProviderStatus, ProviderStatus
from app.iare.engine import IAREEngine


def test_provider_status_is_derived_from_admission():
    async def go():
        status = InMemoryProviderStatus(clock=lambda: 0.0)

        async def admit():
            return (await status.admit(provider_id="p", model_id="m", input_tokens=1)).status

        assert await admit() is ProviderStatus.AVAILABLE
        status.set_rate_limited("p", 5)
        assert await admit() is ProviderStatus.RATE_LIMITED
        status.set_outage("p")
        assert await admit() is ProviderStatus.UNAVAILABLE

    asyncio.run(go())


def test_unknown_model_falls_back_to_default_window():
    assert get_model_config("nope").context_window_tokens == 32_000


@pytest.mark.parametrize(
    ("reference", "valid", "expected"),
    [
        ("ap-1", True, True),
        ("other", True, False),
        ("ap-1", False, False),
    ],
)
def test_aasf_approval_verifier(monkeypatch, reference, valid, expected):
    """Binding logic of the adapter; ``approval_valid`` itself is covered by AASF tests."""
    seen = {}

    class Provider:
        async def approval_for(self, **kwargs):
            seen.update(kwargs)
            return SimpleNamespace(approval_id="ap-1")

    monkeypatch.setattr(guard, "approval_valid", lambda evidence, **kwargs: valid)
    request = SimpleNamespace(bill_reference="b1", amount_minor=100, currency="INR")
    verifier = guard.AASFApprovalVerifier(
        Provider(), user_id="u", run_id="r", step_id="s", now_epoch=lambda: 1
    )
    fingerprint = aasf_approvals.parameter_fingerprint(
        "bill_payment", "b1", guard.payment_approval_parameters(request)
    )
    assert (
        asyncio.run(
            verifier.verify(
                approval_reference=reference, action_fingerprint=fingerprint, request=request
            )
        )
        is expected
    )
    assert seen["action"] == "bill_payment" and seen["target"] == "b1"
    assert seen["parameters"]["amount_minor"] == 100


@pytest.mark.parametrize("run_id", [None, "run-1"])
def test_iare_audit_event_carries_run_id_only_when_known(run_id):
    events = []

    class Events:
        async def record(self, event):
            events.append(event)

    fake = SimpleNamespace(_events=Events(), _clock=lambda: SimpleNamespace(isoformat=lambda: "t"))
    task = SimpleNamespace(task_id="t1", run_id=run_id)
    assert asyncio.run(IAREEngine._log(fake, "K", task, "wore", ()))
    assert events[0]["task_id"] == "t1" and events[0].get("run_id") == run_id
