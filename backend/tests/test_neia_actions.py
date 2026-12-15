import json

import pytest

from app.neia.actions import build_request, parse_result, succeeded
from app.neia.context_ir import ContextIRError


def _result(**changes: object) -> str:
    body: dict[str, object] = {
        "schemaVersion": "neia.action-result/1.0",
        "requestId": "r1",
        "kind": "click",
        "state": "verified",
        "dispatched": True,
        "retrySafe": False,
        "escalate": "none",
        "failure": None,
    }
    body.update(changes)
    return json.dumps(body)


def test_build_request_validates_and_only_raises_risk() -> None:
    body = json.loads(
        build_request(request_id="r1", target_id="T", kind="click", target={"elementId": "M:1:2"})
    )
    assert body["targetId"] == "T" and "consequential" not in body
    with pytest.raises(ContextIRError):
        build_request(request_id="r1", target_id="T", kind="click")
    with pytest.raises(ContextIRError):
        build_request(request_id="r1", target_id="T", kind="shell")


def test_parse_result_and_success() -> None:
    assert succeeded(parse_result(_result(), request_id="r1"))
    uncertain = parse_result(_result(state="uncertain", escalate="human"), request_id="r1")
    assert not succeeded(uncertain)


@pytest.mark.parametrize(
    "changes",
    [
        {"schemaVersion": "neia.action-result/2.0"},
        {"requestId": "other"},
        {"state": "done"},
        {"dispatched": False},
        {"retrySafe": True},
    ],
)
def test_parse_result_rejects(changes: dict[str, object]) -> None:
    with pytest.raises(ContextIRError):
        parse_result(_result(**changes), request_id="r1")
