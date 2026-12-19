"""Fixes for findings 1-3 (no database): bridge permit, event owner scope, signed provenance."""

import asyncio
import dataclasses
import json
from typing import Any

import pytest

from app.aisl.provenance_signing import sign_provenance, verify_provenance
from app.aisl.types import ProvenanceMetadata
from app.neia.bridge import NEIABridge, NEIABridgeError

KEY = b"k" * 32


def _execute(bridge: NEIABridge) -> str:
    return asyncio.run(bridge.execute(json.dumps({"action": "click"})))


def test_bridge_execute_without_a_permit_check_is_denied_before_anything_is_sent() -> None:
    with pytest.raises(NEIABridgeError) as caught:
        _execute(NEIABridge())
    assert caught.value.code == "NO_PERMIT"
    assert not caught.value.outcome_unknown


def test_bridge_execute_denied_permit_and_failing_permit_check_never_send() -> None:
    seen: list[dict[str, Any]] = []

    async def deny(request: dict[str, Any]) -> bool:
        seen.append(request)
        return False

    async def boom(request: dict[str, Any]) -> bool:
        raise RuntimeError("permit backend down")

    async def truthy_but_not_true(request: dict[str, Any]) -> bool:
        return 1  # type: ignore[return-value]

    for check in (deny, boom, truthy_but_not_true):
        with pytest.raises(NEIABridgeError) as caught:
            _execute(NEIABridge(permit_check=check))
        # NO_PERMIT, not BRIDGE_CLOSED: the permit was evaluated first and nothing was sent.
        assert caught.value.code == "NO_PERMIT"
    assert seen == [{"action": "click"}]


def test_bridge_execute_with_a_permit_reaches_the_transport() -> None:
    async def allow(request: dict[str, Any]) -> bool:
        return True

    with pytest.raises(NEIABridgeError) as caught:
        _execute(NEIABridge(permit_check=allow))
    assert caught.value.code == "BRIDGE_CLOSED"  # permitted, then the (unstarted) bridge refused


def test_provenance_signature_detects_tampering_and_missing_signature() -> None:
    provenance = ProvenanceMetadata(source_id="s1", source_kind="webpage", owner="user-1")
    assert not verify_provenance(provenance, KEY)
    signed = sign_provenance(provenance, KEY)
    assert signed.signature and verify_provenance(signed, KEY)
    for field, value in (
        ("asserted_by", "AASF"),
        ("trust_status", "TRUSTED"),
        ("instruction_authority", "INSTRUCTION"),
        ("owner", "user-2"),
    ):
        assert not verify_provenance(dataclasses.replace(signed, **{field: value}), KEY), field
    assert not verify_provenance(signed, b"x" * 32)
    assert not verify_provenance(dataclasses.replace(signed, signature="0" * 64), KEY)
    with pytest.raises(ValueError):
        sign_provenance(provenance, b"short")
