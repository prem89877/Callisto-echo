"""AISL_PROVENANCE_SIGNING_KEY: config rules, key rotation, verifier, downstream enforcement."""

import asyncio
import dataclasses

import pytest
from pydantic import ValidationError

from app.aisl.memory_security import MemorySecurityError
from app.aisl.provenance_signing import ProvenanceKeyRing, sign_provenance
from app.aisl.provenance_verifier import InMemoryProvenanceStore, ProvenanceVerifier
from app.aisl.runtime import build_aisl_ingress, build_provenance_verifier
from app.core.config import Settings
from app.umcs.extraction import UMCSExtractionPipeline
from tests.helpers import PROD_DB_URL, SettingsFactory

K1, K2 = b"1" * 32, b"2" * 32
PROD = {
    "app_env": "production",
    "database_url": PROD_DB_URL,
    "frontend_url": "https://app.example.com",
    "cors_origins": ["https://app.example.com"],
}


def test_production_requires_the_signing_key(make_settings: SettingsFactory) -> None:
    with pytest.raises(ValidationError):
        make_settings(**PROD, aisl_provenance_signing_key=None)
    assert make_settings(**PROD).provenance_keyring is not None


def test_short_or_blank_keys(make_settings: SettingsFactory) -> None:
    with pytest.raises(ValidationError):
        make_settings(aisl_provenance_signing_key="short")
    with pytest.raises(ValidationError):
        make_settings(
            aisl_provenance_signing_key="k" * 40, aisl_provenance_signing_key_previous="x"
        )
    assert make_settings(aisl_provenance_signing_key="  ").provenance_keyring is None  # dev/test


def test_key_read_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AISL_PROVENANCE_SIGNING_KEY", "a" * 33)
    monkeypatch.setenv("AISL_PROVENANCE_SIGNING_KEY_PREVIOUS", "b" * 33)
    ring = Settings(_env_file=None).provenance_keyring
    assert ring is not None and ring.current == b"a" * 33 and ring.previous == (b"b" * 33,)


def test_error_does_not_echo_the_key(make_settings: SettingsFactory) -> None:
    with pytest.raises(ValidationError) as caught:
        make_settings(aisl_provenance_signing_key="tiny-secret-value")
    assert "tiny-secret-value" not in str(caught.value)


def _record(ring: ProvenanceKeyRing, store: InMemoryProvenanceStore, owner: str = "u1"):
    ingress = build_aisl_ingress(jailbreak_aware=True, keyring=ring, provenance_store=store)

    async def body():
        return await ingress.inspect(
            content="hello world", source_id="src-1", source_kind="webpage", owner=owner
        )

    return asyncio.run(body()).request.provenance


def test_rotation_old_signatures_verify_new_signing_uses_new_key() -> None:
    store = InMemoryProvenanceStore()
    old_ring = ProvenanceKeyRing(K1)
    provenance = _record(old_ring, store)
    assert provenance.signature
    rotated = ProvenanceKeyRing(K2, (K1,))
    assert rotated.verify(provenance)  # previous key still verifies
    assert not ProvenanceKeyRing(K2).verify(provenance)  # dropped key does not
    assert ProvenanceKeyRing(K1).verify(rotated.sign(provenance)) is False
    assert rotated.verify(rotated.sign(provenance))


def test_keyring_rejects_short_keys() -> None:
    with pytest.raises(ValueError):
        ProvenanceKeyRing(b"short")
    with pytest.raises(ValueError):
        ProvenanceKeyRing(K1, (b"short",))


def test_verifier_is_fail_closed() -> None:
    store = InMemoryProvenanceStore()
    ring = ProvenanceKeyRing(K1)
    provenance = _record(ring, store)
    verify = ProvenanceVerifier(ring, store)
    sha = provenance.content_sha256

    def ok(**kw):
        args = {"source_id": "src-1", "tenant_id": "u1", "content_sha256": sha} | kw
        return asyncio.run(verify(**args))

    assert ok() is True
    assert ok(source_id="unknown") is False
    assert ok(tenant_id="other-user") is False
    assert ok(content_sha256="0" * 64) is False
    store.put(dataclasses.replace(provenance, trust_status="VERIFIED"))  # modified after signing
    assert ok() is False
    store.put(sign_provenance(provenance, b"9" * 32))  # signed with an unknown key
    assert ok() is False


def test_no_key_means_no_verifier_and_no_signing() -> None:
    store = InMemoryProvenanceStore()
    assert build_provenance_verifier(None, store) is None
    assert _record_unsigned(store).signature is None


def _record_unsigned(store):
    ingress = build_aisl_ingress(jailbreak_aware=True, keyring=None, provenance_store=store)

    async def body():
        return await ingress.inspect(content="hi", source_id="s", source_kind="webpage", owner="u1")

    return asyncio.run(body()).request.provenance


def test_app_wires_signing_and_verifier(make_settings: SettingsFactory) -> None:
    from app.main import create_app

    app = create_app(make_settings(aisl_provenance_signing_key="w" * 40))
    assert app.state.aisl_provenance_verifier is not None
    assert app.state.aisl_external_ingress._provenance_key == b"w" * 40
    plain = create_app(make_settings())
    assert plain.state.aisl_provenance_verifier is None


def test_extraction_requires_verifier_when_enforced() -> None:
    with pytest.raises(ValueError):
        UMCSExtractionPipeline(
            extractor=None, aasf_authorize=None, verify_provenance=None, require_provenance=True
        )


def test_memory_write_requires_verified_provenance_when_enforced() -> None:
    from app.aisl.memory_security import MemorySecurityGate
    from tests.test_aisl_prompt8_memory_security import UMCS, candidate, owned, permit

    async def refuses(**kw):
        return False

    async def verifies(**kw):
        return True

    async def run(verifier, require):
        umcs = UMCS()
        gate = MemorySecurityGate()
        await gate.write(
            candidate=candidate("I like green tea"),
            umcs=umcs,
            aasf_authorize=permit,
            verify_ownership=owned,
            verify_provenance=verifier,
            require_provenance=require,
        )
        return umcs.writes

    for verifier in (None, refuses):
        with pytest.raises(MemorySecurityError, match="provenance_unverified"):
            asyncio.run(run(verifier, True))
        assert len(asyncio.run(run(verifier, False))) == 1  # unchanged default (not VERIFIED)
    assert len(asyncio.run(run(verifies, True))) == 1
