"""Provenance store contract (in-memory, no PostgreSQL): async, owner-scoped, fail closed (G5)."""

import asyncio
import dataclasses
import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest

from app.aisl import provenance_verifier as pv
from app.aisl.provenance_signing import ProvenanceKeyRing
from app.aisl.provenance_verifier import InMemoryProvenanceStore, ProvenanceVerifier
from app.aisl.types import ProvenanceMetadata
from app.auth.models import AuthenticatedUser
from app.core.exceptions import AppError
from app.umcs.memory_guard import build_user_provenance
from tests.helpers import SettingsFactory

K1, K2 = b"1" * 32, b"2" * 32
SHA_A, SHA_B = "a" * 64, "b" * 64


def run(coro):
    return asyncio.run(coro)


def make_record(
    owner: str | None = "tenant-a",
    source_id: str | None = "src-1",
    sha: str = SHA_A,
    ring: ProvenanceKeyRing | None = None,
) -> ProvenanceMetadata:
    record = ProvenanceMetadata(
        source_id=source_id,
        source_kind="webpage",
        captured_at="2026-12-20T00:00:00+00:00",
        owner=owner,
        content_sha256=sha,
    )
    return (ring or ProvenanceKeyRing(K1)).sign(record)


def verify(store, ring=None, *, source_id="src-1", tenant_id="tenant-a", sha=SHA_A) -> bool:
    verifier = ProvenanceVerifier(ring or ProvenanceKeyRing(K1), store)
    return run(verifier(source_id=source_id, tenant_id=tenant_id, content_sha256=sha))


def test_async_roundtrip_and_verify() -> None:
    store = InMemoryProvenanceStore()
    record = make_record()
    run(store.put(record))
    assert run(store.get("src-1", owner="tenant-a")) == record
    assert run(store.get("src-1", owner="tenant-b")) is None
    assert verify(store) is True


def test_same_source_id_is_owner_scoped_and_never_overwritten() -> None:
    store = InMemoryProvenanceStore()
    run(store.put(make_record("tenant-a", sha=SHA_A)))
    run(store.put(make_record("tenant-b", sha=SHA_B)))  # B reuses A's source_id
    assert verify(store, tenant_id="tenant-a", sha=SHA_A) is True
    assert verify(store, tenant_id="tenant-b", sha=SHA_B) is True
    assert verify(store, tenant_id="tenant-a", sha=SHA_B) is False
    assert verify(store, tenant_id="tenant-b", sha=SHA_A) is False


@pytest.mark.parametrize(
    "change", [{"content_sha256": SHA_B}, {"trust_status": "VERIFIED"}, {"owner": "tenant-x"}]
)
def test_tampered_record_never_verifies(change: dict[str, str]) -> None:
    store = InMemoryProvenanceStore()
    tampered = dataclasses.replace(make_record(), **change)  # changed after signing
    run(store.put(tampered))
    owner = tampered.owner or ""
    assert verify(store, tenant_id=owner, sha=tampered.content_sha256 or "") is False


def test_wrong_key_and_previous_key_rotation() -> None:
    store = InMemoryProvenanceStore()
    run(store.put(make_record(ring=ProvenanceKeyRing(K1))))
    assert verify(store, ProvenanceKeyRing(K2, (K1,))) is True  # previous key still verifies
    assert verify(store, ProvenanceKeyRing(K2)) is False  # dropped key does not
    run(store.put(make_record(ring=ProvenanceKeyRing(b"9" * 32))))  # signed with an unknown key
    assert verify(store) is False


def test_ttl_expiry(monkeypatch: pytest.MonkeyPatch) -> None:
    now = [1000.0]
    monkeypatch.setattr(pv.time, "monotonic", lambda: now[0])
    store = InMemoryProvenanceStore(ttl_seconds=60.0)
    run(store.put(make_record()))
    assert verify(store) is True
    now[0] += 61.0
    assert run(store.get("src-1", owner="tenant-a")) is None
    assert verify(store) is False


def test_max_entries_evicts_oldest() -> None:
    store = InMemoryProvenanceStore(max_entries=2)
    for index in range(3):
        run(store.put(make_record(source_id=f"s{index}")))
    assert run(store.get("s0", owner="tenant-a")) is None
    assert run(store.get("s2", owner="tenant-a")) is not None


class _Broken:
    async def put(self, provenance: ProvenanceMetadata) -> None:
        raise RuntimeError("store down")

    async def get(self, source_id: str, *, owner: str) -> ProvenanceMetadata | None:
        raise RuntimeError("store down")


def test_get_exception_means_unverified() -> None:
    assert verify(_Broken()) is False


@pytest.mark.parametrize("owner,source_id", [(None, "src-1"), ("tenant-a", None), (None, None)])
def test_put_without_owner_or_source_id_is_silently_skipped(owner, source_id) -> None:
    store = InMemoryProvenanceStore()
    run(store.put(make_record(owner=owner, source_id=source_id)))
    assert run(store.get("src-1", owner="tenant-a")) is None
    assert not store._items


def test_put_exception_makes_memory_guard_answer_503(make_settings: SettingsFactory) -> None:
    settings = make_settings(aisl_provenance_signing_key="k" * 40)
    state = SimpleNamespace(settings=settings, aisl_provenance_store=_Broken())
    request = SimpleNamespace(app=SimpleNamespace(state=state))
    user = AuthenticatedUser(
        id=uuid.uuid4(),
        role="authenticated",
        token_expires_at=datetime.now(UTC) + timedelta(hours=1),
    )
    with pytest.raises(AppError) as caught:
        run(build_user_provenance(request, user, "hello", instruction_like=False))  # type: ignore[arg-type]
    assert caught.value.status_code == 503 and caught.value.code == "provenance_unavailable"
