"""A hung authorization or vector store must raise, never return data."""

import asyncio
from types import SimpleNamespace

import pytest

from app.aasf.contracts import DecisionStatus
from app.aisl import rag_security


async def _hang(*args, **kwargs):
    await asyncio.sleep(5)


async def _permit(**kwargs):
    return SimpleNamespace(status=DecisionStatus.PERMIT.value, allowed=True)


@pytest.mark.parametrize("authorize, search", [(_hang, _hang), (_permit, _hang)])
def test_rag_retrieval_times_out(monkeypatch, authorize, search):
    monkeypatch.setattr(rag_security, "_EXTERNAL_TIMEOUT_SECONDS", 0.05)
    pipeline = rag_security.RAGSecurityPipeline(
        scanner=SimpleNamespace(),
        vector_store=SimpleNamespace(search=search),
        integrity_key=b"k" * 32,
    )
    with pytest.raises(TimeoutError):
        asyncio.run(
            pipeline.retrieve(
                query="ordinary query",
                query_vector=[0.1, 0.2],
                tenant_id="tenant-1",
                user_id="user-1",
                document_acl=["doc-1"],
                aasf_authorize=authorize,
            )
        )
