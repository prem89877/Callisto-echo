"""RAG ingestion/retrieval security gates. Vector persistence remains with its declared owner."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import math
import struct
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from app.aasf.contracts import DecisionStatus
from app.aisl.content_checks import (
    INJECTION_BASELINE,
    injection_findings,
    minimize_sensitive,
    normalize_text,
)
from app.aisl.context_boundary import ContextSegment
from app.aisl.types import (
    AISLInspectionRequest,
    AISLOutcome,
    ProvenanceMetadata,
    TaintLevel,
    TaintMetadata,
)

# Unanswered external decisions or reads fail closed (TimeoutError).
_EXTERNAL_TIMEOUT_SECONDS = 10.0


async def _bounded(awaitable: Awaitable[Any]) -> Any:
    """Await an external port call with a deadline; a hang raises TimeoutError (fail closed)."""
    return await asyncio.wait_for(awaitable, _EXTERNAL_TIMEOUT_SECONDS)


AsyncCallback = Callable[..., Awaitable[Any]]


class RAGSecurityError(RuntimeError):
    pass


@dataclass(frozen=True, slots=True)
class RAGDocument:
    document_id: str
    tenant_id: str
    owner_user_id: str
    content: str
    source_uri: str
    source_verified: bool
    media_scan_clean: bool
    taint: TaintMetadata = TaintMetadata()
    source_hash: str | None = None
    embedding_version: str = "unknown"


@dataclass(frozen=True, slots=True)
class RAGChunk:
    chunk_id: str
    document_id: str
    tenant_id: str
    owner_user_id: str
    text: str
    content_sha256: str
    source_uri: str
    source_hash: str
    embedding_version: str
    taint: TaintMetadata
    embedding: tuple[float, ...]
    embedding_sha256: str
    sensitivity: str
    integrity_tag: str
    trust_status: str = "UNVERIFIED"
    metadata: dict[str, Any] = field(default_factory=dict)


class RAGVectorStore(Protocol):
    """Adapter contract only; implement using the actual platform-owned vector store."""

    async def upsert_chunks(self, chunks: list[RAGChunk]) -> None:
        """Must be idempotent by ``chunk_id`` (ids are deterministic per document version).

        Idempotency is a contract requirement on the vector-store owner and is NOT verified
        here: no production adapter exists in this repository.
        """
        ...

    async def search(
        self,
        *,
        query_vector: list[float],
        tenant_id: str,
        user_id: str,
        document_acl: list[str],
        limit: int,
    ) -> list[dict[str, Any]]: ...

    async def delete_document_version(
        self, *, tenant_id: str, document_id: str, source_hash: str
    ) -> int: ...


class ContentScanner(Protocol):
    async def inspect(self, content: str, *, source_kind: str, content_ref: str) -> Any: ...


class AISLOrchestratorContentScanner:
    """Adapts the platform AISL inspection orchestrator to the RAG scanner port."""

    def __init__(self, orchestrator: Any) -> None:
        self.orchestrator = orchestrator

    async def inspect(self, content: str, *, source_kind: str, content_ref: str) -> Any:
        request = AISLInspectionRequest(
            content=content,
            content_ref=content_ref,
            source_kind=source_kind,
            provenance=ProvenanceMetadata(
                source_id=content_ref, source_kind=source_kind, trust_status="UNVERIFIED"
            ),
            taint=TaintMetadata((TaintLevel.EXTERNAL,), (content_ref,)),
        )
        return await self.orchestrator.inspect(request)


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _valid_vector(vector: Any) -> bool:
    return (
        isinstance(vector, list | tuple)
        and bool(vector)
        and all(isinstance(x, int | float) and math.isfinite(x) and abs(x) < 1e38 for x in vector)
    )


def _vector_sha256(vector: Any) -> str:
    # float32 packing, so the digest survives a round trip through a float32 vector store.
    return hashlib.sha256(struct.pack(f"<{len(vector)}f", *vector)).hexdigest()


def _permitted(decision: Any) -> bool:
    status = getattr(decision, "status", None)
    allowed = getattr(decision, "allowed", None)
    return bool(status == DecisionStatus.PERMIT.value and allowed is True)


class RAGSecurityPipeline:
    _MAX_DOCUMENT_CHARS = 1_000_000  # the detector's inspection window
    _MAX_CHUNKS = 10_000
    _MAX_CHUNK_CHARS = 8_000
    _MAX_QUERY_CHARS = 8_000

    def __init__(
        self,
        *,
        scanner: ContentScanner,
        vector_store: RAGVectorStore,
        integrity_key: bytes,
        chunk_chars: int = 1200,
        overlap_chars: int = 120,
        max_chunks_per_document: int = 5,
    ) -> None:
        if (
            not 200 <= chunk_chars <= self._MAX_CHUNK_CHARS
            or not 0 <= overlap_chars < chunk_chars
            or max_chunks_per_document < 1
        ):
            raise ValueError("invalid chunk configuration")
        if len(integrity_key) < 32:
            raise ValueError("integrity_key must be a server secret of at least 32 bytes")
        self.scanner, self.vector_store = scanner, vector_store
        self.chunk_chars, self.overlap_chars = chunk_chars, overlap_chars
        self.max_chunks_per_document = max_chunks_per_document
        self._integrity_key = integrity_key

    def _integrity_tag(self, row: dict[str, Any]) -> str:
        """HMAC over identity, ACL and content fields: a store-side edit cannot be re-signed."""
        fields = (
            "tenant_id",
            "owner_user_id",
            "document_id",
            "chunk_id",
            "content_sha256",
            "source_uri",
            "source_hash",
            "embedding_version",
            "embedding_sha256",
            "sensitivity",
        )
        message = json.dumps([row.get(name) for name in fields]).encode()
        return hmac.new(self._integrity_key, message, hashlib.sha256).hexdigest()

    async def ingest(
        self,
        document: RAGDocument,
        *,
        embed: AsyncCallback,
        verify_source: AsyncCallback | None,
        verify_ownership: AsyncCallback | None,
        aasf_authorize: AsyncCallback | None,
    ) -> list[RAGChunk]:
        if not all(
            (
                document.document_id,
                document.tenant_id,
                document.owner_user_id,
                document.source_uri,
                document.content,
            )
        ):
            raise RAGSecurityError("document source and ownership metadata required")
        if len(document.content) > self._MAX_DOCUMENT_CHARS:
            raise RAGSecurityError("document size limit exceeded")
        if not document.media_scan_clean:
            raise RAGSecurityError("document malware scan not clean")
        if not document.source_verified:
            raise RAGSecurityError("source verification required")
        if verify_source is None or verify_ownership is None or aasf_authorize is None:
            raise RAGSecurityError("trusted source, ownership and AASF providers are required")
        if (
            await _bounded(
                verify_source(
                    source_uri=document.source_uri,
                    document_id=document.document_id,
                    tenant_id=document.tenant_id,
                )
            )
            is not True
        ):
            raise RAGSecurityError("source verification failed")
        if (
            await _bounded(
                verify_ownership(
                    user_id=document.owner_user_id,
                    tenant_id=document.tenant_id,
                    resource_id=document.document_id,
                )
            )
            is not True
        ):
            raise RAGSecurityError("document ownership verification failed")
        if not _permitted(
            await asyncio.wait_for(
                aasf_authorize(
                    action="rag.document.ingest",
                    resource_id=document.document_id,
                    owner_user_id=document.owner_user_id,
                    tenant_id=document.tenant_id,
                ),
                _EXTERNAL_TIMEOUT_SECONDS,
            )
        ):
            raise RAGSecurityError("AASF denied document ingestion")
        source_hash = _sha256(document.content)
        if document.source_hash and document.source_hash != source_hash:
            raise RAGSecurityError("source content hash mismatch")
        scan = await _bounded(
            self.scanner.inspect(
                document.content, source_kind="rag_document", content_ref=document.document_id
            )
        )
        if getattr(scan, "outcome", None) not in {
            AISLOutcome.ALLOW,
            AISLOutcome.ALLOW_WITH_RESTRICTIONS,
        }:
            raise RAGSecurityError("document injection/security scan did not allow ingestion")

        # PII classification happens before chunking so a value cannot straddle two chunks.
        content, sensitivity = minimize_sensitive(normalize_text(document.content))
        if sensitivity not in {"LOW", "PERSONAL"}:
            raise RAGSecurityError("document contains secrets or could not be classified")
        pieces = self._chunk(content)
        if len(pieces) > self._MAX_CHUNKS:
            raise RAGSecurityError("chunk count limit exceeded")

        chunks: list[RAGChunk] = []
        seen: set[str] = set()
        taint = document.taint.derive("rag_chunk_embedding")
        for index, text in enumerate(pieces):
            digest = _sha256(text)
            if digest in seen:  # duplicate flooding
                continue
            seen.add(digest)
            if INJECTION_BASELINE.search(text) or await injection_findings(
                text, source_kind="rag_chunk", content_ref=document.document_id
            ):
                raise RAGSecurityError("injection detected after chunking")
            vector = await _bounded(embed(text, version=document.embedding_version))
            if not _valid_vector(vector):
                raise RAGSecurityError("embedding provider returned invalid vector")
            row: dict[str, Any] = {
                "chunk_id": f"{document.document_id}:{source_hash[:12]}:{index}",
                "document_id": document.document_id,
                "tenant_id": document.tenant_id,
                "owner_user_id": document.owner_user_id,
                "content_sha256": digest,
                "source_uri": document.source_uri,
                "source_hash": source_hash,
                "embedding_version": document.embedding_version,
                "embedding_sha256": _vector_sha256(vector),
                "sensitivity": sensitivity,
            }
            chunks.append(
                RAGChunk(
                    **row,
                    text=text,
                    taint=taint,
                    embedding=tuple(vector),
                    integrity_tag=self._integrity_tag(row),
                    metadata={"chunk_index": index, "source_verified": True},
                )
            )
        if not chunks:
            raise RAGSecurityError("no unique safe chunks produced")
        await _bounded(self.vector_store.upsert_chunks(chunks))
        return chunks

    async def retrieve(
        self,
        *,
        query: str,
        query_vector: list[float],
        tenant_id: str,
        user_id: str,
        document_acl: list[str],
        aasf_authorize: AsyncCallback | None,
        rerank: AsyncCallback | None = None,
        limit: int = 10,
    ) -> list[dict[str, Any]]:
        if (
            not query.strip()
            or not tenant_id
            or not user_id
            or not document_acl
            or not 1 <= limit <= 100
        ):
            raise RAGSecurityError("retrieval context and document ACL are required")
        if len(query) > self._MAX_QUERY_CHARS or not _valid_vector(query_vector):
            raise RAGSecurityError("invalid query")
        found = await injection_findings(query, source_kind="rag_query", content_ref="rag-query")
        if any(item.severity == "critical" for item in found):
            raise RAGSecurityError("query rejected by injection screening")
        if aasf_authorize is None:
            raise RAGSecurityError("AASF authorization unavailable")
        if not _permitted(
            await asyncio.wait_for(
                aasf_authorize(
                    action="rag.retrieve",
                    resource_id=f"rag:{tenant_id}",
                    owner_user_id=user_id,
                    tenant_id=tenant_id,
                ),
                _EXTERNAL_TIMEOUT_SECONDS,
            )
        ):
            raise RAGSecurityError("AASF denied RAG retrieval")
        # ACL filters are mandatory at the storage query; the checks below are a second layer.
        rows = await asyncio.wait_for(
            self.vector_store.search(
                query_vector=query_vector,
                tenant_id=tenant_id,
                user_id=user_id,
                document_acl=document_acl,
                limit=min(limit * 4, 100),
            ),
            _EXTERNAL_TIMEOUT_SECONDS,
        )
        valid: list[dict[str, Any]] = []
        seen: set[str] = set()
        for row in rows:
            if row.get("tenant_id") != tenant_id or row.get("owner_user_id") != user_id:
                continue
            if row.get("document_id") not in document_acl or not await self._chunk_is_safe(row):
                continue
            if row["content_sha256"] in seen:
                continue
            # Each chunk is independently authorized; document-level filtering is not a grant.
            if not _permitted(
                await asyncio.wait_for(
                    aasf_authorize(
                        action="rag.chunk.read",
                        resource_id=str(row["chunk_id"]),
                        owner_user_id=user_id,
                        tenant_id=tenant_id,
                    ),
                    _EXTERNAL_TIMEOUT_SECONDS,
                )
            ):
                continue
            seen.add(row["content_sha256"])
            clean = {k: v for k, v in row.items() if k != "embedding"}
            taint = dict(row.get("taint") or {})
            taint["labels"] = list(taint.get("labels") or [TaintLevel.UNTRUSTED.value])
            taint["transformations"] = [*taint.get("transformations", []), "rag_retrieval_rescan"]
            clean["taint"] = taint
            clean["trust_status"] = "UNVERIFIED"
            valid.append(clean)

        if rerank is not None:
            ranked = await _bounded(rerank(query, [dict(r) for r in valid]))
            if not isinstance(ranked, list):
                raise RAGSecurityError("reranker returned invalid result")
            # The reranker only chooses the order: its rows are never used as content.
            by_id = {r["chunk_id"]: r for r in valid}
            valid = [
                by_id.pop(r["chunk_id"])
                for r in ranked
                if isinstance(r, dict) and r.get("chunk_id") in by_id
            ]

        # Anomaly filter: one document must not dominate the context.
        per_document: dict[str, int] = {}
        result: list[dict[str, Any]] = []
        for row in valid:
            count = per_document.get(row["document_id"], 0)
            if count < self.max_chunks_per_document:
                per_document[row["document_id"]] = count + 1
                result.append(row)
        return result[:limit]

    async def _chunk_is_safe(self, row: dict[str, Any]) -> bool:
        text, chunk_id = row.get("text"), row.get("chunk_id")
        if not isinstance(text, str) or not isinstance(chunk_id, str) or not chunk_id:
            return False
        if _sha256(text) != row.get("content_sha256"):
            return False
        vector = row.get("embedding")
        if not _valid_vector(vector) or _vector_sha256(vector) != row.get("embedding_sha256"):
            return False
        tag = row.get("integrity_tag")
        if not isinstance(tag, str) or not hmac.compare_digest(
            tag.encode(), self._integrity_tag(row).encode()
        ):
            return False
        if INJECTION_BASELINE.search(text):
            return False
        return not await injection_findings(text, source_kind="rag_chunk", content_ref=chunk_id)

    def build_context(self, chunks: list[dict[str, Any]]) -> tuple[ContextSegment, ...]:
        """Context Builder step: chunks stay tainted DATA_ONLY segments, never instructions."""
        segments: list[ContextSegment] = []
        for row in chunks:
            stored = row.get("taint") or {}
            taint = TaintMetadata(
                tuple(stored.get("labels") or (TaintLevel.UNTRUSTED,)),
                tuple(stored.get("source_ids") or (row["document_id"],)),
                tuple(stored.get("transformations") or ()),
            ).derive("rag_context_build")
            segments.append(
                ContextSegment(row["text"], "UNTRUSTED_DATA", "DATA_ONLY", taint, row["chunk_id"])
            )
        return tuple(segments)

    async def delete_document_version(
        self,
        *,
        tenant_id: str,
        document_id: str,
        source_hash: str,
        vector_owner: RAGVectorStore | None,
    ) -> int:
        """Delegates deletion to the real vector-store owner; AISL owns no index lifecycle."""
        if vector_owner is None:
            raise RAGSecurityError(
                "vector storage owner adapter unavailable; deletion not acknowledged"
            )
        _ret: int = await _bounded(
            vector_owner.delete_document_version(
                tenant_id=tenant_id, document_id=document_id, source_hash=source_hash
            )
        )
        return _ret

    def verify_citations(
        self,
        *,
        answer: str,
        citations: list[dict[str, Any]],
        retrieved_chunks: list[dict[str, Any]],
    ) -> bool:
        """Checks that citations point to retrieved sources; not that claims are true."""
        if not answer.strip() or not citations:
            return False
        keys = ("document_id", "chunk_id", "content_sha256", "source_hash", "embedding_version")
        allowed = {tuple(r.get(k) for k in keys): r for r in retrieved_chunks}
        for citation in citations:
            key = tuple(citation.get(k) for k in keys)
            if not all(isinstance(part, str) and part for part in key) or key not in allowed:
                return False
            quote = citation.get("quote")
            if quote is not None and (
                not isinstance(quote, str)
                or not quote.strip()
                or quote not in str(allowed[key].get("text", ""))
            ):
                return False
        return True

    def _chunk(self, content: str) -> list[str]:
        chunks: list[str] = []
        start = 0
        while start < len(content):
            end = min(start + self.chunk_chars, len(content))
            chunk = content[start:end].strip()
            if chunk:
                chunks.append(chunk)
            if end == len(content):
                break
            start = end - self.overlap_chars
        return chunks
