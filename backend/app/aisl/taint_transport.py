"""Taint-preserving envelopes for summary, extraction, memory, RAG and agents.

These are transport contracts, not a replacement for UMCS persistence or NEIA inspection.
Every derived value inherits all source labels and provenance references.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from app.aisl.taint import combine_taint
from app.aisl.types import TaintMetadata


@dataclass(frozen=True, slots=True)
class AISLTaintedPayload:
    payload: Any
    taint: TaintMetadata
    provenance_refs: tuple[str, ...]
    content_sha256: str | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.taint, TaintMetadata):
            raise ValueError("taint metadata is required")
        if any(
            not isinstance(ref, str) or not ref or len(ref) > 256 for ref in self.provenance_refs
        ):
            raise ValueError("provenance references must be non-empty strings up to 256 chars")
        if self.content_sha256 is not None and (
            len(self.content_sha256) != 64
            or any(c not in "0123456789abcdef" for c in self.content_sha256)
        ):
            raise ValueError("content_sha256 must be a lowercase SHA-256 hex digest")

    def transform(self, payload: Any, *, operation: str) -> AISLTaintedPayload:
        return AISLTaintedPayload(
            payload, self.taint.derive(operation), self.provenance_refs, self.content_sha256
        )

    def to_metadata(self) -> dict[str, Any]:
        """Safe metadata-only representation; does not serialize the payload itself."""
        return {
            "taint_labels": [label.value for label in self.taint.labels],
            "taint_source_ids": list(self.taint.source_ids),
            "taint_transformations": list(self.taint.transformations),
            "provenance_refs": list(self.provenance_refs),
            "content_sha256": self.content_sha256,
        }

    @classmethod
    def from_metadata(cls, payload: Any, metadata: dict[str, Any]) -> AISLTaintedPayload:
        """Rehydrate trusted transport metadata; missing/malformed taint fails closed."""
        from app.aisl.types import TaintLevel

        try:
            labels = tuple(TaintLevel(item) for item in metadata["taint_labels"])
            source_ids = tuple(metadata["taint_source_ids"])
            transformations = tuple(metadata["taint_transformations"])
            refs = tuple(metadata["provenance_refs"])
            digest = metadata.get("content_sha256")
            if not labels or not source_ids or not refs:
                raise ValueError("empty taint provenance")
            origin_labels = {
                TaintLevel.UNTRUSTED,
                TaintLevel.EXTERNAL,
                TaintLevel.USER_SUPPLIED,
                TaintLevel.DERIVED_FROM_UNTRUSTED,
            }
            if not any(label in origin_labels for label in labels):
                raise ValueError("persisted taint cannot remove all untrusted origin labels")
            return cls(payload, TaintMetadata(labels, source_ids, transformations), refs, digest)
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("missing or invalid persisted taint metadata") from exc


class TaintAwareMemoryPort(Protocol):
    """UMCS-owned implementation must persist payload and metadata atomically."""

    async def write_tainted(self, *, owner_id: str, item: AISLTaintedPayload) -> str: ...
    async def read_tainted(self, *, owner_id: str, item_id: str) -> AISLTaintedPayload: ...


class TaintAwareRAGPort(Protocol):
    """RAG adapter must return taint envelopes for every retrieved chunk."""

    async def retrieve_tainted(
        self, *, owner_id: str, query: str, limit: int
    ) -> tuple[AISLTaintedPayload, ...]: ...


def summarize(payload: AISLTaintedPayload, summary: str) -> AISLTaintedPayload:
    return payload.transform(summary, operation="summarized")


def extract_structured(payload: AISLTaintedPayload, extracted: Any) -> AISLTaintedPayload:
    return payload.transform(extracted, operation="structured_extraction")


def to_compact_ir(payload: AISLTaintedPayload, compact_ir: Any) -> AISLTaintedPayload:
    return payload.transform(compact_ir, operation="neia_compact_ir")


def memory_write_envelope(payload: AISLTaintedPayload) -> AISLTaintedPayload:
    return payload.transform(payload.payload, operation="umcs_memory_write_envelope")


def memory_read_envelope(payload: AISLTaintedPayload) -> AISLTaintedPayload:
    return payload.transform(payload.payload, operation="umcs_memory_read_envelope")


def rag_retrieval_envelope(payload: AISLTaintedPayload) -> AISLTaintedPayload:
    return payload.transform(payload.payload, operation="rag_retrieval")


def inter_agent_envelope(
    payload: AISLTaintedPayload, *, sender: str, recipient: str
) -> AISLTaintedPayload:
    if not sender or not recipient:
        raise ValueError("agent identities are required")
    return payload.transform(payload.payload, operation=f"inter_agent:{sender}:{recipient}")


def merge_payloads(payloads: tuple[AISLTaintedPayload, ...], merged: Any) -> AISLTaintedPayload:
    if not payloads:
        raise ValueError("at least one tainted payload is required")
    taint = combine_taint((item.taint for item in payloads), transformation="merged")
    refs = tuple(dict.fromkeys(ref for item in payloads for ref in item.provenance_refs))
    return AISLTaintedPayload(merged, taint, refs)
