"""HMAC signing for AISL provenance (tamper evidence for ``asserted_by`` and friends).

The key is server-side only. A signed record proves the asserting backend component produced
exactly these fields; it never raises trust by itself (``trust_status`` stays as asserted).
Unsigned, wrongly signed or modified provenance fails ``verify_provenance``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, replace

from app.aisl.types import ProvenanceMetadata

_FIELDS = (
    "source_id",
    "source_kind",
    "source_uri",
    "captured_at",
    "integrity_reference",
    "asserted_by",
    "trust_status",
    "owner",
    "instruction_authority",
    "sensitivity",
    "content_sha256",
)
MIN_KEY_BYTES = 16


def _digest(provenance: ProvenanceMetadata, key: bytes) -> str:
    if not isinstance(key, bytes) or len(key) < MIN_KEY_BYTES:
        raise ValueError(f"provenance signing key must be at least {MIN_KEY_BYTES} bytes")
    body = json.dumps(
        {name: getattr(provenance, name) for name in _FIELDS},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode()
    return hmac.new(key, b"aisl-provenance-v1\n" + body, hashlib.sha256).hexdigest()


def sign_provenance(provenance: ProvenanceMetadata, key: bytes) -> ProvenanceMetadata:
    return replace(provenance, signature=_digest(provenance, key))


def verify_provenance(provenance: ProvenanceMetadata, key: bytes) -> bool:
    """Constant-time check; False for unsigned or modified provenance (never raises on data)."""
    if not provenance.signature:
        return False
    return hmac.compare_digest(provenance.signature, _digest(provenance, key))


MIN_PRODUCTION_KEY_BYTES = 32


@dataclass(frozen=True, slots=True)
class ProvenanceKeyRing:
    """Signs with ``current``; verifies with ``current`` or any ``previous`` (key rotation)."""

    current: bytes
    previous: tuple[bytes, ...] = ()

    def __post_init__(self) -> None:
        for key in (self.current, *self.previous):
            if not isinstance(key, bytes) or len(key) < MIN_PRODUCTION_KEY_BYTES:
                raise ValueError(
                    f"provenance signing keys must be at least {MIN_PRODUCTION_KEY_BYTES} bytes"
                )

    def sign(self, provenance: ProvenanceMetadata) -> ProvenanceMetadata:
        return sign_provenance(provenance, self.current)

    def verify(self, provenance: ProvenanceMetadata) -> bool:
        # Every key is tried (no early exit) so timing does not reveal which key matched.
        results = [verify_provenance(provenance, key) for key in (self.current, *self.previous)]
        return any(results)
