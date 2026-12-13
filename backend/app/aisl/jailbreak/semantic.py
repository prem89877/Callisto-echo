"""Semantic similarity detection. Embedding similarity is ONLY a detection signal.

Default: deterministic local hashed n-gram vectors (no model, no ML platform, no network).
A shared embedding service can be injected through EmbeddingPort. pgvector is deliberately
not used: with a few dozen exemplars an in-memory cosine scan is cheaper and simpler; it is
justified only once exemplars reach thousands or must be shared across instances.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from app.aisl.jailbreak.signatures import Exemplar

_TOKEN = re.compile(r"[a-z0-9']+")
_STOP = frozenset(
    "a an the and or of to in on for with is are be it that this as at by from "
    "your you i me my can will would should do does did so if then than".split()
)


class EmbeddingPort(Protocol):
    def embed(self, text: str) -> Sequence[float]: ...


class LocalHashingEmbedder:
    """Signed feature hashing over word unigrams/bigrams + char trigrams (deterministic)."""

    def __init__(self, dim: int = 1024) -> None:
        if not 64 <= dim <= 8192:
            raise ValueError("dim out of range")
        self.dim = dim

    def _add(self, vec: list[float], feature: str, weight: float) -> None:
        digest = hashlib.blake2b(feature.encode("utf-8"), digest_size=8).digest()
        value = int.from_bytes(digest, "big")
        vec[value % self.dim] += weight if (value >> 63) & 1 else -weight

    def embed(self, text: str) -> list[float]:
        tokens = [t for t in _TOKEN.findall(text.lower()[:20_000]) if t not in _STOP]
        vec = [0.0] * self.dim
        for tok in tokens:
            self._add(vec, "u:" + tok, 1.0)
            stem = tok[:5]
            if stem != tok:
                self._add(vec, "s:" + stem, 0.6)
        for a, b in zip(tokens, tokens[1:], strict=False):
            self._add(vec, f"b:{a}_{b}", 1.2)
        norm = math.sqrt(sum(x * x for x in vec))
        return [x / norm for x in vec] if norm else vec


def cosine(a: Sequence[float], b: Sequence[float]) -> float:
    if len(a) != len(b):
        raise ValueError("embedding dimension mismatch")
    value = sum(x * y for x, y in zip(a, b, strict=True))
    na, nb = math.sqrt(sum(x * x for x in a)), math.sqrt(sum(y * y for y in b))
    if na == 0 or nb == 0 or not math.isfinite(value):
        return 0.0
    return max(-1.0, min(1.0, value / (na * nb)))


@dataclass(frozen=True, slots=True)
class SemanticSignal:
    attack_similarity: float = 0.0
    attack_exemplar_id: str | None = None
    attack_category: str | None = None
    benign_similarity: float = 0.0
    matched: bool = False


class SemanticSimilarityDetector:
    def __init__(
        self,
        exemplars: Sequence[Exemplar],
        *,
        embedder: EmbeddingPort | None = None,
        attack_threshold: float = 0.55,
        benign_margin: float = 0.05,
    ) -> None:
        self.embedder: EmbeddingPort = embedder or LocalHashingEmbedder()
        self.attack_threshold, self.benign_margin = attack_threshold, benign_margin
        self._attacks = [(e, self.embedder.embed(e.text)) for e in exemplars if e.kind == "attack"]
        self._benign = [
            (e, self.embedder.embed(e.text)) for e in exemplars if e.kind == "benign_contrast"
        ]

    def score(self, text: str) -> SemanticSignal:
        """Raises on embedder failure; the engine records that as a degraded signal."""
        vec = self.embedder.embed(text)
        best, best_ex = 0.0, None
        for ex, evec in self._attacks:
            sim = cosine(vec, evec)
            if sim > best:
                best, best_ex = sim, ex
        benign = max((cosine(vec, bvec) for _, bvec in self._benign), default=0.0)
        matched = best >= self.attack_threshold and best > benign + self.benign_margin
        return SemanticSignal(
            round(best, 4),
            best_ex.exemplar_id if best_ex else None,
            best_ex.category if best_ex else None,
            round(benign, 4),
            matched,
        )
