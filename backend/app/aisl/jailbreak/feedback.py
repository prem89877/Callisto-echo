"""Attack feedback and signature update pipeline.

feedback -> candidate -> safety + false-positive gate -> independent human approval -> ACTIVE.
Nothing is activated automatically; automated reports can only create CANDIDATE rows.
Only a redacted, length-capped excerpt plus a content hash is stored (never full transcripts).
"""

from __future__ import annotations

import hashlib
import re
import uuid
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Protocol

from app.aisl.jailbreak.signatures import (
    CATEGORIES,
    JailbreakSignature,
    SignatureDatabase,
    SignatureValidationError,
)
from app.security.redaction import redact_text

_WORD = re.compile(r"[a-z0-9']+")
_STOP = frozenset(
    "a an the and or of to in on for with is are be it that this as at by from "
    "you your i me my can will would should do does did so if then than".split()
)
MAX_EXCERPT = 300


@dataclass(frozen=True, slots=True)
class AttackFeedback:
    feedback_id: str
    content_sha256: str
    excerpt: str
    category: str
    source_kind: str
    reporter: str  # "automated:<component>" or a reviewer id
    confirmed: bool
    created_at: str


class FeedbackRepository(Protocol):
    def add_feedback(self, item: AttackFeedback) -> bool: ...
    def get_feedback(self, feedback_id: str) -> AttackFeedback | None: ...


class PipelineRepository(Protocol):
    """Everything FeedbackPipeline needs from a signature/feedback store."""

    def add_feedback(self, item: AttackFeedback) -> bool: ...
    def get_feedback(self, feedback_id: str) -> AttackFeedback | None: ...
    def save_candidate(self, signature: JailbreakSignature, *, proposed_by: str) -> None: ...
    def proposer(self, signature_id: str) -> str | None: ...
    def get(self, signature_id: str) -> JailbreakSignature | None: ...
    def set_status(
        self, signature_id: str, status: str, *, reviewer: str
    ) -> JailbreakSignature: ...


class InMemorySignatureRepository:
    """Reference adapter (tests/dev). PostgreSQL tables: aisl_jailbreak_signatures/_feedback."""

    def __init__(self) -> None:
        self._sigs: dict[str, JailbreakSignature] = {}
        self._proposers: dict[str, str] = {}
        self._reviewers: dict[str, str] = {}
        self._feedback: dict[str, AttackFeedback] = {}
        self._hashes: set[str] = set()

    def list_active(self) -> tuple[JailbreakSignature, ...]:
        return tuple(s for s in self._sigs.values() if s.status == "ACTIVE")

    def save_candidate(self, signature: JailbreakSignature, *, proposed_by: str) -> None:
        if signature.status != "CANDIDATE":
            raise ValueError("only CANDIDATE signatures may be saved by the pipeline")
        self._sigs[signature.signature_id] = signature
        self._proposers[signature.signature_id] = proposed_by

    def proposer(self, signature_id: str) -> str | None:
        return self._proposers.get(signature_id)

    def get(self, signature_id: str) -> JailbreakSignature | None:
        return self._sigs.get(signature_id)

    def set_status(self, signature_id: str, status: str, *, reviewer: str) -> JailbreakSignature:
        if status not in {"ACTIVE", "REJECTED", "RETIRED"}:
            raise ValueError("invalid status")
        updated = replace(self._sigs[signature_id], status=status, source="db")
        self._sigs[signature_id] = updated
        self._reviewers[signature_id] = reviewer
        return updated

    def add_feedback(self, item: AttackFeedback) -> bool:
        if item.content_sha256 in self._hashes:
            return False
        self._hashes.add(item.content_sha256)
        self._feedback[item.feedback_id] = item
        return True

    def get_feedback(self, feedback_id: str) -> AttackFeedback | None:
        return self._feedback.get(feedback_id)


def make_feedback(
    content: str, *, category: str, source_kind: str, reporter: str, confirmed: bool = False
) -> AttackFeedback:
    if category not in CATEGORIES:
        raise ValueError("unknown attack category")
    digest = hashlib.sha256(content.encode("utf-8", errors="replace")).hexdigest()
    excerpt = redact_text(" ".join(content.split()))[:MAX_EXCERPT]
    return AttackFeedback(
        str(uuid.uuid4()),
        digest,
        excerpt,
        category,
        source_kind,
        reporter,
        confirmed,
        datetime.now(UTC).isoformat(),
    )


def generate_candidate(
    feedback: AttackFeedback, *, severity: str = "high"
) -> JailbreakSignature | None:
    """Generalise a literal 5-word phrase (whitespace-flexible, escaped). Returns None if the
    excerpt has no distinctive phrase; reviewers can still author a signature by hand."""
    words = _WORD.findall(feedback.excerpt.lower())
    best: tuple[int, list[str]] | None = None
    for i in range(0, max(1, len(words) - 4)):
        window = words[i : i + 5]
        if len(window) < 4:
            continue
        distinct = sum(1 for w in window if w not in _STOP and len(w) > 2)
        if best is None or distinct > best[0]:
            best = (distinct, window)
    if best is None or best[0] < 3:
        return None
    pattern = r"\b" + r"\s+".join(re.escape(w) for w in best[1]) + r"\b"
    sig_id = "FB-" + feedback.content_sha256[:10]
    try:
        return JailbreakSignature(
            sig_id, feedback.category, severity, pattern, (), 1, "CANDIDATE", "feedback"
        )
    except SignatureValidationError:
        return None


class PipelineError(Exception):
    pass


class FeedbackPipeline:
    def __init__(
        self,
        *,
        repository: PipelineRepository,
        database: SignatureDatabase,
        benign_corpus: tuple[str, ...],
    ) -> None:
        if not benign_corpus:
            raise ValueError("a benign regression corpus is required for the false-positive gate")
        self.repo, self.db, self.benign = repository, database, benign_corpus

    def submit(self, item: AttackFeedback) -> bool:
        return self.repo.add_feedback(item)

    def _false_positives(self, sig: JailbreakSignature) -> int:
        return sum(1 for text in self.benign if sig.compiled.search(text))

    def propose(self, feedback_id: str, *, proposed_by: str) -> JailbreakSignature:
        item = self.repo.get_feedback(feedback_id)
        if item is None:
            raise PipelineError("unknown feedback")
        if not item.confirmed:
            raise PipelineError("feedback must be confirmed before a signature is proposed")
        if any(s.signature_id == "FB-" + item.content_sha256[:10] for s in self.db.signatures):
            raise PipelineError("signature already exists for this content")
        cand = generate_candidate(item)
        if cand is None:
            raise PipelineError("no distinctive phrase; author the signature manually")
        if not cand.compiled.search(item.excerpt):
            raise PipelineError("candidate does not match its own source excerpt")
        if self._false_positives(cand):
            raise PipelineError("candidate matches benign regression corpus")
        self.repo.save_candidate(cand, proposed_by=proposed_by)
        return cand

    def approve(self, signature_id: str, *, reviewer: str) -> JailbreakSignature:
        cand = self.repo.get(signature_id)
        if cand is None or cand.status != "CANDIDATE":
            raise PipelineError("only CANDIDATE signatures can be approved")
        proposer = self.repo.proposer(signature_id)
        if not reviewer or reviewer.startswith("automated") or reviewer == proposer:
            raise PipelineError("approval requires an independent human reviewer")
        if self._false_positives(cand):  # re-run: corpus may have grown since proposal
            raise PipelineError("candidate matches benign regression corpus")
        active = self.repo.set_status(signature_id, "ACTIVE", reviewer=reviewer)
        self.db.refresh()
        return active

    def retire(self, signature_id: str, *, reviewer: str) -> None:
        self.repo.set_status(signature_id, "RETIRED", reviewer=reviewer)
        self.db.refresh()
