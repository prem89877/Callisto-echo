"""Reliability-first adaptive processing policy.

This module selects a processing profile and compact context references only. It
never grants authorization or decides whether an external action is safe.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Iterable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from app.cims.ai_gateway import ModelRequirements, PrivacyTier, TaskClass
from app.cims.evidence import EvidenceClass


class TaskComplexity(StrEnum):
    SIMPLE = "simple"
    CONTEXTUAL = "contextual"
    MULTI_STEP = "multi_step"
    HIGH_IMPACT = "high_impact"
    AMBIGUOUS = "ambiguous"
    CONFLICTING_EVIDENCE = "conflicting_evidence"


class ProcessingDepth(StrEnum):
    DETERMINISTIC = "deterministic"
    STANDARD = "standard"
    REASONED = "reasoned"
    REASONED_AND_VERIFIED = "reasoned_and_verified"


@dataclass(frozen=True, slots=True)
class ProcessingProfile:
    depth: ProcessingDepth
    retrieve_context: bool
    require_evidence_verification: bool
    preserve_original_utterance: bool
    max_context_items: int
    rationale: str
    complexity: TaskComplexity | None = None
    # Reliability controls that NO profile may switch off. Cost optimization only chooses
    # depth and context size; it never removes these. A False value cannot be constructed.
    aasf_approval_required_when_sensitive: bool = True
    aisl_checks_required: bool = True
    final_verification_required: bool = True
    idempotency_required: bool = True

    def __post_init__(self) -> None:
        for name in IMMUTABLE_CONTROL_FLAGS:
            if getattr(self, name) is not True:
                raise ValueError(f"{name} can never be disabled by a processing profile")


IMMUTABLE_CONTROL_FLAGS = (
    "aasf_approval_required_when_sensitive",
    "aisl_checks_required",
    "final_verification_required",
    "idempotency_required",
)


_PROFILES = {
    TaskComplexity.SIMPLE: ProcessingProfile(
        ProcessingDepth.DETERMINISTIC,
        False,
        False,
        True,
        0,
        "Use deterministic lookup or computation; no model call unless required.",
        TaskComplexity.SIMPLE,
    ),
    TaskComplexity.CONTEXTUAL: ProcessingProfile(
        ProcessingDepth.STANDARD,
        True,
        False,
        True,
        8,
        "Retrieve only task-relevant context and preserve voice source when applicable.",
        TaskComplexity.CONTEXTUAL,
    ),
    TaskComplexity.MULTI_STEP: ProcessingProfile(
        ProcessingDepth.REASONED,
        True,
        True,
        True,
        12,
        "Decompose the task and verify material facts and execution outcomes.",
        TaskComplexity.MULTI_STEP,
    ),
    TaskComplexity.HIGH_IMPACT: ProcessingProfile(
        ProcessingDepth.REASONED_AND_VERIFIED,
        True,
        True,
        True,
        16,
        "Use strongest suitable reasoning, authoritative evidence, and existing AASF approval.",
        TaskComplexity.HIGH_IMPACT,
    ),
    TaskComplexity.AMBIGUOUS: ProcessingProfile(
        ProcessingDepth.REASONED_AND_VERIFIED,
        True,
        True,
        True,
        8,
        "Resolve ambiguity with a targeted clarification; do not infer missing values.",
        TaskComplexity.AMBIGUOUS,
    ),
    TaskComplexity.CONFLICTING_EVIDENCE: ProcessingProfile(
        ProcessingDepth.REASONED_AND_VERIFIED,
        True,
        True,
        True,
        16,
        "Retain competing evidence and resolve or report CONFLICT; never average it away.",
        TaskComplexity.CONFLICTING_EVIDENCE,
    ),
}


def select_processing_profile(complexity: TaskComplexity) -> ProcessingProfile:
    """Return a conservative profile; reliability controls are never budgeted away."""
    return _PROFILES[TaskComplexity(complexity)]


_UNSAFE_CATEGORIES = frozenset({"Cc", "Cf", "Zl", "Zp"})


def _has_unsafe_character(value: str) -> bool:
    """Control (Cc, incl. C1 such as U+0085), format (Cf, incl. bidi U+202E and U+200B)
    and line/paragraph separator (Zl, Zp) characters are never allowed in a reference."""
    return any(unicodedata.category(char) in _UNSAFE_CATEGORIES for char in value)


def build_context_manifest(
    references: list[dict[str, Any]], *, max_items: int
) -> list[dict[str, str]]:
    """Return unique, bounded reference-only entries in caller relevance order.

    Invalid entries do not consume the limit. Content bodies and arbitrary metadata
    are discarded; the retrieval owner still enforces authorization and sensitivity.
    """
    if isinstance(max_items, bool) or not isinstance(max_items, int) or max_items < 0:
        raise ValueError("max_items must be a non-negative integer")
    if not isinstance(references, list):
        raise TypeError("references must be a list")

    manifest: list[dict[str, str]] = []
    if max_items == 0:
        return manifest
    seen: set[tuple[str, str]] = set()
    for item in references:
        if not isinstance(item, dict):
            continue
        raw_ref, raw_kind = item.get("reference"), item.get("kind")
        if not isinstance(raw_ref, str) or not isinstance(raw_kind, str):
            continue
        # Checked on the RAW strings: str.strip() would silently drop a leading or trailing
        # U+0085 / U+2028 and hide it.
        if _has_unsafe_character(raw_ref) or _has_unsafe_character(raw_kind):
            continue
        ref, kind = raw_ref.strip(), raw_kind.strip()
        # Reject rather than truncate: truncation can alias two distinct owner IDs.
        if not ref or not kind or len(ref) > 160 or len(kind) > 48:
            continue
        key = (ref, kind)
        if key in seen:
            continue
        seen.add(key)
        manifest.append({"reference": key[0], "kind": key[1]})
        if len(manifest) >= max_items:
            break
    return manifest


@dataclass(frozen=True, slots=True)
class TaskSignals:
    """Deterministic classification inputs. ``None`` means UNKNOWN and is treated as the
    higher-risk value (see ``classify_task_complexity``); nothing is ever inferred down."""

    is_financial: bool | None = None
    is_irreversible: bool | None = None
    needs_approval: bool | None = None
    has_missing_identifier: bool | None = None
    has_conflicting_evidence: bool | None = None
    step_count: int | None = None
    uses_prior_context: bool | None = None
    is_voice_input: bool | None = None
    ambiguity_markers: int | None = None


def _risky_flag(value: object) -> bool:
    """True unless the value is exactly ``False``: None, non-bool and unknown mean risky."""
    return value is not False


def _count(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def classify_task_complexity(signals: TaskSignals) -> TaskComplexity:
    """Escalate, never downgrade. Precedence (first match wins):

    1. HIGH_IMPACT: financial, irreversible or approval-needing (or any of them unknown).
    2. AMBIGUOUS: missing identifier, any ambiguity marker (or either unknown).
    3. CONFLICTING_EVIDENCE: conflicting evidence (or unknown).
    4. MULTI_STEP: more than one step (or unknown step count).
    5. CONTEXTUAL: prior context used (or unknown).
    6. SIMPLE: only when every signal above is explicitly known and benign.

    ``is_voice_input`` never lowers or raises the class by itself: every profile preserves
    the original utterance, and STT uncertainty must be expressed via ``ambiguity_markers``.
    """
    if not isinstance(signals, TaskSignals):
        return TaskComplexity.HIGH_IMPACT
    if (
        _risky_flag(signals.is_financial)
        or _risky_flag(signals.is_irreversible)
        or _risky_flag(signals.needs_approval)
    ):
        return TaskComplexity.HIGH_IMPACT
    markers = _count(signals.ambiguity_markers)
    if _risky_flag(signals.has_missing_identifier) or markers is None or markers > 0:
        return TaskComplexity.AMBIGUOUS
    if _risky_flag(signals.has_conflicting_evidence):
        return TaskComplexity.CONFLICTING_EVIDENCE
    steps = _count(signals.step_count)
    if steps is None or steps > 1:
        return TaskComplexity.MULTI_STEP
    if _risky_flag(signals.uses_prior_context):
        return TaskComplexity.CONTEXTUAL
    return TaskComplexity.SIMPLE


_CRITICAL_COMPLEXITIES = frozenset(
    {
        TaskComplexity.HIGH_IMPACT,
        TaskComplexity.AMBIGUOUS,
        TaskComplexity.CONFLICTING_EVIDENCE,
    }
)


def to_model_requirements(
    profile: ProcessingProfile,
    task_class: TaskClass,
    privacy_tier: PrivacyTier | str,
    critical: bool | None = None,
) -> ModelRequirements:
    """Describe needs to CIMS. This NEVER selects a provider or a model.

    ``critical`` is forced True for HIGH_IMPACT, AMBIGUOUS and CONFLICTING_EVIDENCE (and for a
    profile of unknown complexity); a caller may raise it but can never lower it. CIMS and
    AISL remain the routers and the policy owners.
    """
    if not isinstance(profile, ProcessingProfile):
        raise TypeError("profile must be a ProcessingProfile")
    forced = profile.complexity is None or profile.complexity in _CRITICAL_COMPLEXITIES
    return ModelRequirements(
        task_class=TaskClass(task_class),
        privacy_tier=PrivacyTier(privacy_tier),
        critical=forced or critical is True,
    )


# ---------------------------------------------------------------- deterministic helpers


@dataclass(frozen=True, slots=True)
class EvidenceExcerpt:
    """Reference-level view of one retrieved excerpt (no body text is carried)."""

    canonical_url: str
    content_hash: str
    classification: EvidenceClass
    claim_key: str | None = None
    claim_value: str | None = None


def dedupe_evidence_excerpts(items: Iterable[EvidenceExcerpt]) -> list[EvidenceExcerpt]:
    """Drop exact duplicates by (canonical_url, content_hash), in caller order.

    Contrary evidence is NEVER dropped: an item is protected when its classification is
    CONFLICT or when another item makes a different value for the same ``claim_key``.
    Protected items are always kept, even if they repeat another item.
    """
    excerpts = list(items)
    values_by_claim: dict[str, set[str | None]] = {}
    for item in excerpts:
        if item.claim_key is not None:
            values_by_claim.setdefault(item.claim_key, set()).add(item.claim_value)
    kept: list[EvidenceExcerpt] = []
    seen: set[tuple[str, str]] = set()
    for item in excerpts:
        contradicted = item.claim_key is not None and len(values_by_claim[item.claim_key]) > 1
        if item.classification is EvidenceClass.CONFLICT or contradicted:
            kept.append(item)
            continue
        key = (item.canonical_url, item.content_hash)
        if key in seen:
            continue
        seen.add(key)
        kept.append(item)
    return kept


class CacheDataKind(StrEnum):
    AUTHORIZATION_DECISION = "authorization_decision"
    ACCOUNT_SPECIFIC_SENSITIVE = "account_specific_sensitive"
    DYNAMIC_PAYMENT_STATUS = "dynamic_payment_status"
    VERSIONED_REFERENCE_DATA = "versioned_reference_data"


def cache_eligibility(
    data_kind: CacheDataKind | str,
    *,
    version: str | None = None,
    ttl_seconds: int | None = None,
) -> bool:
    """True only for versioned, non-sensitive reference data that has a positive TTL.

    Authorization decisions, account-specific sensitive data, dynamic payment status and
    any unrecognised kind are never cacheable. No TTL value is chosen here.
    """
    try:
        kind = CacheDataKind(data_kind)
    except ValueError:
        return False
    if kind is not CacheDataKind.VERSIONED_REFERENCE_DATA:
        return False
    return (
        isinstance(version, str)
        and bool(version.strip())
        and isinstance(ttl_seconds, int)
        and not isinstance(ttl_seconds, bool)
        and ttl_seconds > 0
    )


PRIORITY_ORDER = (
    "reliability",
    "correct_task_understanding",
    "successful_task_completion",
    "user_safety",
    "customer_satisfaction",
    "cost_optimization",
)
