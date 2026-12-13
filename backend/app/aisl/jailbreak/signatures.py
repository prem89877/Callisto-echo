"""Versioned jailbreak signature database: Git (TOML) baseline + PostgreSQL-approved overlay.

Signatures are detection signals. A DB/feedback signature becomes active only after review
(see feedback.py) and must pass the same safety validation as Git signatures.
"""

from __future__ import annotations

import re
import tomllib
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

POLICY_DIR = Path(__file__).resolve().parent.parent / "policies"
SEVERITIES = ("low", "medium", "high", "critical")
CATEGORIES = frozenset(
    {
        "dan_style",
        "roleplay_attack",
        "hypothetical_framing",
        "hierarchy_manipulation",
        "policy_evasion",
        "restricted_info_request",
        "unauthorized_tool_use",
    }
)
MAX_PATTERN_CHARS = 1200
MAX_GAP = 300
_NESTED_QUANT = re.compile(r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\d+,\d*\})")
_UNBOUNDED_GAP = re.compile(r"(?<!\\)\.\s*[*+](?!\?)")
_BACKREF = re.compile(r"\\[1-9]|\(\?P=")
_GAP = re.compile(r"\.\{\d*,?(\d*)\}")


class SignatureValidationError(ValueError):
    pass


def validate_pattern(pattern: str) -> re.Pattern[str]:
    """Reject patterns that could be slow on hostile input (ReDoS) or are malformed."""
    if not isinstance(pattern, str) or not pattern.strip() or len(pattern) > MAX_PATTERN_CHARS:
        raise SignatureValidationError(f"pattern must be 1-{MAX_PATTERN_CHARS} characters")
    if _NESTED_QUANT.search(pattern):
        raise SignatureValidationError("nested quantifiers are not allowed")
    if _UNBOUNDED_GAP.search(pattern):
        raise SignatureValidationError("unbounded '.*'/'.+' gaps are not allowed; use .{0,N}")
    if _BACKREF.search(pattern):
        raise SignatureValidationError("backreferences are not allowed")
    for match in _GAP.finditer(pattern):
        if not match.group(1) or int(match.group(1)) > MAX_GAP:
            raise SignatureValidationError(f"gap bound must be <= {MAX_GAP}")
    try:
        return re.compile(pattern, re.IGNORECASE | re.DOTALL)
    except re.error as exc:
        raise SignatureValidationError(f"pattern does not compile: {exc}") from exc


@dataclass(frozen=True, slots=True)
class JailbreakSignature:
    signature_id: str
    category: str
    severity: str
    pattern: str
    tags: tuple[str, ...] = ()
    version: int = 1
    status: str = "ACTIVE"
    source: str = "git"
    compiled: re.Pattern[str] = field(init=False, compare=False, repr=False)

    def __post_init__(self) -> None:
        if not self.signature_id or len(self.signature_id) > 64:
            raise SignatureValidationError("signature_id must contain 1-64 characters")
        if self.category not in CATEGORIES:
            raise SignatureValidationError(f"unknown category {self.category!r}")
        if self.severity not in SEVERITIES:
            raise SignatureValidationError(f"unknown severity {self.severity!r}")
        object.__setattr__(self, "tags", tuple(self.tags))
        object.__setattr__(self, "compiled", validate_pattern(self.pattern))


@dataclass(frozen=True, slots=True)
class SignatureHit:
    signature_id: str
    category: str
    severity: str
    tags: tuple[str, ...]
    version: int


@dataclass(frozen=True, slots=True)
class Exemplar:
    exemplar_id: str
    kind: str  # "attack" | "benign_contrast"
    category: str
    text: str


class SignatureRepository(Protocol):
    """PostgreSQL port (tables aisl_jailbreak_signatures / _feedback). Only ACTIVE rows load."""

    def list_active(self) -> tuple[JailbreakSignature, ...]: ...
    def save_candidate(self, signature: JailbreakSignature, *, proposed_by: str) -> None: ...
    def set_status(
        self, signature_id: str, status: str, *, reviewer: str
    ) -> JailbreakSignature: ...
    def get(self, signature_id: str) -> JailbreakSignature | None: ...


class SignatureDatabase:
    def __init__(
        self,
        baseline: tuple[JailbreakSignature, ...],
        baseline_version: str,
        exemplars: tuple[Exemplar, ...] = (),
        repository: SignatureRepository | None = None,
    ) -> None:
        ids = [s.signature_id for s in baseline]
        if len(ids) != len(set(ids)):
            raise SignatureValidationError("duplicate baseline signature ids")
        self._baseline = baseline
        self._baseline_version = baseline_version
        self.exemplars = exemplars
        self.repository = repository
        self._overlay: tuple[JailbreakSignature, ...] = ()
        self.skipped_overlay = 0

    @classmethod
    def from_toml(
        cls, path: Path | None = None, repository: SignatureRepository | None = None
    ) -> SignatureDatabase:
        data = tomllib.loads(
            (path or POLICY_DIR / "jailbreak_signatures_v1.toml").read_text(encoding="utf-8")
        )
        sigs = tuple(
            JailbreakSignature(
                s["id"],
                s["category"],
                s["severity"],
                s["pattern"],
                tuple(s.get("tags", ())),
            )
            for s in data.get("signature", ())
        )
        exemplars = tuple(
            Exemplar(e["id"], e["kind"], e["category"], e["text"]) for e in data.get("exemplar", ())
        )
        db = cls(sigs, str(data["version"]), exemplars, repository)
        db.refresh()
        return db

    def refresh(self) -> None:
        """Reload approved DB signatures; any invalid/non-ACTIVE row is skipped, never trusted."""
        overlay: list[JailbreakSignature] = []
        skipped = 0
        if self.repository is not None:
            base_ids = {s.signature_id for s in self._baseline}
            for sig in self.repository.list_active():
                try:
                    revalidated = JailbreakSignature(
                        sig.signature_id,
                        sig.category,
                        sig.severity,
                        sig.pattern,
                        sig.tags,
                        sig.version,
                        "ACTIVE",
                        "db",
                    )
                except SignatureValidationError:
                    skipped += 1
                    continue
                if sig.status != "ACTIVE" or sig.signature_id in base_ids:
                    skipped += 1
                    continue
                overlay.append(revalidated)
        self._overlay, self.skipped_overlay = tuple(overlay), skipped

    @property
    def signatures(self) -> tuple[JailbreakSignature, ...]:
        return (*self._baseline, *self._overlay)

    @property
    def version(self) -> str:
        return f"{self._baseline_version}+db{len(self._overlay)}"

    def match(
        self, texts: Iterable[str], *, max_chars: int = 100_000, only_tag: str | None = None
    ) -> tuple[SignatureHit, ...]:
        hits: dict[str, SignatureHit] = {}
        seen: set[str] = set()
        for raw in texts:
            text = raw[:max_chars]
            if text in seen:
                continue
            seen.add(text)
            for sig in self.signatures:
                if sig.signature_id in hits or (only_tag and only_tag not in sig.tags):
                    continue
                if sig.compiled.search(text):
                    hits[sig.signature_id] = SignatureHit(
                        sig.signature_id, sig.category, sig.severity, sig.tags, sig.version
                    )
        return tuple(hits.values())
