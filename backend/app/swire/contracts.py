"""SWIRE data contracts and ports. Web content is untrusted data everywhere."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Protocol


class ClaimStatus(StrEnum):
    RETRIEVED_OFFICIAL = "retrieved_official"  # retrieved, not independently verified
    RETRIEVED_UNOFFICIAL = "retrieved_unofficial"
    CONFLICTING = "conflicting"


class ResultStatus(StrEnum):
    COMPLETE = "complete"
    PARTIAL = "partial"
    UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class Requirement:
    intent: str
    entity: str
    facts: tuple[str, ...]
    official_domains: tuple[str, ...] = ()  # configured by the application, never the model
    region: str = ""
    time_sensitive: bool = False


@dataclass(frozen=True, slots=True)
class SearchHit:
    url: str
    title: str
    snippet: str = ""
    published: str | None = None  # ISO date when the search API provides one


@dataclass(frozen=True, slots=True)
class PageContent:
    url: str  # final URL after redirects
    text: str
    published: str | None = None


@dataclass(frozen=True, slots=True)
class Passage:
    passage_id: str
    url: str
    text: str
    published: str | None


@dataclass(frozen=True, slots=True)
class SourcedClaim:
    fact: str
    value: str
    url: str
    source_identity: str  # host name
    excerpt: str
    retrieved_at: datetime
    published: str | None
    official: bool
    extraction_status: str
    status: ClaimStatus


@dataclass(frozen=True, slots=True)
class SwireResult:
    status: ResultStatus
    claims: tuple[SourcedClaim, ...] = ()
    summary: str = ""  # model text, unverified
    unanswered: tuple[str, ...] = ()
    findings: tuple[str, ...] = ()


class NeedsBrowser(Exception):
    """The plain fetcher cannot render the page; try NEIA."""


class SearchPort(Protocol):
    async def search(self, query: str, *, limit: int) -> Sequence[SearchHit]: ...


class FetchPort(Protocol):
    """HTTP retrieval. Must cap size and connect only to addresses the URL guard approved."""

    async def fetch(self, url: str, *, max_chars: int) -> PageContent: ...


class UrlGuard(Protocol):
    """AISL URL security."""

    async def is_allowed(self, url: str) -> bool: ...


class ContentScreen(Protocol):
    """AISL prompt-injection and malicious-content screening."""

    async def is_safe(self, *, owner_user_id: str, url: str, text: str) -> bool: ...


class ExtractorPort(Protocol):
    """CIMS-backed model call returning JSON text validated by extraction.py."""

    async def extract(self, requirement: Requirement, passages: Sequence[Passage]) -> str: ...


class PolicyCache(Protocol):
    """Optional. A vector index may implement it; nothing requires one."""

    async def get(self, key: str) -> SwireResult | None: ...
    async def put(self, key: str, result: SwireResult) -> None: ...
