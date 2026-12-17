"""Search, rank, fetch a few pages, screen, extract. Every failure is reported, not filled."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from app.swire.contracts import (
    ClaimStatus,
    ContentScreen,
    ExtractorPort,
    FetchPort,
    NeedsBrowser,
    PageContent,
    Passage,
    PolicyCache,
    Requirement,
    ResultStatus,
    SearchHit,
    SearchPort,
    SwireResult,
    UrlGuard,
)
from app.swire.extraction import parse_extraction, select_passages
from app.swire.query import build_queries, canonical_url, rank_hits

CACHE_TTL = timedelta(hours=24)
MAX_PAGE_CHARS = 200_000


class SwireEngine:
    def __init__(
        self,
        *,
        search: SearchPort,
        fetch: FetchPort,
        guard: UrlGuard,
        screen: ContentScreen,
        extractor: ExtractorPort,
        browser: FetchPort | None = None,
        cache: PolicyCache | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
        timeout: float = 20.0,
    ) -> None:
        self._search = search
        self._fetch = fetch
        self._guard = guard
        self._screen = screen
        self._extractor = extractor
        self._browser = browser
        self._cache = cache
        self._clock = clock
        self._timeout = timeout

    async def _page(self, hit: SearchHit, owner: str, findings: list[str]) -> PageContent | None:
        try:
            if not await self._guard.is_allowed(hit.url):
                findings.append("url_blocked")
                return None
            try:
                page = await asyncio.wait_for(
                    self._fetch.fetch(hit.url, max_chars=MAX_PAGE_CHARS), self._timeout
                )
            except NeedsBrowser:
                if self._browser is None:
                    findings.append("browser_unavailable")
                    return None
                page = await asyncio.wait_for(
                    self._browser.fetch(hit.url, max_chars=MAX_PAGE_CHARS), self._timeout
                )
            url = canonical_url(page.url)
            if url is None or (url != hit.url and not await self._guard.is_allowed(url)):
                findings.append("redirect_blocked")
                return None
            text = page.text[:MAX_PAGE_CHARS]
            if not await self._screen.is_safe(owner_user_id=owner, url=url, text=text):
                findings.append("content_blocked")
                return None
            return PageContent(url, text, page.published or hit.published)
        except Exception:  # one bad page must not fail or poison the others
            findings.append("fetch_failed")
            return None

    async def retrieve(self, requirement: Requirement, *, owner_user_id: str) -> SwireResult:
        def unavailable(*codes: str) -> SwireResult:
            return SwireResult(
                ResultStatus.UNAVAILABLE, unanswered=requirement.facts, findings=codes
            )

        try:
            queries = build_queries(requirement)
        except ValueError as exc:
            return unavailable(str(exc))
        key = hashlib.sha256(
            json.dumps(
                [requirement.entity, requirement.facts, requirement.region]
                + [sorted(requirement.official_domains)]
            ).encode()
        ).hexdigest()
        use_cache = self._cache is not None and not requirement.time_sensitive
        if use_cache and self._cache is not None:
            cached = None
            with contextlib.suppress(Exception):  # a broken cache means a fresh search
                cached = await self._cache.get(key)
            if cached and all(
                self._clock() - c.retrieved_at <= CACHE_TTL for c in cached.claims
            ):
                return cached

        findings: list[str] = []
        hits: list[SearchHit] = []
        for query in queries:
            try:
                hits += await asyncio.wait_for(
                    self._search.search(query, limit=8), self._timeout
                )
            except Exception:
                findings.append("search_failed")
        passages: list[Passage] = []
        for index, hit in enumerate(rank_hits(requirement, hits), 1):
            page = await self._page(hit, owner_user_id, findings)
            if page:
                passages += select_passages(requirement, page, index)
        if not passages:
            return unavailable(*findings, "no_usable_content")
        try:
            raw = await asyncio.wait_for(
                self._extractor.extract(requirement, passages), self._timeout
            )
            claims, summary, dropped = parse_extraction(raw, requirement, passages, self._clock())
        except Exception:
            return unavailable(*findings, "extraction_failed")

        unanswered = tuple(f for f in requirement.facts if all(c.fact != f for c in claims))
        conflicted = any(c.status is ClaimStatus.CONFLICTING for c in claims)
        result = SwireResult(
            ResultStatus.PARTIAL if unanswered or conflicted else ResultStatus.COMPLETE,
            claims,
            summary,
            unanswered,
            (*findings, *dropped),
        )
        if (
            use_cache
            and self._cache is not None
            and result.status is ResultStatus.COMPLETE
            and all(c.official for c in claims)
        ):
            with contextlib.suppress(Exception):
                await self._cache.put(key, result)
        return result
