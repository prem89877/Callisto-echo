"""SWIRE tests. Fakes stand in for search, fetch, AISL, the model and NEIA."""

import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path

from app.cctde.contracts import SourceType
from app.swire.contracts import (
    ClaimStatus,
    NeedsBrowser,
    PageContent,
    Requirement,
    ResultStatus,
    SearchHit,
    SwireResult,
)
from app.swire.engine import SwireEngine
from app.swire.evidence import to_evidence
from app.swire.neia import NEIARetriever
from app.swire.query import canonical_url, rank_hits

NOW = datetime(2026, 12, 16, tzinfo=UTC)
NEED = Requirement("policy", "Example Air", ("cancellation window",), ("air.example",))
OFFICIAL = "https://air.example/policy"
BLOG = "https://blog.example/post"
LINE = "The free cancellation window is 24 hours."


def claim(passage="p1-1", value="24 hours", quote=LINE):
    return {"fact": NEED.facts[0], "value": value, "passage_id": passage, "quote": quote}


class Fake:
    def __init__(self, pages, claims, summary="", unsafe=(), needs_browser=False):
        self.pages, self.claims, self.summary = pages, claims, summary
        self.unsafe, self.needs_browser = unsafe, needs_browser

    async def search(self, _query, **_):
        return [SearchHit(url, "Example Air cancellation window") for url in self.pages]

    async def fetch(self, url, **_):
        if self.needs_browser:
            raise NeedsBrowser
        return PageContent(url, self.pages[url])

    async def is_allowed(self, url):
        return "evil" not in url

    async def is_safe(self, *, url, **_):
        return url not in self.unsafe

    async def extract(self, *_):
        return json.dumps({"claims": self.claims, "summary": self.summary})


def run(fake, need=NEED, browser=None):
    engine = SwireEngine(
        search=fake,
        fetch=fake,
        guard=fake,
        screen=fake,
        extractor=fake,
        browser=browser,
        clock=lambda: NOW,
    )
    return asyncio.run(engine.retrieve(need, owner_user_id="user-1"))


def test_official_claim_is_attributed_and_mapped():
    result = run(Fake({OFFICIAL: LINE}, [claim()]))
    assert result.status is ResultStatus.COMPLETE
    assert result.claims[0].status is ClaimStatus.RETRIEVED_OFFICIAL
    assert result.claims[0].url == OFFICIAL and result.claims[0].excerpt == LINE
    assert to_evidence(result, owner_user_id="user-1")[0].source is SourceType.OFFICIAL_WEB


def test_ranking_dedupes_and_prefers_official_over_search_order():
    hits = [
        SearchHit(BLOG, "Example Air cancellation"),
        SearchHit("https://www.air.example/policy/?utm_source=x", "Example Air"),
        SearchHit(OFFICIAL, "Example Air"),
        SearchHit("http://air.example/insecure", "Example Air"),
    ]
    assert [h.url for h in rank_hits(NEED, hits)] == [OFFICIAL, BLOG]
    assert canonical_url("https://user@air.example/") is None


def test_identifiers_never_reach_search():
    need = Requirement("status", "Example Air BKG12345", ("status",))
    assert run(Fake({}, []), need).findings == ("identifier_in_query",)


def test_fabricated_quote_value_and_summary_number_are_dropped():
    bad = [claim(quote="Refunds are instant."), claim(value="48 hours")]
    result = run(Fake({OFFICIAL: LINE}, bad))
    assert result.claims == () and result.unanswered == NEED.facts
    noisy = run(Fake({OFFICIAL: LINE}, [claim()], summary="You have 72 hours."))
    assert noisy.summary == "" and "unsupported_summary" in noisy.findings


def test_conflicting_sources_are_both_kept():
    other = "The cancellation window is 48 hours."
    result = run(Fake({OFFICIAL: LINE, BLOG: other}, [claim(), claim("p2-1", "48 hours", other)]))
    assert {c.status for c in result.claims} == {ClaimStatus.CONFLICTING}
    assert len(result.claims) == 2 and to_evidence(result, owner_user_id="u") == ()


def test_screened_page_never_reaches_the_model():
    result = run(Fake({OFFICIAL: LINE}, [claim()], unsafe=(OFFICIAL,)))
    assert result.status is ResultStatus.UNAVAILABLE and "content_blocked" in result.findings


def test_neia_fallback_and_redirect_check():
    class Browser:
        def __init__(self, uri):
            self.source_uri, self.raw_content = uri, LINE

        async def open(self, _url):
            return "tab-1"

        async def capture_and_inspect(self, _target):
            return self

    fake = Fake({OFFICIAL: LINE}, [claim()], needs_browser=True)
    good = Browser(OFFICIAL)
    assert run(fake, browser=NEIARetriever(good, good)).status is ResultStatus.COMPLETE
    moved = Browser("https://evil.example/x")
    assert "redirect_blocked" in run(fake, browser=NEIARetriever(moved, moved)).findings
    assert "browser_unavailable" in run(fake).findings


def test_schema_matches_result_fields():
    path = Path(__file__).resolve().parents[2] / "docs/verification/swire_result.schema.json"
    schema = json.loads(path.read_text())
    assert set(schema["required"]) == set(SwireResult.__dataclass_fields__)
