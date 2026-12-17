"""Targeted passage selection and strict, quote-backed claim extraction."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from dataclasses import replace
from datetime import datetime

from app.swire.contracts import (
    ClaimStatus,
    PageContent,
    Passage,
    Requirement,
    SourcedClaim,
)
from app.swire.query import host_of, is_official, terms

MAX_CHARS_PER_PAGE = 1500
MAX_EXCERPT = 300
MAX_CLAIMS = 20
MAX_SUMMARY = 800
CLAIM_KEYS = frozenset({"fact", "value", "passage_id", "quote"})


def select_passages(requirement: Requirement, page: PageContent, index: int) -> list[Passage]:
    wanted = terms(" ".join(requirement.facts))
    blocks = [" ".join(b.split()) for b in re.split(r"\n\s*\n|\n", page.text)]
    scored = [(len(wanted & terms(b)), -n, b[:MAX_CHARS_PER_PAGE]) for n, b in enumerate(blocks)]
    chosen: list[Passage] = []
    used = 0
    for score, _, block in sorted(scored, reverse=True):
        if score and used + len(block) <= MAX_CHARS_PER_PAGE:
            used += len(block)
            passage_id = f"p{index}-{len(chosen) + 1}"
            chosen.append(Passage(passage_id, page.url, block, page.published))
    return chosen


def _contains(haystack: str, needle: str) -> bool:
    return bool(re.search(rf"(?<!\w){re.escape(needle.casefold())}(?!\w)", haystack.casefold()))


def parse_extraction(
    raw: str, requirement: Requirement, passages: Sequence[Passage], now: datetime
) -> tuple[tuple[SourcedClaim, ...], str, tuple[str, ...]]:
    """Raises ValueError on a malformed reply; drops individual unsupported claims."""
    data = json.loads(raw)
    if (
        not isinstance(data, dict)
        or set(data) != {"claims", "summary"}
        or not isinstance(data["claims"], list)
        or not isinstance(data["summary"], str)
        or len(data["claims"]) > MAX_CLAIMS
    ):
        raise ValueError("extraction_schema")
    by_id = {p.passage_id: p for p in passages}
    claims: list[SourcedClaim] = []
    findings: list[str] = []
    for item in data["claims"]:
        if (
            not isinstance(item, dict)
            or set(item) != CLAIM_KEYS
            or not all(isinstance(v, str) and v.strip() for v in item.values())
        ):
            raise ValueError("extraction_schema")
        passage = by_id.get(item["passage_id"])
        quote, value = " ".join(item["quote"].split()), " ".join(item["value"].split())
        if (
            passage is None
            or item["fact"] not in requirement.facts
            or len(quote) > MAX_EXCERPT
            or quote not in passage.text
            or not _contains(quote, value)
        ):
            findings.append("unsupported_claim")
            continue
        official = is_official(passage.url, requirement.official_domains)
        claims.append(
            SourcedClaim(
                fact=item["fact"],
                value=value,
                url=passage.url,
                source_identity=host_of(passage.url),
                excerpt=quote,
                retrieved_at=now,
                published=passage.published,
                official=official,
                extraction_status="quote_matched",
                status=ClaimStatus.RETRIEVED_OFFICIAL
                if official
                else ClaimStatus.RETRIEVED_UNOFFICIAL,
            )
        )
    summary = data["summary"].strip()[:MAX_SUMMARY]
    quoted = " ".join(c.excerpt for c in claims)
    if any(not _contains(quoted, n) for n in re.findall(r"\d+(?:[.,]\d+)*", summary)):
        findings.append("unsupported_summary")
        summary = ""
    return mark_conflicts(claims), summary if claims else "", tuple(findings)


def mark_conflicts(claims: Sequence[SourcedClaim]) -> tuple[SourcedClaim, ...]:
    """Different values for one fact are all kept and all flagged."""
    values: dict[str, set[str]] = {}
    for c in claims:
        values.setdefault(c.fact, set()).add(c.value.casefold())
    return tuple(
        replace(c, status=ClaimStatus.CONFLICTING) if len(values[c.fact]) > 1 else c
        for c in claims
    )
