"""Query building, URL canonicalisation and source ranking. No model, no network."""

from __future__ import annotations

import re
from collections.abc import Sequence
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from app.swire.contracts import Requirement, SearchHit

MAX_QUERIES = 3
MAX_PAGES = 3
_PRIVATE = re.compile(
    r"\d{6,}|\b(?=[A-Z0-9-]*\d)(?=[A-Z0-9-]*[A-Z])[A-Z0-9-]{5,}\b|[\w.+-]+@[\w-]+\.\w+"
)
_TRACKING = ("utm_", "gclid", "fbclid")


def terms(text: str) -> set[str]:
    return {w for w in re.findall(r"\w+", text.casefold()) if len(w) > 2}


def build_queries(requirement: Requirement) -> tuple[str, ...]:
    """Booking references, account numbers and emails never go to a search API."""
    parts = (requirement.intent, requirement.entity, requirement.region, *requirement.facts)
    if not requirement.entity.strip() or not requirement.facts:
        raise ValueError("requirement_incomplete")
    if any(_PRIVATE.search(part) for part in parts):
        raise ValueError("identifier_in_query")
    return tuple(
        " ".join(f"{requirement.entity} {fact} {requirement.region}".split())
        for fact in requirement.facts[:MAX_QUERIES]
    )


def canonical_url(url: str) -> str | None:
    """HTTPS only, no credentials or custom ports; tracking parameters removed."""
    try:
        parts = urlsplit(url.strip())
        port = parts.port
    except ValueError:
        return None
    host = (parts.hostname or "").rstrip(".")
    if parts.scheme.lower() != "https" or not host or parts.username or port not in (None, 443):
        return None
    query = urlencode(
        [(k, v) for k, v in parse_qsl(parts.query) if not k.lower().startswith(_TRACKING)]
    )
    return urlunsplit(("https", host.removeprefix("www."), parts.path.rstrip("/"), query, ""))


def host_of(url: str) -> str:
    return urlsplit(url).hostname or ""


def is_official(url: str, domains: Sequence[str]) -> bool:
    host = host_of(url)
    return any(host == d.lower() or host.endswith("." + d.lower()) for d in domains)


def rank_hits(requirement: Requirement, hits: Sequence[SearchHit]) -> tuple[SearchHit, ...]:
    """Official first, then relevance, then publication date. Search order only breaks ties."""
    wanted = terms(" ".join((requirement.entity, *requirement.facts)))
    seen: set[str] = set()
    scored: list[tuple[bool, int, str, int, SearchHit]] = []
    for position, hit in enumerate(hits):
        url = canonical_url(hit.url)
        if url is None or url in seen:
            continue
        seen.add(url)
        relevance = len(wanted & terms(f"{hit.title} {hit.snippet} {url}"))
        if relevance:
            official = is_official(url, requirement.official_domains)
            clean = SearchHit(url, hit.title, hit.snippet, hit.published)
            scored.append((official, relevance, hit.published or "", -position, clean))
    scored.sort(key=lambda item: item[:4], reverse=True)
    return tuple(item[4] for item in scored[:MAX_PAGES])
