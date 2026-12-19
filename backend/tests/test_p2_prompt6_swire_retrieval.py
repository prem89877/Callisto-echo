"""Prompt 6 5.5 SWIRE retrieval ranking and URL hygiene (real app.swire.query)."""

from __future__ import annotations

import pytest

from app.swire.contracts import Requirement, SearchHit
from app.swire.query import rank_hits
from tests.p2_prompt6_support import case_params, load_group

pytestmark = pytest.mark.p2_case(
    suite="swire_retrieval",
    requirement_id="P6-5.5",
    fixture_version="1",
    provider_validation="SYNTHETIC",
)


@pytest.mark.parametrize("case", case_params("swire_retrieval"))
def test_swire_case(case):
    base = load_group("swire_retrieval")["requirement"]
    requirement = Requirement(
        base["intent"],
        base["entity"],
        tuple(base["facts"]),
        tuple(case["official_domains"]),
        base["region"],
    )
    hits = [
        SearchHit(h["url"], h["title"], h.get("snippet", ""), h.get("published"))
        for h in case["hits"]
    ]
    ranked = rank_hits(requirement, hits)
    if "expect_count" in case:
        assert len(ranked) == case["expect_count"]
    if "expect_first" in case:
        assert ranked and ranked[0].url == case["expect_first"]
