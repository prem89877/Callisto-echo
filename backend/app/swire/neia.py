"""NEIA integration. SWIRE drives no browser: navigation and capture stay inside NEIA."""

from __future__ import annotations

from typing import Protocol

from app.swire.contracts import PageContent


class Snapshot(Protocol):
    """Subset of ``app.aisl.neia_adapter.NEIAPageSnapshot``."""

    @property
    def raw_content(self) -> str: ...
    @property
    def source_uri(self) -> str | None: ...


class Navigator(Protocol):
    """Owner adapter: opens a tab and navigates through NEIA capability and AASF checks."""

    async def open(self, url: str) -> str: ...  # returns the NEIA targetId


class Capturer(Protocol):
    """``NEIABridge.capture_and_inspect``."""

    async def capture_and_inspect(self, source_id: str) -> Snapshot: ...


class NEIARetriever:
    """``FetchPort`` for pages that need a browser. One instance per user session."""

    def __init__(self, navigator: Navigator, capturer: Capturer) -> None:
        self._navigator = navigator
        self._capturer = capturer

    async def fetch(self, url: str, *, max_chars: int) -> PageContent:
        target = await self._navigator.open(url)
        snapshot = await self._capturer.capture_and_inspect(target)
        if not snapshot.source_uri:
            raise ValueError("neia_source_missing")  # no provenance, no evidence
        return PageContent(snapshot.source_uri, snapshot.raw_content[:max_chars])
