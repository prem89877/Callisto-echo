"""Time helpers."""

from datetime import UTC, datetime


def utc_now() -> datetime:
    """Current timezone-aware UTC time."""
    return datetime.now(UTC)
