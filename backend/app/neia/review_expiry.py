"""Scheduled job: expire CIMS capability reviews older than 90 days (decision 3).

One-shot, for a scheduler (cron, a platform scheduled job, ...):

    python -m app.neia.review_expiry

It uses the same settings and database URL as the backend, runs
``expire_stale_reviews`` once and prints only the number of rows changed. It never renews a
review and never prints a URL or credential. A late or missed run does not make an expired
review usable: ``ReviewedCapabilityHandler`` checks the age on every lookup.
"""

from __future__ import annotations

import asyncio
import logging
import sys

from app.core.config import load_settings
from app.db.engine import create_engine
from app.db.session import create_session_factory
from app.neia.review_store import expire_stale_reviews

_LOG = logging.getLogger("callisto.neia.review_expiry")


async def run_once() -> int:
    settings = load_settings()
    if not settings.database_configured:
        raise RuntimeError("DATABASE_URL is not configured")
    engine = create_engine(settings)
    try:
        return await expire_stale_reviews(create_session_factory(engine))
    finally:
        await engine.dispose()


def main() -> int:
    logging.basicConfig(level=logging.INFO)
    try:
        expired = asyncio.run(run_once())
    except Exception as error:  # the message may contain connection details: type only
        _LOG.error("NEIA review expiry failed: %s", type(error).__name__)
        return 1
    print(f"expired={expired}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
