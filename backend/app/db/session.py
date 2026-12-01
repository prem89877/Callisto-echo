"""Session factory."""

from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker


def create_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Sessions never auto-commit; callers commit explicitly."""
    return async_sessionmaker(engine, expire_on_commit=False)
