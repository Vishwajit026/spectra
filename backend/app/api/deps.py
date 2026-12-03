from collections.abc import AsyncGenerator
from dataclasses import dataclass
from datetime import datetime

from fastapi import Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db_session
from app.core.security import get_api_key


@dataclass(frozen=True)
class Pagination:
    """Pagination parameters."""

    limit: int
    offset: int


@dataclass(frozen=True)
class TimeRange:
    """Optional UTC time window filter."""

    ts_from: datetime | None
    ts_to: datetime | None


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """Yield an async database session."""
    async for session in get_db_session():
        yield session


async def get_current_user(api_key: str = Depends(get_api_key)) -> str:
    """Return authenticated principal from validated API key."""
    return api_key


def get_pagination(
    limit: int = Query(50, ge=1, le=1000),
    offset: int = Query(0, ge=0),
) -> Pagination:
    """Parse pagination query parameters."""
    return Pagination(limit=limit, offset=offset)


def get_time_range(
    ts_from: datetime | None = Query(None),
    ts_to: datetime | None = Query(None),
) -> TimeRange:
    """Parse optional time range query parameters."""
    return TimeRange(ts_from=ts_from, ts_to=ts_to)
