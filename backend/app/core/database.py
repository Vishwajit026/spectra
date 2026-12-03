from collections.abc import AsyncGenerator

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import get_settings
from app.db.models.base import Base

settings = get_settings()

engine: AsyncEngine = create_async_engine(
    settings.database_url,
    echo=False,
    pool_pre_ping=True,
    pool_size=20,
    max_overflow=10,
)

async_session_factory: async_sessionmaker[AsyncSession] = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
)


async def init_db() -> None:
    """Enable TimescaleDB, create tables, and convert hypertables."""
    # Import models so Base.metadata is populated
    from app.db.models import alert, asset, flow, model_metric, rule  # noqa: F401

    async with engine.begin() as conn:
        await conn.execute(text("CREATE EXTENSION IF NOT EXISTS timescaledb CASCADE;"))
        await conn.run_sync(Base.metadata.create_all)
        await conn.execute(
            text(
                "SELECT create_hypertable('flows', 'ts', "
                "chunk_time_interval => INTERVAL '1 day', if_not_exists => TRUE);"
            )
        )
        await conn.execute(
            text(
                "SELECT create_hypertable('alerts', 'ts', "
                "chunk_time_interval => INTERVAL '1 day', if_not_exists => TRUE);"
            )
        )
        await conn.execute(
            text(
                "SELECT create_hypertable('model_metrics', 'ts', "
                "chunk_time_interval => INTERVAL '1 day', if_not_exists => TRUE);"
            )
        )


async def close_db() -> None:
    """Dispose the async SQLAlchemy engine."""
    await engine.dispose()


async def get_db_session() -> AsyncGenerator[AsyncSession, None]:
    """Yield an asynchronous SQLAlchemy session."""
    async with async_session_factory() as session:
        yield session
