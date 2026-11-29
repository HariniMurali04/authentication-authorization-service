import pytest
from typing import AsyncGenerator
import redis.asyncio as aioredis
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.config import get_settings
from app.db import get_db_session, get_redis
from app.main import app

settings = get_settings()

# Create test engine using NullPool so connections are not retained across test event loops
test_engine = create_async_engine(
    settings.DATABASE_URL,
    poolclass=NullPool,
    echo=False,
)

db_test_session_factory = async_sessionmaker(
    bind=test_engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False,
)


@pytest.fixture(autouse=True)
async def override_dependencies():
    """Overrides get_db_session and get_redis in FastAPI app per-test event loop."""
    async def _test_get_db_session() -> AsyncGenerator[AsyncSession, None]:
        async with db_test_session_factory() as session:
            try:
                yield session
            finally:
                await session.close()

    test_redis = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
    # Clear test Redis keys before each test to guarantee complete test isolation
    await test_redis.flushdb()

    async def _test_get_redis() -> AsyncGenerator[aioredis.Redis, None]:
        yield test_redis

    app.dependency_overrides[get_db_session] = _test_get_db_session
    app.dependency_overrides[get_redis] = _test_get_redis

    yield

    app.dependency_overrides.pop(get_db_session, None)
    app.dependency_overrides.pop(get_redis, None)
    await test_redis.aclose()
