import pytest
from typing import AsyncGenerator
from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from app.config import get_settings
from app.db import get_db_session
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
async def override_db_dependency():
    """Overrides get_db_session in FastAPI app with a NullPool test session."""
    async def _test_get_db_session() -> AsyncGenerator[AsyncSession, None]:
        async with db_test_session_factory() as session:
            try:
                yield session
            finally:
                await session.close()

    app.dependency_overrides[get_db_session] = _test_get_db_session
    yield
    app.dependency_overrides.pop(get_db_session, None)
