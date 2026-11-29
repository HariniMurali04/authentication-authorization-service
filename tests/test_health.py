import pytest
from httpx import ASGITransport, AsyncClient
from unittest.mock import AsyncMock, MagicMock

from app.main import app
from app.db import get_db_session, get_redis


@pytest.mark.asyncio
async def test_health_check_healthy():
    """Test /health endpoint when DB and Redis are both healthy."""
    # Mock DB session
    mock_db = AsyncMock()
    mock_result = MagicMock()
    mock_result.scalar.return_value = 1
    mock_db.execute.return_value = mock_result

    # Mock Redis client
    mock_redis = AsyncMock()
    mock_redis.ping.return_value = True

    app.dependency_overrides[get_db_session] = lambda: mock_db
    app.dependency_overrides[get_redis] = lambda: mock_redis

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/health")

    app.dependency_overrides.pop(get_db_session, None)
    app.dependency_overrides.pop(get_redis, None)

    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["database"] == "healthy"
    assert data["redis"] == "healthy"


@pytest.mark.asyncio
async def test_health_check_degraded_when_db_down():
    """Test /health returns 503 degraded when database connection fails."""
    mock_db = AsyncMock()
    mock_db.execute.side_effect = Exception("Connection refused")

    mock_redis = AsyncMock()
    mock_redis.ping.return_value = True

    app.dependency_overrides[get_db_session] = lambda: mock_db
    app.dependency_overrides[get_redis] = lambda: mock_redis

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/health")

    app.dependency_overrides.pop(get_db_session, None)
    app.dependency_overrides.pop(get_redis, None)

    assert response.status_code == 503
    data = response.json()
    assert data["status"] == "degraded"
    assert "unhealthy" in data["database"]
    assert data["redis"] == "healthy"
