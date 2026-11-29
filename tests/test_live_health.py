import pytest
from httpx import ASGITransport, AsyncClient

from app.config import get_settings
from app.main import app


@pytest.mark.asyncio
async def test_live_health_check(monkeypatch):
    """Verify live health check endpoint against running PostgreSQL and Redis containers."""
    settings = get_settings()

    # 1. Verify health check accurately reflects the currently configured environment
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/health")

    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "healthy"
    assert data["database"] == "healthy"
    assert data["redis"] == "healthy"
    assert data["environment"] == settings.ENVIRONMENT

    # 2. Explicitly configure and verify the expected environment via monkeypatch
    monkeypatch.setattr(settings, "ENVIRONMENT", "test")
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response_test = await client.get("/health")

    assert response_test.status_code == 200
    data_test = response_test.json()
    assert data_test["status"] == "healthy"
    assert data_test["database"] == "healthy"
    assert data_test["redis"] == "healthy"
    assert data_test["environment"] == "test"

