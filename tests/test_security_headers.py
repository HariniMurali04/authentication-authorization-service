import pytest
from httpx import ASGITransport, AsyncClient

from app.config import get_settings
from app.main import app

settings = get_settings()


@pytest.mark.asyncio
async def test_security_headers_default_http():
    """Verify that default HTTP requests receive OWASP defensive headers and NO HSTS."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/health")

    assert response.status_code == 200
    headers = response.headers

    # Modern X-XSS-Protection set to 0 (disables deprecated browser filter)
    assert headers.get("X-XSS-Protection") == "0"
    assert headers.get("X-Content-Type-Options") == "nosniff"
    assert headers.get("X-Frame-Options") == "DENY"
    assert headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"

    # Permissions Policy
    assert "accelerometer=()" in headers.get("Permissions-Policy", "")
    assert "camera=()" in headers.get("Permissions-Policy", "")

    # Strict CSP for API endpoints
    assert headers.get("Content-Security-Policy") == "default-src 'none'; frame-ancestors 'none'"

    # HSTS MUST NOT be present on plain HTTP to protect local development
    assert "Strict-Transport-Security" not in headers


@pytest.mark.asyncio
async def test_hsts_under_https_url():
    """Verify HSTS is applied when request is served over HTTPS."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="https://test") as client:
        response = await client.get("/health")

    assert response.status_code == 200
    hsts = response.headers.get("Strict-Transport-Security")
    assert hsts is not None
    assert "max-age=31536000" in hsts
    assert "includeSubDomains" in hsts


@pytest.mark.asyncio
async def test_hsts_under_x_forwarded_proto_https():
    """Verify HSTS is applied when behind an SSL-terminating reverse proxy sending X-Forwarded-Proto."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/health", headers={"X-Forwarded-Proto": "https"})

    assert response.status_code == 200
    hsts = response.headers.get("Strict-Transport-Security")
    assert hsts is not None
    assert "max-age=31536000" in hsts
    assert "includeSubDomains" in hsts


@pytest.mark.asyncio
async def test_hsts_enforced_by_setting(monkeypatch):
    """Verify HSTS is applied when ENFORCE_HTTPS is explicitly configured in settings."""
    monkeypatch.setattr(settings, "ENFORCE_HTTPS", True)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/health")

    assert response.status_code == 200
    hsts = response.headers.get("Strict-Transport-Security")
    assert hsts is not None
    assert "max-age=31536000" in hsts


@pytest.mark.asyncio
async def test_swagger_ui_works_with_custom_csp():
    """Verify Swagger UI (/docs) returns HTTP 200 and loads with compatible Content-Security-Policy."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/docs")

    assert response.status_code == 200
    csp = response.headers.get("Content-Security-Policy", "")
    assert "cdn.jsdelivr.net" in csp
    assert "fastapi.tiangolo.com" in csp
    assert "'unsafe-inline'" in csp
    assert "frame-ancestors 'none'" in csp
    # Confirms Swagger HTML page is delivered intact
    assert "SwaggerUIBundle" in response.text or "swagger-ui" in response.text


@pytest.mark.asyncio
async def test_redoc_works_with_custom_csp():
    """Verify ReDoc (/redoc) returns HTTP 200 and loads with compatible Content-Security-Policy."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/redoc")

    assert response.status_code == 200
    csp = response.headers.get("Content-Security-Policy", "")
    assert "cdn.jsdelivr.net" in csp
    assert "fonts.googleapis.com" in csp
    assert "fonts.gstatic.com" in csp
    assert "'unsafe-inline'" in csp
    # Confirms ReDoc HTML page is delivered intact
    assert "redoc" in response.text.lower()


@pytest.mark.asyncio
async def test_openapi_json_accessible():
    """Verify OpenAPI specification JSON endpoint is accessible."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/openapi.json")

    assert response.status_code == 200
    data = response.json()
    assert data.get("info", {}).get("title") == settings.APP_NAME
