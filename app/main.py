from contextlib import asynccontextmanager
from fastapi import FastAPI, Depends, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
import redis.asyncio as aioredis
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.db import engine, get_db_session, get_redis, redis_client
from app.routers.admin import router as admin_router
from app.routers.api_keys import router as api_keys_router
from app.routers.auth import router as auth_router
from app.routers.users import router as users_router
from app.schemas import HealthCheckResponse

settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifecycle events for FastAPI: startup and shutdown cleanup."""
    # Startup
    yield
    # Shutdown
    await engine.dispose()
    await redis_client.aclose()


app = FastAPI(
    title=settings.APP_NAME,
    description="Production-grade Authentication and Authorization Microservice",
    version="1.0.0",
    docs_url="/docs",
    redoc_url="/redoc",
    lifespan=lifespan,
)

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# Security Headers Middleware
@app.middleware("http")
async def add_security_headers(request, call_next):
    """
    Enforces defensive HTTP security response headers following modern OWASP recommendations:
    - X-Content-Type-Options: nosniff (prevent MIME-sniffing)
    - X-Frame-Options: DENY (clickjacking mitigation)
    - X-XSS-Protection: 0 (disable legacy, vulnerability-prone auditor in favor of CSP)
    - Referrer-Policy: strict-origin-when-cross-origin
    - Permissions-Policy: restricts browser APIs
    - Content-Security-Policy: strict 'none' for API endpoints; tailored policy for docs
    - Strict-Transport-Security: dynamically applied when HTTPS is active or enforced
    """
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "0"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = (
        "accelerometer=(), camera=(), geolocation=(), gyroscope=(), "
        "magnetometer=(), microphone=(), payment=(), usb=()"
    )

    # Content-Security-Policy: allow Swagger UI and ReDoc on docs endpoints,
    # and lock down API routes with default-src 'none'.
    path = request.url.path
    if path.startswith(("/docs", "/redoc", "/openapi.json")):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data: https://fastapi.tiangolo.com; "
            "frame-ancestors 'none'"
        )
    else:
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"

    # HSTS (Strict-Transport-Security): Only added when HTTPS is verified or explicitly enforced.
    # Never blindly added over plain HTTP to preserve smooth local development.
    is_https = (
        request.url.scheme == "https"
        or request.headers.get("x-forwarded-proto", "").lower() == "https"
        or settings.ENFORCE_HTTPS
    )
    if is_https:
        hsts_parts = [f"max-age={settings.HSTS_MAX_AGE}"]
        if settings.HSTS_INCLUDE_SUBDOMAINS:
            hsts_parts.append("includeSubDomains")
        if settings.HSTS_PRELOAD:
            hsts_parts.append("preload")
        response.headers["Strict-Transport-Security"] = "; ".join(hsts_parts)

    return response

# Mount authentication, user profile, admin, and API key routers
app.include_router(auth_router, prefix="/api/v1/auth")
app.include_router(auth_router)
app.include_router(users_router)
app.include_router(admin_router)
app.include_router(api_keys_router)


@app.get(
    "/health",
    response_model=HealthCheckResponse,
    status_code=status.HTTP_200_OK,
    tags=["System"],
    summary="Service Health Check",
)
@app.get(
    "/api/v1/health",
    response_model=HealthCheckResponse,
    status_code=status.HTTP_200_OK,
    tags=["System"],
    summary="API v1 Service Health Check",
)
async def health_check(
    db: AsyncSession = Depends(get_db_session),
    redis: aioredis.Redis = Depends(get_redis),
):
    """Health check endpoint to probe database and Redis connectivity."""
    db_status = "unhealthy"
    redis_status = "unhealthy"

    # Check PostgreSQL
    try:
        result = await db.execute(text("SELECT 1"))
        if result.scalar() == 1:
            db_status = "healthy"
    except Exception as e:
        db_status = f"unhealthy ({str(e)})"

    # Check Redis
    try:
        ping_res = await redis.ping()
        if ping_res:
            redis_status = "healthy"
    except Exception as e:
        redis_status = f"unhealthy ({str(e)})"

    is_healthy = (db_status == "healthy") and (redis_status == "healthy")
    response_payload = HealthCheckResponse(
        status="healthy" if is_healthy else "degraded",
        database=db_status,
        redis=redis_status,
        environment=settings.ENVIRONMENT,
    )

    if not is_healthy:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=response_payload.model_dump(),
        )

    return response_payload
