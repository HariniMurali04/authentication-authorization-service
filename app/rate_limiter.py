import logging
from typing import Optional
from fastapi import HTTPException, Request, status
import redis.asyncio as aioredis

from app.config import get_settings

logger = logging.getLogger("auth_service")
settings = get_settings()


def normalize_email(email: str) -> str:
    """Consistently normalizes email addresses by stripping whitespace and lowercasing."""
    return email.strip().lower()


def get_client_ip(request: Request) -> str:
    """Extracts client IP address respecting X-Forwarded-For proxy headers when available."""
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "127.0.0.1"


async def check_login_rate_limit(
    redis: aioredis.Redis,
    email: str,
    ip_address: str,
) -> None:
    """
    Checks if login attempts for this normalized account or client IP exceed thresholds:
    - If failed attempts >= 5, raises HTTP 429 Too Many Requests with Retry-After header.
    - Also enforces general IP-level traffic rate limits to prevent flooding.
    """
    normalized = normalize_email(email)

    # 1. Account-level lockout check
    account_key = f"failed_login:account:{normalized}"
    acc_fails = await redis.get(account_key)
    if acc_fails and int(acc_fails) >= settings.MAX_FAILED_LOGIN_ATTEMPTS:
        ttl = await redis.ttl(account_key)
        ttl = max(1, ttl)
        logger.warning("Login blocked: Account '%s' locked out (%s failures, ttl=%ss)", normalized, acc_fails, ttl)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed login attempts for this account. Locked for {ttl} seconds.",
            headers={"Retry-After": str(ttl)},
        )

    # 2. IP-level lockout check
    ip_key = f"failed_login:ip:{ip_address}"
    ip_fails = await redis.get(ip_key)
    if ip_fails and int(ip_fails) >= settings.MAX_FAILED_LOGIN_ATTEMPTS:
        ttl = await redis.ttl(ip_key)
        ttl = max(1, ttl)
        logger.warning("Login blocked: IP '%s' locked out (%s failures, ttl=%ss)", ip_address, ip_fails, ttl)
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed login attempts from this IP address. Blocked for {ttl} seconds.",
            headers={"Retry-After": str(ttl)},
        )

    # 3. General IP rate limit (flood protection)
    flood_key = f"rate_limit:login:ip:{ip_address}"
    req_count = await redis.incr(flood_key)
    if req_count == 1:
        await redis.expire(flood_key, 60)
    if req_count > settings.RATE_LIMIT_LOGIN_PER_MINUTE:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded for login requests. Please slow down.",
            headers={"Retry-After": "60"},
        )


async def record_failed_login(
    redis: aioredis.Redis,
    email: str,
    ip_address: str,
) -> None:
    """
    Increments failed login attempt counters for both normalized account and IP.
    Applies the lockout TTL upon first failure.
    """
    normalized = normalize_email(email)

    # Increment account failures
    account_key = f"failed_login:account:{normalized}"
    acc_count = await redis.incr(account_key)
    if acc_count == 1 or await redis.ttl(account_key) == -1:
        await redis.expire(account_key, settings.LOCKOUT_DURATION_SECONDS)

    # Increment IP failures
    ip_key = f"failed_login:ip:{ip_address}"
    ip_count = await redis.incr(ip_key)
    if ip_count == 1 or await redis.ttl(ip_key) == -1:
        await redis.expire(ip_key, settings.LOCKOUT_DURATION_SECONDS)

    logger.warning(
        "Failed login recorded: account='%s' (count=%s), ip='%s' (count=%s)",
        normalized,
        acc_count,
        ip_address,
        ip_count,
    )


async def reset_failed_login_counters(
    redis: aioredis.Redis,
    email: str,
    ip_address: str,
) -> None:
    """
    Resets account-level and IP-level failed login counters upon successful authentication.
    """
    normalized = normalize_email(email)
    await redis.delete(f"failed_login:account:{normalized}")
    await redis.delete(f"failed_login:ip:{ip_address}")
    logger.info("Failed login counters reset for account: %s, ip: %s", normalized, ip_address)


async def check_register_rate_limit(
    redis: aioredis.Redis,
    ip_address: str,
) -> None:
    """
    Enforces rate limits on account registration per IP to prevent spam and registration flooding.
    """
    flood_key = f"rate_limit:register:ip:{ip_address}"
    req_count = await redis.incr(flood_key)
    if req_count == 1:
        await redis.expire(flood_key, 60)
    if req_count > settings.RATE_LIMIT_REGISTER_PER_MINUTE:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many registration attempts from this IP address. Please wait.",
            headers={"Retry-After": "60"},
        )
