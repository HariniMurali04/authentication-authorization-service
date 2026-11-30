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
    Multi-tier brute-force and credential stuffing defense:
    1. Composite (Client IP + Account) Throttle: Blocks attacker on a specific IP from locking out
       a legitimate user on another IP (prevents Denial of Service via account locking).
    2. Global IP Throttle: Blocks an IP that attempts multiple failed logins across different accounts
       (prevents credential stuffing / password spraying).
    3. Distributed Account Defense: Detects coordinated botnet attacks across multiple IPs.
    4. General IP Traffic Limit: Protects against request flooding.
    """
    normalized = normalize_email(email)

    # 1. Composite (Client IP + Account) Throttle
    pair_key = f"failed_login:pair:{ip_address}:{normalized}"
    pair_fails = await redis.get(pair_key)
    if pair_fails and int(pair_fails) >= settings.MAX_FAILED_LOGIN_ATTEMPTS:
        ttl = await redis.ttl(pair_key)
        ttl = max(1, ttl)
        logger.warning(
            "Login blocked: Pair '%s:%s' locked out (%s failures, ttl=%ss)",
            ip_address,
            normalized,
            pair_fails,
            ttl,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed login attempts. Access temporarily locked. Please try again in {ttl} seconds.",
            headers={"Retry-After": str(ttl)},
        )

    # 2. Global IP Credential Stuffing Throttle
    ip_key = f"failed_login:ip:{ip_address}"
    ip_fails = await redis.get(ip_key)
    if ip_fails and int(ip_fails) >= settings.IP_FAILED_LOGIN_THRESHOLD:
        ttl = await redis.ttl(ip_key)
        ttl = max(1, ttl)
        logger.warning(
            "Login blocked: IP '%s' locked out for spraying (%s failures, ttl=%ss)",
            ip_address,
            ip_fails,
            ttl,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed login attempts from this network. Access temporarily locked. Please try again in {ttl} seconds.",
            headers={"Retry-After": str(ttl)},
        )

    # 3. Distributed Account Cooldown Defense
    dist_key = f"failed_login:dist:{normalized}"
    dist_fails = await redis.get(dist_key)
    if dist_fails and int(dist_fails) >= settings.ACCOUNT_DISTRIBUTED_FAILURE_THRESHOLD:
        ttl = await redis.ttl(dist_key)
        ttl = max(1, ttl)
        logger.warning(
            "Login throttled: Account '%s' under distributed attack (%s failures, ttl=%ss)",
            normalized,
            dist_fails,
            ttl,
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"High volume of failed attempts detected. Access temporarily locked for safety. Please try again in {ttl} seconds.",
            headers={"Retry-After": str(ttl)},
        )

    # 4. General IP rate limit (flood protection)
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
    Increments failed login attempt counters across tiers:
    1. Composite (Client IP + Account) counter with LOCKOUT_DURATION_SECONDS TTL.
    2. Global IP failure counter with IP_LOCKOUT_DURATION_SECONDS TTL.
    3. Distributed account counter with ACCOUNT_COOLDOWN_SECONDS TTL.
    """
    normalized = normalize_email(email)

    # 1. Composite (IP + Account) counter
    pair_key = f"failed_login:pair:{ip_address}:{normalized}"
    pair_count = await redis.incr(pair_key)
    if pair_count == 1 or await redis.ttl(pair_key) == -1:
        await redis.expire(pair_key, settings.LOCKOUT_DURATION_SECONDS)

    # 2. Global IP counter
    ip_key = f"failed_login:ip:{ip_address}"
    ip_count = await redis.incr(ip_key)
    if ip_count == 1 or await redis.ttl(ip_key) == -1:
        await redis.expire(ip_key, settings.IP_LOCKOUT_DURATION_SECONDS)

    # 3. Distributed account counter
    dist_key = f"failed_login:dist:{normalized}"
    dist_count = await redis.incr(dist_key)
    if dist_count == 1 or await redis.ttl(dist_key) == -1:
        await redis.expire(dist_key, settings.ACCOUNT_COOLDOWN_SECONDS)

    logger.warning(
        "Failed login recorded: pair='%s:%s' (count=%s), ip='%s' (count=%s), dist_account='%s' (count=%s)",
        ip_address,
        normalized,
        pair_count,
        ip_address,
        ip_count,
        normalized,
        dist_count,
    )


async def reset_failed_login_counters(
    redis: aioredis.Redis,
    email: str,
    ip_address: str,
) -> None:
    """
    Resets composite (IP + Account) and distributed account counters upon successful authentication.
    """
    normalized = normalize_email(email)
    pair_key = f"failed_login:pair:{ip_address}:{normalized}"
    dist_key = f"failed_login:dist:{normalized}"
    ip_key = f"failed_login:ip:{ip_address}"

    await redis.delete(pair_key)
    await redis.delete(dist_key)
    await redis.delete(ip_key)
    logger.info("Failed login counters reset for pair: %s:%s", ip_address, normalized)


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
