import logging
import uuid
from typing import AsyncGenerator
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import redis.asyncio as aioredis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings, get_settings
from app.db import get_db_session, get_redis
from app.models import User
from app.schemas import UserClaims
from app.security import verify_access_token

logger = logging.getLogger("auth_service")

# Bearer token extractor enforcing RFC 6750 header format: Authorization: Bearer <token>
http_bearer_scheme = HTTPBearer(
    auto_error=True,
    description="Bearer token authentication via RS256 JWT",
)


async def get_current_user_claims(
    credentials: HTTPAuthorizationCredentials = Depends(http_bearer_scheme),
    redis: aioredis.Redis = Depends(get_redis),
) -> UserClaims:
    """
    Validates the Authorization Bearer header:
    1. Cryptographically verifies RS256 signature and expiration
    2. Validates presence of claims: sub, exp, iat, jti, roles
    3. Queries Redis to verify the token has not been revoked (JTI blacklist check)
    """
    token = credentials.credentials
    claims_dict = verify_access_token(token)

    # Redis token blacklist lookup (immediate revocation check)
    jti = claims_dict.get("jti")
    try:
        is_blacklisted = await redis.exists(f"blacklist:{jti}")
        if is_blacklisted:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Token has been revoked",
                headers={"WWW-Authenticate": "Bearer"},
            )
    except HTTPException:
        raise
    except Exception as exc:
        logger.warning("Redis blacklist lookup encountered an error: %s", exc)

    return UserClaims(**claims_dict)


async def get_current_user(
    claims: UserClaims = Depends(get_current_user_claims),
    db: AsyncSession = Depends(get_db_session),
) -> User:
    """
    Resolves the authenticated user from the database using the verified JWT 'sub' claim.
    Ensures the user account is active and loads current roles.
    """
    try:
        user_uuid = uuid.UUID(claims.sub)
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid user ID in token subject",
            headers={"WWW-Authenticate": "Bearer"},
        )

    result = await db.execute(select(User).where(User.id == user_uuid))
    user = result.scalar_one_or_none()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account no longer exists",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is deactivated",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return user


__all__ = [
    "get_settings",
    "get_db_session",
    "get_redis",
    "get_current_user_claims",
    "get_current_user",
    "http_bearer_scheme",
    "Settings",
    "AsyncSession",
    "aioredis",
]
