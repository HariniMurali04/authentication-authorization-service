import logging
import uuid
from typing import AsyncGenerator, Callable, List, Optional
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

# HTTPBearer with auto_error=False so we can explicitly enforce RFC 401 for unauthenticated requests
http_bearer_scheme = HTTPBearer(
    auto_error=False,
    description="Bearer token authentication via RS256 JWT",
)


async def get_current_user_claims(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(http_bearer_scheme),
    redis: aioredis.Redis = Depends(get_redis),
) -> UserClaims:
    """
    Validates Authorization header:
    - Returns 401 if header is missing or malformed
    - Cryptographically verifies RS256 signature and expiration
    - Checks Redis token revocation blacklist (JTI)
    """
    if not credentials or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required. Missing Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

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


def require_role(required_role: str) -> Callable:
    """
    Role-Based Access Control (RBAC) dependency factory.
    Verifies that the caller is authenticated (401 if not),
    and possesses the required role from live database state (403 if unauthorized).
    Checking live database state guarantees immediate reflection of role updates/revocations.
    """
    async def role_checker(
        user: User = Depends(get_current_user),
    ) -> User:
        user_roles = [r.name for r in user.roles]
        if required_role not in user_roles:
            logger.warning(
                "Access denied: user_id=%s has roles %s, requires '%s'",
                user.id,
                user_roles,
                required_role,
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Forbidden: '{required_role}' role required",
            )
        return user

    return role_checker


__all__ = [
    "get_settings",
    "get_db_session",
    "get_redis",
    "get_current_user_claims",
    "get_current_user",
    "require_role",
    "http_bearer_scheme",
    "Settings",
    "AsyncSession",
    "aioredis",
]
