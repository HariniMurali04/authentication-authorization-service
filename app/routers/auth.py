import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Request, status
import redis.asyncio as aioredis
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import get_settings
from app.db import get_db_session, get_redis
from app.deps import get_current_user_claims
from app.models import AuditEvent, RefreshToken, Role, User
from app.rate_limiter import (
    check_login_rate_limit,
    check_register_rate_limit,
    get_client_ip,
    record_failed_login,
    reset_failed_login_counters,
)
from app.schemas import (
    LoginSuccessResponse,
    LogoutRequest,
    LogoutResponse,
    RefreshTokenRequest,
    TokenRefreshResponse,
    UserClaims,
    UserLoginRequest,
    UserRegisterRequest,
    UserResponse,
)
from app.security import (
    create_access_token,
    generate_secure_token,
    hash_password,
    hash_token,
    verify_dummy_password,
    verify_password,
)

logger = logging.getLogger("auth_service")
settings = get_settings()

router = APIRouter(tags=["Authentication"])


async def get_or_create_default_role(session: AsyncSession, role_name: str = "user") -> Role:
    """Retrieves or initializes the default role in the roles table."""
    result = await session.execute(select(Role).where(Role.name == role_name))
    role = result.scalar_one_or_none()
    if not role:
        role = Role(name=role_name, description=f"Default {role_name} role")
        session.add(role)
        await session.flush()
    return role


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account",
)
@router.post(
    "/api/v1/auth/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account (API v1)",
)
async def register_user(
    payload: UserRegisterRequest,
    request: Request,
    db: AsyncSession = Depends(get_db_session),
    redis: aioredis.Redis = Depends(get_redis),
):
    """
    Registers a new user account with Argon2id password hashing and default role assignment.
    Validates email format, password complexity, rate limits, and prevents duplicate registrations.
    """
    client_ip = get_client_ip(request)
    user_agent = request.headers.get("user-agent", "")

    # General rate limit for registration requests
    await check_register_rate_limit(redis, client_ip)

    existing_user_query = await db.execute(select(User).where(User.email == payload.email))
    if existing_user_query.scalar_one_or_none():
        logger.warning("Registration conflict: email already exists (email=%s)", payload.email)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this email is already registered.",
        )

    hashed_pwd = hash_password(payload.password)
    default_role = await get_or_create_default_role(db, role_name="user")

    new_user = User(
        email=payload.email,
        hashed_password=hashed_pwd,
        full_name=payload.full_name,
        is_active=True,
        is_verified=False,
    )
    new_user.roles.append(default_role)
    db.add(new_user)
    await db.flush()

    client_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent", "")
    audit = AuditEvent(
        user_id=new_user.id,
        action="AUTH_REGISTER_SUCCESS",
        ip_address=client_ip,
        user_agent=user_agent,
        status="SUCCESS",
        details={"email": new_user.email},
    )
    db.add(audit)

    await db.commit()
    await db.refresh(new_user)

    logger.info("User registered successfully (user_id=%s, email=%s)", new_user.id, new_user.email)

    return UserResponse(
        id=new_user.id,
        email=new_user.email,
        full_name=new_user.full_name,
        is_active=new_user.is_active,
        is_verified=new_user.is_verified,
        roles=[r.name for r in new_user.roles],
        created_at=new_user.created_at,
    )


@router.post(
    "/login",
    response_model=LoginSuccessResponse,
    status_code=status.HTTP_200_OK,
    summary="Authenticate user credentials",
)
@router.post(
    "/api/v1/auth/login",
    response_model=LoginSuccessResponse,
    status_code=status.HTTP_200_OK,
    summary="Authenticate user credentials (API v1)",
)
async def login_user(
    payload: UserLoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db_session),
    redis: aioredis.Redis = Depends(get_redis),
):
    """
    Authenticates user credentials and issues an RS256 access token and a 7-day refresh token.
    Enforces Redis-backed brute-force lockout (per-account and per-IP) and general rate limits.
    """
    client_ip = get_client_ip(request)
    user_agent = request.headers.get("user-agent", "")

    # 1. Enforce brute force protection and account lockout
    await check_login_rate_limit(redis, payload.email, client_ip)

    query = await db.execute(select(User).where(User.email == payload.email))
    user = query.scalar_one_or_none()

    generic_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid email or password",
        headers={"WWW-Authenticate": "Bearer"},
    )

    if not user:
        verify_dummy_password()
        await record_failed_login(redis, payload.email, client_ip)
        audit = AuditEvent(
            user_id=None,
            action="AUTH_LOGIN_FAILURE",
            ip_address=client_ip,
            user_agent=user_agent,
            status="FAILURE",
            details={"attempted_email": payload.email, "reason": "user_not_found"},
        )
        db.add(audit)
        await db.commit()
        logger.warning("Failed login attempt: non-existent email (email=%s)", payload.email)
        raise generic_error

    if not user.is_active:
        logger.warning("Login rejected for deactivated account (user_id=%s)", user.id)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is deactivated. Please contact support.",
        )

    is_password_valid = verify_password(user.hashed_password, payload.password)
    if not is_password_valid:
        await record_failed_login(redis, payload.email, client_ip)
        audit = AuditEvent(
            user_id=user.id,
            action="AUTH_LOGIN_FAILURE",
            ip_address=client_ip,
            user_agent=user_agent,
            status="FAILURE",
            details={"reason": "invalid_password"},
        )
        db.add(audit)
        await db.commit()
        logger.warning("Failed login attempt: invalid password (user_id=%s)", user.id)
        raise generic_error

    # Successful login: Reset failed login counters
    await reset_failed_login_counters(redis, payload.email, client_ip)

    # Mint RS256 access token
    roles = [r.name for r in user.roles]
    access_token = create_access_token(user_id=user.id, roles=roles)

    # Generate initial refresh token with a new family_id
    raw_refresh_token = generate_secure_token(32)
    refresh_hash = hash_token(raw_refresh_token)
    family_id = uuid.uuid4()
    now = datetime.now(timezone.utc)
    refresh_expires_at = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)

    db_refresh_token = RefreshToken(
        user_id=user.id,
        token_hash=refresh_hash,
        family_id=family_id,
        is_revoked=False,
        expires_at=refresh_expires_at,
    )
    db.add(db_refresh_token)

    # Record login audit event
    audit = AuditEvent(
        user_id=user.id,
        action="AUTH_LOGIN_SUCCESS",
        ip_address=client_ip,
        user_agent=user_agent,
        status="SUCCESS",
        details={"email": user.email, "family_id": str(family_id)},
    )
    db.add(audit)
    await db.commit()

    logger.info("User authenticated successfully (user_id=%s)", user.id)
    return LoginSuccessResponse(
        message="Login successful",
        user_id=user.id,
        email=user.email,
        access_token=access_token,
        refresh_token=raw_refresh_token,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


@router.post(
    "/refresh",
    response_model=TokenRefreshResponse,
    status_code=status.HTTP_200_OK,
    summary="Rotate refresh token and issue new access token",
)
@router.post(
    "/api/v1/auth/refresh",
    response_model=TokenRefreshResponse,
    status_code=status.HTTP_200_OK,
    summary="Rotate refresh token and issue new access token (API v1)",
)
async def refresh_tokens(
    payload: RefreshTokenRequest,
    request: Request,
    db: AsyncSession = Depends(get_db_session),
):
    """
    Refresh Token Rotation (RTR) with Family Reuse Detection:
    1. Looks up token by SHA-256 hash with row-locking (with_for_update).
    2. If token was already revoked, triggers a breach alert and invalidates the entire session family.
    3. If valid, marks old token revoked, creates a new refresh token under the same family, and signs a new access token.
    """
    client_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent", "")
    token_hash = hash_token(payload.refresh_token)

    # Row-level lock ensures atomic rotation and protects against race conditions
    query = (
        select(RefreshToken)
        .where(RefreshToken.token_hash == token_hash)
        .with_for_update()
    )
    result = await db.execute(query)
    token_record = result.scalar_one_or_none()

    if not token_record:
        logger.warning("Refresh attempt with non-existent token")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # --- REUSE DETECTION ---
    if token_record.is_revoked:
        # An already revoked token was submitted! Invalidate all tokens in this family.
        logger.critical(
            "SECURITY ALERT: Refresh token reuse detected! Revoking family_id=%s, user_id=%s",
            token_record.family_id,
            token_record.user_id,
        )
        await db.execute(
            update(RefreshToken)
            .where(RefreshToken.family_id == token_record.family_id)
            .values(is_revoked=True)
        )
        audit = AuditEvent(
            user_id=token_record.user_id,
            action="SECURITY_TOKEN_REUSE_DETECTED",
            ip_address=client_ip,
            user_agent=user_agent,
            status="FAILURE",
            details={
                "family_id": str(token_record.family_id),
                "reason": "previously_revoked_token_presented",
            },
        )
        db.add(audit)
        await db.commit()

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Compromised session detected. Please log in again.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Check expiration
    now = datetime.now(timezone.utc)
    if token_record.expires_at < now:
        token_record.is_revoked = True
        await db.commit()
        logger.info("Refresh attempt with expired token (user_id=%s)", token_record.user_id)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has expired",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Verify user is active
    user_query = await db.execute(select(User).where(User.id == token_record.user_id))
    user = user_query.scalar_one_or_none()
    if not user or not user.is_active:
        token_record.is_revoked = True
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User account is inactive or not found",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Mark current token as used
    token_record.is_revoked = True

    # Rotate: Issue new refresh token within the SAME session family
    new_raw_refresh = generate_secure_token(32)
    new_hash = hash_token(new_raw_refresh)
    new_expires_at = now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)

    new_db_token = RefreshToken(
        user_id=user.id,
        token_hash=new_hash,
        family_id=token_record.family_id,
        is_revoked=False,
        expires_at=new_expires_at,
    )
    db.add(new_db_token)

    # Mint new RS256 access token
    roles = [r.name for r in user.roles]
    new_access_token = create_access_token(user_id=user.id, roles=roles)

    audit = AuditEvent(
        user_id=user.id,
        action="AUTH_TOKEN_REFRESH_SUCCESS",
        ip_address=client_ip,
        user_agent=user_agent,
        status="SUCCESS",
        details={"family_id": str(token_record.family_id)},
    )
    db.add(audit)
    await db.commit()

    logger.info("Token rotated successfully for user_id=%s, family_id=%s", user.id, token_record.family_id)
    return TokenRefreshResponse(
        access_token=new_access_token,
        refresh_token=new_raw_refresh,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    )


@router.post(
    "/logout",
    response_model=LogoutResponse,
    status_code=status.HTTP_200_OK,
    summary="Revoke session and blacklist access token in Redis",
)
@router.post(
    "/api/v1/auth/logout",
    response_model=LogoutResponse,
    status_code=status.HTTP_200_OK,
    summary="Revoke session and blacklist access token in Redis (API v1)",
)
async def logout_user(
    request: Request,
    body: Optional[LogoutRequest] = None,
    claims: UserClaims = Depends(get_current_user_claims),
    db: AsyncSession = Depends(get_db_session),
    redis: aioredis.Redis = Depends(get_redis),
):
    """
    Immediate access-token revocation (logout):
    1. Registers the access token 'jti' in the Redis revocation blacklist with TTL matching remaining lifetime.
       Any subsequent request presenting this access token is rejected before original token expiration.
    2. If a refresh token is supplied, invalidates all refresh tokens in that session family.
    3. Records a security audit event.
    """
    client_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent", "")

    # Calculate remaining seconds for the access token
    now_ts = int(datetime.now(timezone.utc).timestamp())
    remaining_seconds = max(1, claims.exp - now_ts)

    # 1. Push JTI to Redis blacklist with TTL
    await redis.set(f"blacklist:{claims.jti}", "revoked", ex=remaining_seconds)
    logger.info("Access token JTI blacklisted in Redis (jti=%s, ttl=%ss)", claims.jti, remaining_seconds)

    # 2. Invalidate refresh token family if provided
    if body and body.refresh_token:
        rt_hash = hash_token(body.refresh_token)
        result = await db.execute(select(RefreshToken).where(RefreshToken.token_hash == rt_hash))
        token_record = result.scalar_one_or_none()
        if token_record:
            await db.execute(
                update(RefreshToken)
                .where(RefreshToken.family_id == token_record.family_id)
                .values(is_revoked=True)
            )
            logger.info("Revoked refresh token family_id=%s on logout", token_record.family_id)

    # 3. Record audit event
    user_uuid = None
    try:
        user_uuid = uuid.UUID(claims.sub)
    except ValueError:
        pass

    audit = AuditEvent(
        user_id=user_uuid,
        action="AUTH_LOGOUT_SUCCESS",
        ip_address=client_ip,
        user_agent=user_agent,
        status="SUCCESS",
        details={"jti": claims.jti},
    )
    db.add(audit)
    await db.commit()

    return LogoutResponse(message="Successfully logged out.")
