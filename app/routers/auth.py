import logging
from typing import List
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db_session
from app.models import AuditEvent, Role, User
from app.schemas import LoginSuccessResponse, UserLoginRequest, UserRegisterRequest, UserResponse
from app.security import (
    create_access_token,
    hash_password,
    verify_dummy_password,
    verify_password,
)

logger = logging.getLogger("auth_service")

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
async def register_user(
    payload: UserRegisterRequest,
    request: Request,
    db: AsyncSession = Depends(get_db_session),
):
    """
    Registers a new user account with Argon2id password hashing and default role assignment.
    Validates email format, password complexity, and prevents duplicate registrations.
    """
    # 1. Check if user already exists
    existing_user_query = await db.execute(select(User).where(User.email == payload.email))
    if existing_user_query.scalar_one_or_none():
        logger.warning("Registration conflict: email already exists (email=%s)", payload.email)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user with this email is already registered.",
        )

    # 2. Hash password using Argon2id (never log plain password)
    hashed_pwd = hash_password(payload.password)

    # 3. Fetch or create default "user" role
    default_role = await get_or_create_default_role(db, role_name="user")

    # 4. Instantiate User record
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

    # 5. Record immutable audit event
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

    # Build response with role names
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
async def login_user(
    payload: UserLoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db_session),
):
    """
    Authenticates user credentials.
    Mitigates user enumeration and timing attacks by using identical generic error
    responses and constant-time dummy verification when user is not found.
    """
    client_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent", "")

    # 1. Lookup user by normalized email
    query = await db.execute(select(User).where(User.email == payload.email))
    user = query.scalar_one_or_none()

    # Generic credential error
    generic_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid email or password",
        headers={"WWW-Authenticate": "Bearer"},
    )

    # 2. Timing attack mitigation: if user does not exist, run dummy verification
    if not user:
        verify_dummy_password()
        # Audit failure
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

    # 3. Check account activation status
    if not user.is_active:
        logger.warning("Login rejected for deactivated account (user_id=%s)", user.id)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is deactivated. Please contact support.",
        )

    # 4. Verify password with Argon2id
    is_password_valid = verify_password(user.hashed_password, payload.password)
    if not is_password_valid:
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

    # 5. Record successful login audit
    audit = AuditEvent(
        user_id=user.id,
        action="AUTH_LOGIN_SUCCESS",
        ip_address=client_ip,
        user_agent=user_agent,
        status="SUCCESS",
        details={"email": user.email},
    )
    db.add(audit)
    await db.commit()

    logger.info("User authenticated successfully (user_id=%s)", user.id)
    roles = [r.name for r in user.roles]
    token = create_access_token(user_id=user.id, roles=roles)

    return LoginSuccessResponse(
        message="Login successful",
        user_id=user.id,
        email=user.email,
        access_token=token,
        expires_in=900,
    )
