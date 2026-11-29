import logging
import uuid
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db_session
from app.deps import require_role
from app.models import AuditEvent, RefreshToken, Role, User
from app.schemas import (
    AccountStatusResponse,
    AuditEventListResponse,
    AuditEventResponse,
    RoleAssignRequest,
    UserListResponse,
    UserResponse,
)

logger = logging.getLogger("auth_service")

router = APIRouter(tags=["Admin Management"])


async def get_or_create_role(session: AsyncSession, role_name: str) -> Role:
    """Retrieves an existing role or creates it dynamically if missing."""
    result = await session.execute(select(Role).where(Role.name == role_name))
    role = result.scalar_one_or_none()
    if not role:
        role = Role(name=role_name, description=f"System {role_name} role")
        session.add(role)
        await session.flush()
    return role


@router.get(
    "/admin/users",
    response_model=UserListResponse,
    status_code=status.HTTP_200_OK,
    summary="List all registered users (Admin Only)",
)
@router.get(
    "/api/v1/admin/users",
    response_model=UserListResponse,
    status_code=status.HTTP_200_OK,
    summary="List all registered users (API v1, Admin Only)",
)
async def list_users(
    page: int = Query(1, ge=1, description="Page number"),
    limit: int = Query(20, ge=1, le=100, description="Items per page"),
    admin_user: User = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db_session),
):
    """
    Administrative endpoint to retrieve paginated list of users.
    Restricted to authenticated callers with the 'admin' role.
    """
    offset = (page - 1) * limit

    # Count total users
    total_count_query = await db.execute(select(func.count(User.id)))
    total = total_count_query.scalar_one()

    # Query users page
    query = (
        select(User)
        .order_by(User.created_at.desc())
        .offset(offset)
        .limit(limit)
    )
    result = await db.execute(query)
    users = result.scalars().all()

    items = [
        UserResponse(
            id=u.id,
            email=u.email,
            full_name=u.full_name,
            is_active=u.is_active,
            is_verified=u.is_verified,
            roles=[r.name for r in u.roles],
            created_at=u.created_at,
        )
        for u in users
    ]

    return UserListResponse(
        items=items,
        total=total,
        page=page,
        limit=limit,
    )


@router.post(
    "/admin/users/{user_id}/roles",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    summary="Assign a role to a user (Admin Only)",
)
@router.post(
    "/api/v1/admin/users/{user_id}/roles",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    summary="Assign a role to a user (API v1, Admin Only)",
)
async def assign_role_to_user(
    user_id: uuid.UUID,
    payload: RoleAssignRequest,
    request: Request,
    admin_user: User = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db_session),
):
    """
    Assigns a role ('user', 'admin', 'service') to a target user.
    Enforces live DB update so subsequent authorization checks reflect the role immediately.
    """
    client_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent", "")

    # 1. Fetch target user
    result = await db.execute(select(User).where(User.id == user_id))
    target_user = result.scalar_one_or_none()
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with id '{user_id}' not found",
        )

    # 2. Fetch or create role
    role = await get_or_create_role(db, payload.role_name)

    # 3. Add role if not already assigned
    existing_role_names = [r.name for r in target_user.roles]
    if role.name not in existing_role_names:
        target_user.roles.append(role)
        audit = AuditEvent(
            user_id=admin_user.id,
            action="ROLE_ASSIGNED",
            ip_address=client_ip,
            user_agent=user_agent,
            status="SUCCESS",
            details={
                "target_user_id": str(target_user.id),
                "role_assigned": role.name,
            },
        )
        db.add(audit)
        await db.commit()
        await db.refresh(target_user)
        logger.info("Admin %s assigned role '%s' to user %s", admin_user.id, role.name, target_user.id)

    return UserResponse(
        id=target_user.id,
        email=target_user.email,
        full_name=target_user.full_name,
        is_active=target_user.is_active,
        is_verified=target_user.is_verified,
        roles=[r.name for r in target_user.roles],
        created_at=target_user.created_at,
    )


@router.delete(
    "/admin/users/{user_id}/roles/{role_name}",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    summary="Remove a role from a user (Admin Only)",
)
@router.delete(
    "/api/v1/admin/users/{user_id}/roles/{role_name}",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    summary="Remove a role from a user (API v1, Admin Only)",
)
async def remove_role_from_user(
    user_id: uuid.UUID,
    role_name: str,
    request: Request,
    admin_user: User = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db_session),
):
    """
    Removes an assigned role from a user.
    """
    client_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent", "")
    normalized_role = role_name.strip().lower()

    result = await db.execute(select(User).where(User.id == user_id))
    target_user = result.scalar_one_or_none()
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with id '{user_id}' not found",
        )

    # Prevent admin from removing their own admin role
    if target_user.id == admin_user.id and normalized_role == "admin":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot remove admin role from your own account.",
        )

    # Find role in target_user's roles
    role_to_remove = next((r for r in target_user.roles if r.name == normalized_role), None)
    if role_to_remove:
        target_user.roles.remove(role_to_remove)
        audit = AuditEvent(
            user_id=admin_user.id,
            action="ROLE_REMOVED",
            ip_address=client_ip,
            user_agent=user_agent,
            status="SUCCESS",
            details={
                "target_user_id": str(target_user.id),
                "role_removed": normalized_role,
            },
        )
        db.add(audit)
        await db.commit()
        await db.refresh(target_user)
        logger.info("Admin %s removed role '%s' from user %s", admin_user.id, normalized_role, target_user.id)

    return UserResponse(
        id=target_user.id,
        email=target_user.email,
        full_name=target_user.full_name,
        is_active=target_user.is_active,
        is_verified=target_user.is_verified,
        roles=[r.name for r in target_user.roles],
        created_at=target_user.created_at,
    )


@router.patch(
    "/admin/users/{user_id}/disable",
    response_model=AccountStatusResponse,
    status_code=status.HTTP_200_OK,
    summary="Disable a user account (Admin Only)",
)
@router.patch(
    "/api/v1/admin/users/{user_id}/disable",
    response_model=AccountStatusResponse,
    status_code=status.HTTP_200_OK,
    summary="Disable a user account (API v1, Admin Only)",
)
async def disable_user_account(
    user_id: uuid.UUID,
    request: Request,
    admin_user: User = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db_session),
):
    """
    Disables a user account and immediately revokes all of their active refresh tokens.
    """
    client_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent", "")

    result = await db.execute(select(User).where(User.id == user_id))
    target_user = result.scalar_one_or_none()
    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User with id '{user_id}' not found",
        )

    if target_user.id == admin_user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot disable your own administrative account.",
        )

    # Disable user
    target_user.is_active = False

    # Revoke all refresh tokens for this user
    await db.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == target_user.id)
        .values(is_revoked=True)
    )

    audit = AuditEvent(
        user_id=admin_user.id,
        action="USER_ACCOUNT_DISABLED",
        ip_address=client_ip,
        user_agent=user_agent,
        status="SUCCESS",
        details={"target_user_id": str(target_user.id)},
    )
    db.add(audit)
    await db.commit()

    logger.warning("Admin %s disabled user account %s", admin_user.id, target_user.id)
    return AccountStatusResponse(
        user_id=target_user.id,
        email=target_user.email,
        is_active=False,
        message="User account disabled successfully.",
    )


@router.get(
    "/admin/audit-events",
    response_model=AuditEventListResponse,
    status_code=status.HTTP_200_OK,
    summary="Retrieve audit trail log entries (Admin Only)",
)
@router.get(
    "/api/v1/admin/audit-events",
    response_model=AuditEventListResponse,
    status_code=status.HTTP_200_OK,
    summary="Retrieve audit trail log entries (API v1, Admin Only)",
)
async def list_audit_events(
    page: int = Query(1, ge=1, description="Page number"),
    limit: int = Query(50, ge=1, le=100, description="Items per page"),
    action: Optional[str] = Query(None, description="Filter by event action"),
    user_id: Optional[uuid.UUID] = Query(None, description="Filter by target user ID"),
    admin_user: User = Depends(require_role("admin")),
    db: AsyncSession = Depends(get_db_session),
):
    """
    Administrative endpoint to inspect tamper-evident audit logs.
    Restricted to authenticated callers with the 'admin' role.
    """
    offset = (page - 1) * limit

    base_query = select(AuditEvent)
    count_query = select(func.count(AuditEvent.id))

    if action:
        base_query = base_query.where(AuditEvent.action == action)
        count_query = count_query.where(AuditEvent.action == action)
    if user_id:
        base_query = base_query.where(AuditEvent.user_id == user_id)
        count_query = count_query.where(AuditEvent.user_id == user_id)

    total_result = await db.execute(count_query)
    total = total_result.scalar_one()

    query = base_query.order_by(AuditEvent.created_at.desc()).offset(offset).limit(limit)
    result = await db.execute(query)
    events = result.scalars().all()

    items = [
        AuditEventResponse(
            id=e.id,
            user_id=e.user_id,
            action=e.action,
            ip_address=e.ip_address,
            user_agent=e.user_agent,
            status=e.status,
            details=e.details,
            created_at=e.created_at,
        )
        for e in events
    ]

    return AuditEventListResponse(
        items=items,
        total=total,
        page=page,
        limit=limit,
    )
