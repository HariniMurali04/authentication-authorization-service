import logging
import uuid
from datetime import datetime, timedelta, timezone
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import get_db_session
from app.deps import get_current_user, require_api_key
from app.models import ApiKey, AuditEvent, User
from app.schemas import (
    ApiKeyCreateRequest,
    ApiKeyCreatedResponse,
    ApiKeyResponse,
    ApiKeyRevokeResponse,
)
from app.security import generate_api_key

logger = logging.getLogger("auth_service")

router = APIRouter(tags=["API Keys"])


@router.post(
    "/api-keys",
    response_model=ApiKeyCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new machine-to-machine API key",
)
@router.post(
    "/api/v1/api-keys",
    response_model=ApiKeyCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new machine-to-machine API key (API v1)",
)
async def create_api_key(
    payload: ApiKeyCreateRequest,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db_session),
):
    """
    Generates a cryptographically secure random API key for automated M2M clients.
    Stores ONLY the SHA-256 hash in PostgreSQL.
    Returns the raw plaintext secret key strictly ONCE in this response.
    """
    client_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent", "")

    # Generate key triplet: raw key (shown once), public prefix, sha256 hash
    raw_key, prefix, hashed_key = generate_api_key()

    expires_at = None
    if payload.expires_in_days:
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(days=payload.expires_in_days)

    api_key_record = ApiKey(
        user_id=current_user.id,
        name=payload.name,
        prefix=prefix,
        hashed_key=hashed_key,
        scopes=payload.scopes,
        is_active=True,
        expires_at=expires_at,
    )
    db.add(api_key_record)

    # Audit logging (never log raw key!)
    audit = AuditEvent(
        user_id=current_user.id,
        action="API_KEY_CREATED",
        ip_address=client_ip,
        user_agent=user_agent,
        status="SUCCESS",
        details={
            "key_name": payload.name,
            "prefix": prefix,
            "scopes": payload.scopes,
        },
    )
    db.add(audit)

    await db.commit()
    await db.refresh(api_key_record)

    logger.info("API key created: user_id=%s, prefix=%s", current_user.id, prefix)
    return ApiKeyCreatedResponse(
        id=api_key_record.id,
        name=api_key_record.name,
        prefix=api_key_record.prefix,
        secret_key=raw_key,
        scopes=api_key_record.scopes,
        is_active=api_key_record.is_active,
        expires_at=api_key_record.expires_at,
        created_at=api_key_record.created_at,
    )


@router.get(
    "/api-keys",
    response_model=List[ApiKeyResponse],
    status_code=status.HTTP_200_OK,
    summary="List caller's API keys (Keys are masked)",
)
@router.get(
    "/api/v1/api-keys",
    response_model=List[ApiKeyResponse],
    status_code=status.HTTP_200_OK,
    summary="List caller's API keys (API v1)",
)
async def list_api_keys(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db_session),
):
    """
    Lists all API keys belonging to the authenticated caller.
    The raw secret key is never retrievable or exposed in this response.
    """
    query = (
        select(ApiKey)
        .where(ApiKey.user_id == current_user.id)
        .order_by(ApiKey.created_at.desc())
    )
    result = await db.execute(query)
    keys = result.scalars().all()
    return keys


@router.delete(
    "/api-keys/{key_id}",
    response_model=ApiKeyRevokeResponse,
    status_code=status.HTTP_200_OK,
    summary="Revoke an API key",
)
@router.delete(
    "/api/v1/api-keys/{key_id}",
    response_model=ApiKeyRevokeResponse,
    status_code=status.HTTP_200_OK,
    summary="Revoke an API key (API v1)",
)
async def revoke_api_key(
    key_id: uuid.UUID,
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db_session),
):
    """
    Revokes an API key belonging to the caller, preventing any further authentication with it.
    """
    client_ip = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent", "")

    query = select(ApiKey).where(ApiKey.id == key_id, ApiKey.user_id == current_user.id)
    result = await db.execute(query)
    key_record = result.scalar_one_or_none()

    if not key_record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"API key with id '{key_id}' not found",
        )

    key_record.is_active = False

    audit = AuditEvent(
        user_id=current_user.id,
        action="API_KEY_REVOKED",
        ip_address=client_ip,
        user_agent=user_agent,
        status="SUCCESS",
        details={"key_id": str(key_id), "prefix": key_record.prefix},
    )
    db.add(audit)
    await db.commit()

    logger.info("API key revoked: user_id=%s, key_id=%s", current_user.id, key_id)
    return ApiKeyRevokeResponse(
        message="API key revoked successfully.",
        key_id=key_id,
    )


# --- Protected Endpoints accepting X-API-Key ---

@router.get(
    "/service/data",
    status_code=status.HTTP_200_OK,
    summary="Protected endpoint requiring API key with 'read:data' scope",
)
@router.get(
    "/api/v1/service/data",
    status_code=status.HTTP_200_OK,
    summary="Protected endpoint requiring API key with 'read:data' scope (API v1)",
)
async def get_service_data(
    api_key: ApiKey = Depends(require_api_key(required_scopes=["read:data"])),
):
    """
    Protected M2M endpoint accessible only with an active X-API-Key possessing 'read:data' scope.
    """
    return {
        "message": "Access granted to secure service data",
        "key_name": api_key.name,
        "prefix": api_key.prefix,
        "scopes": api_key.scopes,
    }


@router.get(
    "/service/ping",
    status_code=status.HTTP_200_OK,
    summary="Protected ping endpoint requiring any valid active API key",
)
@router.get(
    "/api/v1/service/ping",
    status_code=status.HTTP_200_OK,
    summary="Protected ping endpoint requiring any valid active API key (API v1)",
)
async def ping_service(
    api_key: ApiKey = Depends(require_api_key()),
):
    """
    Protected M2M ping endpoint requiring an active X-API-Key with any scopes.
    """
    return {
        "status": "ok",
        "authenticated_as": api_key.prefix,
    }
