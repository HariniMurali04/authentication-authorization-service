import logging
from fastapi import APIRouter, Depends, status

from app.deps import get_current_user
from app.models import User
from app.schemas import UserResponse

logger = logging.getLogger("auth_service")

router = APIRouter(tags=["User Profile"])


@router.get(
    "/me",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    summary="Get current authenticated user profile",
)
@router.get(
    "/api/v1/users/me",
    response_model=UserResponse,
    status_code=status.HTTP_200_OK,
    summary="Get current authenticated user profile (API v1)",
)
async def get_current_user_profile(
    current_user: User = Depends(get_current_user),
):
    """
    Protected endpoint retrieving the profile of the caller.
    Requires a valid RS256 Bearer JWT token in the Authorization header.
    """
    logger.debug("Profile accessed by user_id=%s", current_user.id)
    return UserResponse(
        id=current_user.id,
        email=current_user.email,
        full_name=current_user.full_name,
        is_active=current_user.is_active,
        is_verified=current_user.is_verified,
        roles=[r.name for r in current_user.roles],
        created_at=current_user.created_at,
    )
