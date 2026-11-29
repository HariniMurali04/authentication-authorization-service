import uuid
from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.security import validate_password_strength


# Health Check Schema
class HealthCheckResponse(BaseModel):
    status: str = Field(..., description="Overall service status (healthy/unhealthy)")
    database: str = Field(..., description="PostgreSQL connectivity status")
    redis: str = Field(..., description="Redis connectivity status")
    environment: str = Field(..., description="Active runtime environment")


# Audit Log Schemas
class AuditEventResponse(BaseModel):
    id: uuid.UUID
    user_id: Optional[uuid.UUID]
    action: str
    ip_address: Optional[str]
    user_agent: Optional[str]
    status: str
    details: Optional[dict] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AuditEventListResponse(BaseModel):
    items: List[AuditEventResponse]
    total: int
    page: int
    limit: int


# User Registration Schema
class UserRegisterRequest(BaseModel):
    email: EmailStr = Field(..., description="Valid user email address")
    password: str = Field(..., description="Strong password with complexity requirements")
    full_name: Optional[str] = Field(None, max_length=150, description="Optional full name")

    @field_validator("password")
    @classmethod
    def check_password_complexity(cls, v: str) -> str:
        is_valid, error_msg = validate_password_strength(v)
        if not is_valid:
            raise ValueError(error_msg)
        return v

    @field_validator("email")
    @classmethod
    def normalize_email(cls, v: str) -> str:
        return v.strip().lower()


# User Login Schema
class UserLoginRequest(BaseModel):
    email: EmailStr = Field(..., description="Registered email address")
    password: str = Field(..., description="Account plaintext password")

    @field_validator("email")
    @classmethod
    def normalize_email(cls, v: str) -> str:
        return v.strip().lower()


# User Public Response Schema (Omits hashed_password)
class UserResponse(BaseModel):
    id: uuid.UUID
    email: EmailStr
    full_name: Optional[str] = None
    is_active: bool
    is_verified: bool
    roles: List[str] = []
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


# Decoded JWT Claims Schema
class UserClaims(BaseModel):
    sub: str
    exp: int
    iat: int
    jti: str
    roles: List[str]


# Token Request & Response Schemas
class RefreshTokenRequest(BaseModel):
    refresh_token: str = Field(..., description="Opaque refresh token string")


class TokenRefreshResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "Bearer"
    expires_in: int = 900


class LogoutRequest(BaseModel):
    refresh_token: Optional[str] = Field(None, description="Optional refresh token to revoke alongside access token")


class LogoutResponse(BaseModel):
    message: str = "Successfully logged out."


# API Key Management Schemas
class ApiKeyCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=100, description="Label for the API key")
    scopes: List[str] = Field(default_factory=list, description="List of permitted scopes (e.g. ['read:data'])")
    expires_in_days: Optional[int] = Field(None, ge=1, le=365, description="Optional key expiration in days")


class ApiKeyCreatedResponse(BaseModel):
    id: uuid.UUID
    name: str
    prefix: str
    secret_key: str
    scopes: List[str]
    is_active: bool
    expires_at: Optional[datetime]
    created_at: datetime
    warning: str = "Store this secret key immediately. It will never be shown again."


class ApiKeyResponse(BaseModel):
    id: uuid.UUID
    name: str
    prefix: str
    scopes: List[str]
    is_active: bool
    expires_at: Optional[datetime]
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ApiKeyRevokeResponse(BaseModel):
    message: str = "API key revoked successfully."
    key_id: uuid.UUID


# Role & Administrative Schemas
class RoleAssignRequest(BaseModel):
    role_name: str = Field(..., description="Role name to assign (user, admin, service)")

    @field_validator("role_name")
    @classmethod
    def validate_role_name(cls, v: str) -> str:
        role = v.strip().lower()
        if role not in ("user", "admin", "service"):
            raise ValueError("Role must be one of: 'user', 'admin', 'service'")
        return role


class UserListResponse(BaseModel):
    items: List[UserResponse]
    total: int
    page: int
    limit: int


class AccountStatusResponse(BaseModel):
    user_id: uuid.UUID
    email: EmailStr
    is_active: bool
    message: str


# Login Success Response Schema
class LoginSuccessResponse(BaseModel):
    message: str = "Login successful"
    user_id: uuid.UUID
    email: EmailStr
    access_token: str
    refresh_token: str = ""
    token_type: str = "Bearer"
    expires_in: int = 900
