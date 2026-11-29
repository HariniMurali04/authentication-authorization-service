import uuid
from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, ConfigDict, EmailStr, Field


# Health Check Schema
class HealthCheckResponse(BaseModel):
    status: str = Field(..., description="Overall service status (healthy/unhealthy)")
    database: str = Field(..., description="PostgreSQL connectivity status")
    redis: str = Field(..., description="Redis connectivity status")
    environment: str = Field(..., description="Active runtime environment")


# Baseline Schema Placeholders for subsequent phases
class UserBase(BaseModel):
    email: EmailStr
    full_name: Optional[str] = None


class UserCreate(UserBase):
    password: str = Field(..., min_length=8, description="Plaintext password to be hashed with Argon2id")


class UserResponse(UserBase):
    id: uuid.UUID
    is_active: bool
    is_verified: bool
    roles: List[str] = []
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "Bearer"
    expires_in: int = 900
