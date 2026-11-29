from typing import AsyncGenerator
from fastapi import Depends
import redis.asyncio as aioredis
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import Settings, get_settings
from app.db import get_db_session, get_redis


# Re-export primary dependencies for convenient imports in routers
__all__ = [
    "get_settings",
    "get_db_session",
    "get_redis",
    "Settings",
    "AsyncSession",
    "aioredis",
]
