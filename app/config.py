from functools import lru_cache
from typing import List, Optional, Union
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )

    # Application Settings
    ENVIRONMENT: str = "development"
    DEBUG: bool = True
    APP_NAME: str = "AuthService"
    APP_PORT: int = 8000

    # PostgreSQL Database
    POSTGRES_USER: str = "postgres"
    POSTGRES_PASSWORD: str = "postgres"
    POSTGRES_HOST: str = "localhost"
    POSTGRES_PORT: int = 5432
    POSTGRES_DB: str = "auth_db"
    DATABASE_URL: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/auth_db"
    SYNC_DATABASE_URL: str = "postgresql+psycopg2://postgres:postgres@localhost:5432/auth_db"

    # Redis Cache & Blocklist
    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = 6379
    REDIS_PASSWORD: str = ""
    REDIS_URL: str = "redis://localhost:6379/0"

    # JWT & Cryptographic Configuration (RS256)
    JWT_ALGORITHM: str = "RS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 15
    REFRESH_TOKEN_EXPIRE_DAYS: int = 7
    JWT_PRIVATE_KEY_PATH: str = "certs/private_key.pem"
    JWT_PUBLIC_KEY_PATH: str = "certs/public_key.pem"
    JWT_PRIVATE_KEY: Optional[str] = None
    JWT_PUBLIC_KEY: Optional[str] = None

    # Rate Limiting & Brute Force Thresholds
    MAX_FAILED_LOGIN_ATTEMPTS: int = 5
    LOCKOUT_DURATION_SECONDS: int = 300
    IP_FAILED_LOGIN_THRESHOLD: int = 20  # Credential stuffing threshold across accounts for a single IP
    IP_LOCKOUT_DURATION_SECONDS: int = 900  # 15 minutes
    ACCOUNT_DISTRIBUTED_FAILURE_THRESHOLD: int = 15  # Distributed botnet threshold across multiple IPs
    ACCOUNT_COOLDOWN_SECONDS: int = 15  # Temporary cooldown for distributed attempts
    RATE_LIMIT_LOGIN_PER_MINUTE: int = 100
    RATE_LIMIT_REGISTER_PER_MINUTE: int = 50

    # Security Headers & Transport Security (HSTS)
    ENFORCE_HTTPS: bool = False
    HSTS_MAX_AGE: int = 31536000  # 1 year in seconds
    HSTS_INCLUDE_SUBDOMAINS: bool = True
    HSTS_PRELOAD: bool = False

    # CORS Settings
    ALLOWED_ORIGINS: Union[List[str], str] = ["http://localhost:3000", "http://localhost:8000"]

    @field_validator("ALLOWED_ORIGINS", mode="before")
    @classmethod
    def assemble_cors_origins(cls, v: Union[str, List[str]]) -> List[str]:
        if isinstance(v, str) and not v.startswith("["):
            return [i.strip() for i in v.split(",") if i.strip()]
        elif isinstance(v, str) and v.startswith("["):
            import json
            return json.loads(v)
        return v


@lru_cache
def get_settings() -> Settings:
    """Returns cached instance of runtime settings loaded from environment/.env."""
    return Settings()
