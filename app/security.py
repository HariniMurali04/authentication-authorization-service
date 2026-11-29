import hashlib
import os
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple, Union

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, VerifyMismatchError
from fastapi import HTTPException, status
from jwt.exceptions import (
    ExpiredSignatureError,
    InvalidAlgorithmError,
    InvalidSignatureError,
    InvalidTokenError,
    PyJWTError,
)

from app.config import get_settings

settings = get_settings()

# Argon2id password hasher configured with memory-hard parameters recommended by OWASP
ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
)

# Precomputed dummy hash to prevent timing attacks / user enumeration when email doesn't exist
DUMMY_ARGON2_HASH = ph.hash("DummyTimingDefensePassword123!")


# --- Password Primitives ---

def hash_password(password: str) -> str:
    """Hashes a plaintext password using Argon2id. Never logs or prints the password."""
    return ph.hash(password)


def verify_password(hashed_password: str, password: str) -> bool:
    """Verifies a plaintext password against an Argon2id hash in constant time."""
    try:
        return ph.verify(hashed_password, password)
    except (VerifyMismatchError, VerificationError):
        return False


def verify_dummy_password() -> bool:
    """
    Executes a dummy Argon2id verification against a fake hash.
    Ensures response time is indistinguishable between existent and non-existent accounts.
    """
    try:
        return ph.verify(DUMMY_ARGON2_HASH, "DummyTimingDefensePassword123!")
    except (VerifyMismatchError, VerificationError):
        return False


def validate_password_strength(password: str) -> Tuple[bool, str]:
    """
    Validates password complexity:
    - Min 8 characters
    - At least 1 uppercase letter, 1 lowercase letter, 1 digit, 1 special character
    """
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter."
    if not re.search(r"\d", password):
        return False, "Password must contain at least one digit."
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>_\-+=\[\]\\/`~]", password):
        return False, "Password must contain at least one special character."
    return True, ""


# --- RS256 Key Management ---

def load_rsa_private_key() -> str:
    """Loads RSA private key from environment variable or filesystem."""
    if settings.JWT_PRIVATE_KEY:
        return settings.JWT_PRIVATE_KEY
    if os.path.exists(settings.JWT_PRIVATE_KEY_PATH):
        with open(settings.JWT_PRIVATE_KEY_PATH, "r", encoding="utf-8") as f:
            return f.read()
    raise RuntimeError(
        f"RSA Private Key not found at {settings.JWT_PRIVATE_KEY_PATH} and JWT_PRIVATE_KEY not set."
    )


def load_rsa_public_key() -> str:
    """Loads RSA public key from environment variable or filesystem."""
    if settings.JWT_PUBLIC_KEY:
        return settings.JWT_PUBLIC_KEY
    if os.path.exists(settings.JWT_PUBLIC_KEY_PATH):
        with open(settings.JWT_PUBLIC_KEY_PATH, "r", encoding="utf-8") as f:
            return f.read()
    raise RuntimeError(
        f"RSA Public Key not found at {settings.JWT_PUBLIC_KEY_PATH} and JWT_PUBLIC_KEY not set."
    )


# --- JWT Token Generation & Verification (RS256) ---

def create_access_token(
    user_id: Union[uuid.UUID, str],
    roles: List[str],
    expires_delta: Optional[timedelta] = None,
) -> str:
    """
    Mints an RS256 asymmetric JWT access token.
    Claims included:
      - sub: user UUID string
      - exp: expiration unix timestamp (default: 15 minutes)
      - iat: issued-at unix timestamp
      - jti: unique UUID identifier for token blacklisting/revocation
      - roles: array of role names
    """
    now = datetime.now(timezone.utc)
    expiration = now + (
        expires_delta
        if expires_delta is not None
        else timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    )
    token_jti = str(uuid.uuid4())

    payload: Dict[str, Any] = {
        "iss": "auth-service",
        "sub": str(user_id),
        "iat": int(now.timestamp()),
        "exp": int(expiration.timestamp()),
        "jti": token_jti,
        "roles": roles,
    }

    private_key = load_rsa_private_key()
    return jwt.encode(payload, private_key, algorithm="RS256")


def verify_access_token(token: str) -> Dict[str, Any]:
    """
    Cryptographically verifies an incoming JWT token using the RSA Public Key.
    Security rules strictly enforced:
      - Explicitly allow ONLY 'RS256' algorithm (rejects 'none', HS256, etc.)
      - Validates signature and exp claim
      - Ensures required claims are present: sub, exp, iat, jti, roles
    """
    public_key = load_rsa_public_key()
    try:
        payload = jwt.decode(
            token,
            public_key,
            algorithms=["RS256"],  # Hard restriction: only RS256 is accepted
            options={
                "verify_signature": True,
                "verify_exp": True,
                "verify_iat": True,
                "require": ["sub", "exp", "iat", "jti", "roles"],
            },
        )
        return payload
    except ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has expired",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except (InvalidSignatureError, InvalidAlgorithmError, InvalidTokenError, PyJWTError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid token: {str(exc)}",
            headers={"WWW-Authenticate": "Bearer"},
        )


# --- Cryptographic Helpers for Opaque Tokens ---

def generate_api_key() -> Tuple[str, str, str]:
    """
    Generates a cryptographically secure random API key.
    Format: ak_live_<random_urlsafe_bytes>
    Returns: (raw_secret_key, prefix, hashed_key)
      - raw_secret_key: shown strictly ONCE at creation time
      - prefix: public identifier (first 12 characters, e.g. ak_live_a1b2)
      - hashed_key: SHA-256 digest stored in PostgreSQL
    """
    random_secret = secrets.token_urlsafe(32)
    raw_key = f"ak_live_{random_secret}"
    prefix = raw_key[:12]
    hashed = hash_token(raw_key)
    return raw_key, prefix, hashed


def hash_token(raw_token: str) -> str:
    """Computes a SHA-256 hex digest for opaque refresh tokens and API keys."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_secure_token(length_bytes: int = 32) -> str:
    """Generates a cryptographically strong, URL-safe random string."""
    return secrets.token_urlsafe(length_bytes)
