import hashlib
import re
import secrets
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, VerificationError

# Argon2id password hasher configured with memory-hard parameters recommended by OWASP
# time_cost = 3 iterations, memory_cost = 64 MiB (65536 KiB), parallelism = 4 threads
ph = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
)

# Precomputed dummy hash to prevent timing attacks / user enumeration when email doesn't exist
DUMMY_ARGON2_HASH = ph.hash("DummyTimingDefensePassword123!")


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
    Ensures that when an invalid email is queried, the response time is indistinguishable
    from a valid user with an incorrect password, neutralizing timing-based user enumeration.
    """
    try:
        return ph.verify(DUMMY_ARGON2_HASH, "DummyTimingDefensePassword123!")
    except (VerifyMismatchError, VerificationError):
        return False


def validate_password_strength(password: str) -> tuple[bool, str]:
    """
    Validates that a password satisfies defense-in-depth complexity rules:
    - Minimum 8 characters
    - At least one uppercase letter (A-Z)
    - At least one lowercase letter (a-z)
    - At least one digit (0-9)
    - At least one special symbol (!@#$%^&*()_+-=[]{}|;:,.<>?)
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


def hash_token(raw_token: str) -> str:
    """Computes a SHA-256 hex digest for opaque refresh tokens and API keys."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_secure_token(length_bytes: int = 32) -> str:
    """Generates a cryptographically strong, URL-safe random string."""
    return secrets.token_urlsafe(length_bytes)
