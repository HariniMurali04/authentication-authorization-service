import base64
import json
import uuid
from datetime import timedelta
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import ASGITransport, AsyncClient
from sqlalchemy import update

from app.db import get_redis
from app.main import app
from app.models import User
from app.security import create_access_token, verify_access_token
from tests.conftest import db_test_session_factory


@pytest.fixture
def generate_wrong_rsa_keypair():
    """Generates an independent RSA keypair representing an attacker's key."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem_private = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")
    return pem_private


@pytest.mark.asyncio
async def test_valid_token_access():
    """Verify that a valid RS256 token permits access to protected GET /me."""
    unique_email = f"valid_jwt_{uuid.uuid4().hex[:8]}@example.com"
    password = "ValidTokenPass123!"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Register and login to obtain token
        await client.post(
            "/register",
            json={"email": unique_email, "password": password, "full_name": "Valid JWT User"},
        )
        login_res = await client.post("/login", json={"email": unique_email, "password": password})
        assert login_res.status_code == 200
        token = login_res.json()["access_token"]

        # Call protected endpoint
        response = await client.get("/me", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 200
    data = response.json()
    assert data["email"] == unique_email
    assert data["full_name"] == "Valid JWT User"
    assert "user" in data["roles"]


@pytest.mark.asyncio
async def test_blacklisted_token_rejected_by_redis():
    """
    Verify that if a token's JTI is stored in Redis (e.g. after logout or revocation),
    GET /me rejects it with 401 'Token has been revoked'.
    """
    unique_email = f"bl_user_{uuid.uuid4().hex[:8]}@example.com"
    password = "ValidTokenPass123!"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        await client.post(
            "/register",
            json={"email": unique_email, "password": password, "full_name": "Blacklist User"},
        )
        login_res = await client.post("/login", json={"email": unique_email, "password": password})
        token = login_res.json()["access_token"]

        # Extract JTI from the token
        claims = verify_access_token(token)
        jti = claims["jti"]

        # Store JTI in Redis blacklist
        redis = app.dependency_overrides.get(get_redis)
        if redis:
            async for r in redis():
                await r.set(f"blacklist:{jti}", "revoked", ex=900)
                break

        # Attempt to access protected endpoint with the blacklisted token
        response = await client.get("/me", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 401
    assert "revoked" in response.json()["detail"].lower()


@pytest.mark.asyncio
async def test_deactivated_user_rejected_by_get_me():
    """
    Verify that GET /me checks PostgreSQL and rejects deactivated users
    even if they present a cryptographically valid, unexpired token.
    """
    unique_email = f"deact_{uuid.uuid4().hex[:8]}@example.com"
    password = "ValidTokenPass123!"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        reg_res = await client.post(
            "/register",
            json={"email": unique_email, "password": password, "full_name": "Active then Deactivated User"},
        )
        user_id = reg_res.json()["id"]

        login_res = await client.post("/login", json={"email": unique_email, "password": password})
        token = login_res.json()["access_token"]

        # Deactivate user directly in PostgreSQL
        async with db_test_session_factory() as session:
            await session.execute(
                update(User).where(User.id == uuid.UUID(user_id)).values(is_active=False)
            )
            await session.commit()

        # Call GET /me with valid token for the now-deactivated user
        response = await client.get("/me", headers={"Authorization": f"Bearer {token}"})

    assert response.status_code == 401
    assert "deactivated" in response.json()["detail"].lower()


@pytest.mark.asyncio
async def test_expired_token_rejected():
    """Verify that an expired token is rejected with 401 and 'Token has expired'."""
    user_id = uuid.uuid4()
    expired_token = create_access_token(
        user_id=user_id,
        roles=["user"],
        expires_delta=timedelta(seconds=-60),
    )

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/me", headers={"Authorization": f"Bearer {expired_token}"})

    assert response.status_code == 401
    assert "expired" in response.json()["detail"].lower()


@pytest.mark.asyncio
async def test_tampered_token_rejected():
    """
    Verify that altering any character in the payload of an RS256 token
    invalidates the cryptographic signature and returns 401.
    """
    user_id = uuid.uuid4()
    valid_token = create_access_token(user_id=user_id, roles=["user"])

    parts = valid_token.split(".")
    assert len(parts) == 3

    payload_json = base64.urlsafe_b64decode(parts[1] + "==").decode("utf-8")
    payload = json.loads(payload_json)
    payload["roles"] = ["admin", "superadmin"]

    tampered_payload_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("utf-8").rstrip("=")
    tampered_token = f"{parts[0]}.{tampered_payload_b64}.{parts[2]}"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/me", headers={"Authorization": f"Bearer {tampered_token}"})

    assert response.status_code == 401
    assert "invalid token" in response.json()["detail"].lower()


@pytest.mark.asyncio
async def test_wrong_key_token_rejected(generate_wrong_rsa_keypair):
    """
    Verify that a token signed with an unauthorized RSA private key
    fails signature verification against the server's public key.
    """
    wrong_private_key = generate_wrong_rsa_keypair
    user_id = uuid.uuid4()

    forged_token = jwt.encode(
        {
            "sub": str(user_id),
            "exp": 9999999999,
            "iat": 1000000000,
            "jti": str(uuid.uuid4()),
            "roles": ["admin"],
        },
        wrong_private_key,
        algorithm="RS256",
    )

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/me", headers={"Authorization": f"Bearer {forged_token}"})

    assert response.status_code == 401
    assert "invalid token" in response.json()["detail"].lower()


@pytest.mark.asyncio
async def test_none_algorithm_token_rejected():
    """
    Verify that algorithm 'none' attack is strictly rejected.
    The server must allow only RS256.
    """
    header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode("utf-8")).decode("utf-8").rstrip("=")
    payload = base64.urlsafe_b64encode(
        json.dumps({
            "sub": str(uuid.uuid4()),
            "exp": 9999999999,
            "iat": 1000000000,
            "jti": str(uuid.uuid4()),
            "roles": ["admin"],
        }).encode("utf-8")
    ).decode("utf-8").rstrip("=")

    none_token = f"{header}.{payload}."

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/me", headers={"Authorization": f"Bearer {none_token}"})

    assert response.status_code == 401
    assert "invalid token" in response.json()["detail"].lower()


@pytest.mark.asyncio
async def test_missing_authorization_header():
    """Verify that calling protected endpoint without Bearer header returns 401/403."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/me")

    assert response.status_code == 401
    assert "missing bearer token" in response.json()["detail"].lower()
