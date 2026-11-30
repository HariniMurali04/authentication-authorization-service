"""
Specification Compliance Matrix Tests (Phase 9)
Verifies all 13 core requirements from the project specification checklist.
"""

import base64
import json
import uuid
from datetime import datetime, timedelta, timezone
import jwt
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.main import app
from app.models import ApiKey, RefreshToken
from app.security import (
    create_access_token,
    generate_secure_token,
    hash_token,
    load_rsa_private_key,
)
from tests.conftest import db_test_session_factory
from tests.test_jwt import generate_wrong_rsa_keypair
from tests.test_rbac import create_user_with_role


@pytest.mark.asyncio
async def test_req_01_generic_response_for_unknown_email_and_wrong_password():
    """Requirement 1: Wrong password and unknown email return the same generic response (401)."""
    email = f"req1_{uuid.uuid4().hex[:8]}@example.com"
    password = "CorrectPassword123!"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Register legitimate user
        await client.post("/register", json={"email": email, "password": password})

        # Unknown email attempt
        res_unknown = await client.post(
            "/login",
            json={"email": f"unknown_{uuid.uuid4().hex[:8]}@example.com", "password": "AnyPassword123!"},
        )
        # Wrong password attempt
        res_wrong = await client.post(
            "/login",
            json={"email": email, "password": "WrongPassword123!"},
        )

    assert res_unknown.status_code == 401
    assert res_wrong.status_code == 401
    assert res_unknown.json() == res_wrong.json()
    assert res_unknown.json()["detail"] == "Invalid email or password"


@pytest.mark.asyncio
async def test_req_02_expired_jwt_rejected():
    """Requirement 2: Expired JWT is rejected with 401."""
    expired_token = create_access_token(
        user_id=uuid.uuid4(),
        roles=["user"],
        expires_delta=timedelta(seconds=-30),
    )
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/me", headers={"Authorization": f"Bearer {expired_token}"})

    assert response.status_code == 401
    assert "expired" in response.json()["detail"].lower()


@pytest.mark.asyncio
async def test_req_03_tampered_jwt_rejected():
    """Requirement 3: Tampered JWT is rejected with 401."""
    valid_token = create_access_token(user_id=uuid.uuid4(), roles=["user"])
    parts = valid_token.split(".")

    # Tamper payload claims without re-signing
    payload = json.loads(base64.urlsafe_b64decode(parts[1] + "==").decode("utf-8"))
    payload["roles"] = ["admin", "superadmin"]
    tampered_b64 = base64.urlsafe_b64encode(json.dumps(payload).encode("utf-8")).decode("utf-8").rstrip("=")
    tampered_token = f"{parts[0]}.{tampered_b64}.{parts[2]}"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/me", headers={"Authorization": f"Bearer {tampered_token}"})

    assert response.status_code == 401
    assert "invalid token" in response.json()["detail"].lower()


@pytest.mark.asyncio
async def test_req_04_wrong_key_jwt_rejected(generate_wrong_rsa_keypair):
    """Requirement 4: JWT signed with the wrong key is rejected with 401."""
    wrong_key = generate_wrong_rsa_keypair
    forged_token = jwt.encode(
        {
            "sub": str(uuid.uuid4()),
            "exp": int((datetime.now(timezone.utc) + timedelta(minutes=15)).timestamp()),
            "iat": int(datetime.now(timezone.utc).timestamp()),
            "jti": str(uuid.uuid4()),
            "roles": ["user"],
        },
        wrong_key,
        algorithm="RS256",
    )

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/me", headers={"Authorization": f"Bearer {forged_token}"})

    assert response.status_code == 401
    assert "invalid token" in response.json()["detail"].lower()


@pytest.mark.asyncio
async def test_req_05_none_algorithm_jwt_rejected():
    """Requirement 5: JWT using the none algorithm is rejected with 401."""
    header = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode("utf-8").rstrip("=")
    payload = base64.urlsafe_b64encode(
        json.dumps({
            "sub": str(uuid.uuid4()),
            "exp": 9999999999,
            "iat": 1000000000,
            "jti": str(uuid.uuid4()),
            "roles": ["user"],
        }).encode("utf-8")
    ).decode("utf-8").rstrip("=")
    none_token = f"{header}.{payload}."

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/me", headers={"Authorization": f"Bearer {none_token}"})

    assert response.status_code == 401
    assert "invalid token" in response.json()["detail"].lower()


@pytest.mark.asyncio
async def test_req_06_reuse_detection_revokes_entire_login_session():
    """Requirement 6: Reuse of an old refresh token revokes its entire login session (family)."""
    email = f"req6_{uuid.uuid4().hex[:8]}@example.com"
    password = "CorrectPass123!"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        await client.post("/register", json={"email": email, "password": password})
        login_res = await client.post("/login", json={"email": email, "password": password})
        rt1 = login_res.json()["refresh_token"]

        # Valid rotation: RT1 -> RT2
        rot_res = await client.post("/refresh", json={"refresh_token": rt1})
        assert rot_res.status_code == 200
        rt2 = rot_res.json()["refresh_token"]

        # Re-present RT1 (Reuse detected!)
        reuse_res = await client.post("/refresh", json={"refresh_token": rt1})
        assert reuse_res.status_code == 401
        assert "compromised" in reuse_res.json()["detail"].lower()

        # Legitimate client attempting to use RT2 subsequently is also blocked
        subsequent_res = await client.post("/refresh", json={"refresh_token": rt2})
        assert subsequent_res.status_code == 401
        assert "compromised" in subsequent_res.json()["detail"].lower()


@pytest.mark.asyncio
async def test_req_07_normal_user_receives_403_on_admin_endpoints():
    """Requirement 7: A normal user receives 403 on admin endpoints."""
    email = f"req7_{uuid.uuid4().hex[:8]}@example.com"
    user_info = await create_user_with_role(email, "Pass12345!", "user")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get(
            "/admin/users",
            headers={"Authorization": f"Bearer {user_info['access_token']}"},
        )

    assert response.status_code == 403
    assert "admin" in response.json()["detail"].lower()


@pytest.mark.asyncio
async def test_req_08_unauthenticated_request_receives_401():
    """Requirement 8: An unauthenticated request receives 401."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        res_me = await client.get("/me")
        res_admin = await client.get("/admin/users")

    assert res_me.status_code == 401
    assert res_admin.status_code == 401


@pytest.mark.asyncio
async def test_req_09_account_lockout_works():
    """Requirement 9: Account lockout triggers after 5 failed attempts with 429."""
    email = f"req9_{uuid.uuid4().hex[:8]}@example.com"
    password = "CorrectPass123!"
    headers = {"X-Forwarded-For": f"10.10.1.{uuid.uuid4().int % 250 + 1}"}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        await client.post("/register", json={"email": email, "password": password}, headers=headers)

        for _ in range(5):
            res = await client.post("/login", json={"email": email, "password": "WrongPassword!"}, headers=headers)
            assert res.status_code == 401

        # 6th attempt is locked out
        lock_res = await client.post("/login", json={"email": email, "password": password}, headers=headers)
        assert lock_res.status_code == 429
        assert "locked" in lock_res.json()["detail"].lower()


@pytest.mark.asyncio
async def test_req_10_successful_login_resets_lockout_counter():
    """Requirement 10: Successful login resets the lockout counter."""
    email = f"req10_{uuid.uuid4().hex[:8]}@example.com"
    password = "CorrectPass123!"
    headers = {"X-Forwarded-For": f"10.10.2.{uuid.uuid4().int % 250 + 1}"}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        await client.post("/register", json={"email": email, "password": password}, headers=headers)

        # 3 failures
        for _ in range(3):
            await client.post("/login", json={"email": email, "password": "WrongPassword!"}, headers=headers)

        # Successful login resets counters
        ok_res = await client.post("/login", json={"email": email, "password": password}, headers=headers)
        assert ok_res.status_code == 200

        # Further 3 failures do NOT trigger lockout (not 429)
        for _ in range(3):
            sub_res = await client.post("/login", json={"email": email, "password": "WrongPassword!"}, headers=headers)
            assert sub_res.status_code == 401


@pytest.mark.asyncio
async def test_req_11_revoked_api_keys_stop_working():
    """Requirement 11: Revoked API keys stop working with 401."""
    email = f"req11_{uuid.uuid4().hex[:8]}@example.com"
    password = "CorrectPass123!"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        await client.post("/register", json={"email": email, "password": password})
        login_res = await client.post("/login", json={"email": email, "password": password})
        token = login_res.json()["access_token"]

        # Create API Key
        create_res = await client.post(
            "/api-keys",
            json={"name": "Temp Key", "scopes": ["read:data"]},
            headers={"Authorization": f"Bearer {token}"},
        )
        raw_key = create_res.json()["secret_key"]
        key_id = create_res.json()["id"]

        # Works before revocation
        res1 = await client.get("/service/data", headers={"X-API-Key": raw_key})
        assert res1.status_code == 200

        # Revoke API key
        await client.delete(f"/api-keys/{key_id}", headers={"Authorization": f"Bearer {token}"})

        # Stops working immediately
        res2 = await client.get("/service/data", headers={"X-API-Key": raw_key})
        assert res2.status_code == 401
        assert "revoked" in res2.json()["detail"].lower()


@pytest.mark.asyncio
async def test_req_12_expired_api_keys_stop_working():
    """Requirement 12: Expired API keys stop working with 401."""
    email = f"req12_{uuid.uuid4().hex[:8]}@example.com"
    password = "CorrectPass123!"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        reg_res = await client.post("/register", json={"email": email, "password": password})
        user_id = reg_res.json()["id"]

    raw_key = f"ak_live_exp_{uuid.uuid4().hex[:16]}"
    hashed_key = hash_token(raw_key)
    past_expiry = datetime.now(timezone.utc) - timedelta(days=2)

    async with db_test_session_factory() as session:
        expired_key = ApiKey(
            user_id=uuid.UUID(user_id),
            name="Expired M2M Key",
            prefix=raw_key[:12],
            hashed_key=hashed_key,
            scopes=["read:data"],
            is_active=True,
            expires_at=past_expiry,
        )
        session.add(expired_key)
        await session.commit()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/service/data", headers={"X-API-Key": raw_key})

    assert response.status_code == 401
    assert "expired" in response.json()["detail"].lower()


@pytest.mark.asyncio
async def test_req_13_refresh_token_rotation_works_correctly():
    """Requirement 13: Refresh-token rotation works correctly, issuing new access & refresh tokens."""
    email = f"req13_{uuid.uuid4().hex[:8]}@example.com"
    password = "CorrectPass123!"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        await client.post("/register", json={"email": email, "password": password})
        login_res = await client.post("/login", json={"email": email, "password": password})
        acc1 = login_res.json()["access_token"]
        ref1 = login_res.json()["refresh_token"]

        rot_res = await client.post("/refresh", json={"refresh_token": ref1})
        assert rot_res.status_code == 200
        data = rot_res.json()
        acc2 = data["access_token"]
        ref2 = data["refresh_token"]

        assert acc2 != acc1
        assert ref2 != ref1

        # Verify acc2 accesses /me
        me_res = await client.get("/me", headers={"Authorization": f"Bearer {acc2}"})
        assert me_res.status_code == 200

        # Verify ref1 is revoked
        old_hash = hash_token(ref1)
        async with db_test_session_factory() as session:
            result = await session.execute(select(RefreshToken).where(RefreshToken.token_hash == old_hash))
            rec = result.scalar_one()
            assert rec.is_revoked is True


@pytest.mark.asyncio
async def test_security_headers_present():
    """Verify essential OWASP defense headers are present on all HTTP responses."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/health")

    assert response.status_code == 200
    assert response.headers.get("X-Content-Type-Options") == "nosniff"
    assert response.headers.get("X-Frame-Options") == "DENY"
    assert response.headers.get("X-XSS-Protection") == "0"
    assert response.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert response.headers.get("Content-Security-Policy") == "default-src 'none'; frame-ancestors 'none'"
    assert "Strict-Transport-Security" not in response.headers
