import uuid
from datetime import datetime, timedelta, timezone
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.main import app
from app.models import AuditEvent, RefreshToken
from app.security import generate_secure_token, hash_token
from tests.conftest import db_test_session_factory


@pytest.mark.asyncio
async def test_normal_refresh_rotation():
    """
    Verify that exchanging a valid refresh token returns:
    1. A new RS256 access token that can access /me.
    2. A newly rotated refresh token.
    3. Marks the old refresh token as revoked in PostgreSQL.
    """
    unique_email = f"refresh_{uuid.uuid4().hex[:8]}@example.com"
    password = "StrongPassword123!"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Register and login
        await client.post(
            "/register",
            json={"email": unique_email, "password": password, "full_name": "Refresh User"},
        )
        login_res = await client.post("/login", json={"email": unique_email, "password": password})
        assert login_res.status_code == 200
        initial_access_token = login_res.json()["access_token"]
        initial_refresh_token = login_res.json()["refresh_token"]
        assert initial_refresh_token != ""

        # Perform token refresh
        refresh_res = await client.post(
            "/refresh",
            json={"refresh_token": initial_refresh_token},
        )
        assert refresh_res.status_code == 200
        new_tokens = refresh_res.json()
        new_access_token = new_tokens["access_token"]
        new_refresh_token = new_tokens["refresh_token"]

        assert new_access_token != initial_access_token
        assert new_refresh_token != initial_refresh_token

        # Verify new access token works on protected route
        me_res = await client.get("/me", headers={"Authorization": f"Bearer {new_access_token}"})
        assert me_res.status_code == 200
        assert me_res.json()["email"] == unique_email

    # Verify directly in DB that old token is marked revoked
    old_hash = hash_token(initial_refresh_token)
    async with db_test_session_factory() as session:
        result = await session.execute(select(RefreshToken).where(RefreshToken.token_hash == old_hash))
        old_record = result.scalar_one_or_none()
        assert old_record is not None
        assert old_record.is_revoked is True


@pytest.mark.asyncio
async def test_reuse_detection_revokes_entire_family():
    """
    Verify Token Family Reuse Detection:
    1. User gets RT_1, rotates to RT_2.
    2. Attacker/Client presents RT_1 again.
    3. Server detects compromise, revokes RT_1 AND RT_2 (entire family), and rejects with 401.
    4. Legitimate client attempting to use RT_2 subsequently also gets rejected.
    """
    unique_email = f"reuse_{uuid.uuid4().hex[:8]}@example.com"
    password = "StrongPassword123!"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. Login to get RT_1
        await client.post(
            "/register",
            json={"email": unique_email, "password": password, "full_name": "Reuse Target"},
        )
        login_res = await client.post("/login", json={"email": unique_email, "password": password})
        rt_1 = login_res.json()["refresh_token"]

        # 2. Legitimate rotation: RT_1 -> RT_2
        res1 = await client.post("/refresh", json={"refresh_token": rt_1})
        assert res1.status_code == 200
        rt_2 = res1.json()["refresh_token"]

        # 3. Attacker presents RT_1 again!
        reuse_res = await client.post("/refresh", json={"refresh_token": rt_1})
        assert reuse_res.status_code == 401
        assert "compromised" in reuse_res.json()["detail"].lower()

        # 4. Legitimate client tries to use RT_2, but it has now been revoked due to breach detection!
        subsequent_res = await client.post("/refresh", json={"refresh_token": rt_2})
        assert subsequent_res.status_code == 401
        assert "compromised" in subsequent_res.json()["detail"].lower()

    # Verify audit event for reuse detection was recorded
    async with db_test_session_factory() as session:
        result = await session.execute(
            select(AuditEvent).where(AuditEvent.action == "SECURITY_TOKEN_REUSE_DETECTED")
        )
        breach_event = result.scalars().first()
        assert breach_event is not None
        assert breach_event.status == "FAILURE"


@pytest.mark.asyncio
async def test_expired_refresh_token():
    """Verify that presenting an expired refresh token returns 401."""
    unique_email = f"expired_rt_{uuid.uuid4().hex[:8]}@example.com"
    password = "StrongPassword123!"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        reg_res = await client.post(
            "/register",
            json={"email": unique_email, "password": password, "full_name": "Expired RT User"},
        )
        user_id = reg_res.json()["id"]

    # Manually insert expired refresh token in DB
    raw_expired_token = generate_secure_token(32)
    token_hash = hash_token(raw_expired_token)
    now = datetime.now(timezone.utc)
    past_expiration = now - timedelta(days=2)

    async with db_test_session_factory() as session:
        expired_record = RefreshToken(
            user_id=uuid.UUID(user_id),
            token_hash=token_hash,
            family_id=uuid.uuid4(),
            is_revoked=False,
            expires_at=past_expiration,
        )
        session.add(expired_record)
        await session.commit()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/refresh", json={"refresh_token": raw_expired_token})

    assert response.status_code == 401
    assert "expired" in response.json()["detail"].lower()


@pytest.mark.asyncio
async def test_logout_and_revoked_access_token_rejection():
    """
    Verify complete logout lifecycle:
    1. User logs in, gets access_token and refresh_token.
    2. User logs out providing access_token and refresh_token.
    3. Access token is blacklisted in Redis -> subsequent GET /me returns 401.
    4. Refresh token is revoked -> subsequent POST /refresh returns 401.
    """
    unique_email = f"logout_{uuid.uuid4().hex[:8]}@example.com"
    password = "StrongPassword123!"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Register and login
        await client.post(
            "/register",
            json={"email": unique_email, "password": password, "full_name": "Logout User"},
        )
        login_res = await client.post("/login", json={"email": unique_email, "password": password})
        access_token = login_res.json()["access_token"]
        refresh_token = login_res.json()["refresh_token"]

        # Call /me before logout: must be 200 OK
        before_res = await client.get("/me", headers={"Authorization": f"Bearer {access_token}"})
        assert before_res.status_code == 200

        # Perform logout
        logout_res = await client.post(
            "/logout",
            json={"refresh_token": refresh_token},
            headers={"Authorization": f"Bearer {access_token}"},
        )
        assert logout_res.status_code == 200
        assert "logged out" in logout_res.json()["message"].lower()

        # Call /me after logout: must be 401 "Token has been revoked" (via Redis blacklist)
        after_res = await client.get("/me", headers={"Authorization": f"Bearer {access_token}"})
        assert after_res.status_code == 401
        assert "revoked" in after_res.json()["detail"].lower()

        # Attempt to refresh with the logged-out refresh token: must be rejected
        ref_res = await client.post("/refresh", json={"refresh_token": refresh_token})
        assert ref_res.status_code == 401
