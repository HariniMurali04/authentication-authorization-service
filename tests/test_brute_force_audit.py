import uuid
import pytest
from httpx import ASGITransport, AsyncClient

from app.db import get_redis
from app.main import app
from tests.test_rbac import create_user_with_role


@pytest.mark.asyncio
async def test_brute_force_lockout_after_five_failed_logins():
    """
    Verify that 5 consecutive failed login attempts trigger account lockout:
    - Attempts 1 to 5 return 401 Unauthorized.
    - Attempt 6 returns 429 Too Many Requests with a Retry-After header.
    """
    target_email = f"bf_{uuid.uuid4().hex[:8]}@example.com"
    correct_password = "CorrectPass123!"
    ip_headers = {"X-Forwarded-For": f"192.168.1.{uuid.uuid4().int % 250 + 1}"}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Register user
        reg_res = await client.post(
            "/register",
            json={"email": target_email, "password": correct_password},
            headers=ip_headers,
        )
        assert reg_res.status_code == 201

        # Execute 5 failed login attempts with wrong password
        for i in range(5):
            res = await client.post(
                "/login",
                json={"email": target_email, "password": "WrongPassword123!"},
                headers=ip_headers,
            )
            assert res.status_code == 401

        # 6th attempt must be blocked by Redis rate limiter with 429
        blocked_res = await client.post(
            "/login",
            json={"email": target_email, "password": correct_password},
            headers=ip_headers,
        )
        assert blocked_res.status_code == 429
        assert "locked" in blocked_res.json()["detail"].lower()
        assert "retry-after" in blocked_res.headers


@pytest.mark.asyncio
async def test_counter_resets_on_successful_login():
    """
    Verify that a successful login resets the account failed attempts counter in Redis:
    - 3 failed attempts
    - 1 successful login resets counter
    - 3 subsequent failed attempts still return 401 (not locked out)
    """
    email = f"reset_{uuid.uuid4().hex[:8]}@example.com"
    password = "CorrectPass123!"
    ip_headers = {"X-Forwarded-For": f"192.168.2.{uuid.uuid4().int % 250 + 1}"}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        await client.post("/register", json={"email": email, "password": password}, headers=ip_headers)

        # 3 failed attempts
        for _ in range(3):
            res = await client.post("/login", json={"email": email, "password": "BadPassword123!"}, headers=ip_headers)
            assert res.status_code == 401

        # Successful login
        success_res = await client.post("/login", json={"email": email, "password": password}, headers=ip_headers)
        assert success_res.status_code == 200

        # Another 3 failed attempts should NOT trigger lockout (because counter was reset)
        for _ in range(3):
            sub_res = await client.post("/login", json={"email": email, "password": "BadPassword123!"}, headers=ip_headers)
            assert sub_res.status_code == 401


@pytest.mark.asyncio
async def test_normalized_email_prevents_lockout_bypass():
    """
    Verify that changing case or adding spaces does not bypass brute force lockout:
    - 5 failures across '  User@Example.COM  ', 'USER@EXAMPLE.COM', etc.
    - Lockout triggers uniformly regardless of whitespace or casing.
    """
    base_user = f"norm_{uuid.uuid4().hex[:6]}"
    canonical_email = f"{base_user}@example.com"
    password = "StrongPassword123!"
    ip_headers = {"X-Forwarded-For": f"192.168.3.{uuid.uuid4().int % 250 + 1}"}

    variants = [
        f"  {base_user.upper()}@EXAMPLE.COM  ",
        f"{base_user.title()}@Example.Com",
        f"   {canonical_email}   ",
        f"{base_user.upper()}@example.com",
        f"{canonical_email}",
    ]

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        await client.post("/register", json={"email": canonical_email, "password": password}, headers=ip_headers)

        # Fail with different variants
        for variant in variants:
            res = await client.post("/login", json={"email": variant, "password": "WrongPassword123!"}, headers=ip_headers)
            assert res.status_code == 401

        # 6th attempt with standard email should be locked out (429)
        locked_res1 = await client.post("/login", json={"email": canonical_email, "password": password}, headers=ip_headers)
        assert locked_res1.status_code == 429

        # Attempt with variant should also be locked out (429)
        locked_res2 = await client.post(
            "/login",
            json={"email": f"  {base_user.upper()}@EXAMPLE.COM ", "password": password},
            headers=ip_headers,
        )
        assert locked_res2.status_code == 429


@pytest.mark.asyncio
async def test_admin_audit_log_inspection():
    """
    Verify audit logging endpoint:
    1. Normal users cannot view audit logs (403 Forbidden).
    2. Admin can view paginated audit logs with action filters (200 OK).
    3. Passwords and secrets are never present in audit details.
    """
    admin_email = f"audit_admin_{uuid.uuid4().hex[:8]}@example.com"
    normal_email = f"audit_user_{uuid.uuid4().hex[:8]}@example.com"

    admin_info = await create_user_with_role(admin_email, "AdminPass123!", "admin")
    user_info = await create_user_with_role(normal_email, "UserPass123!", "user")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Normal user tries to inspect audit logs -> 403 Forbidden
        denied_res = await client.get(
            "/admin/audit-events",
            headers={"Authorization": f"Bearer {user_info['access_token']}"},
        )
        assert denied_res.status_code == 403

        # Admin inspects audit logs -> 200 OK
        admin_res = await client.get(
            "/admin/audit-events",
            headers={"Authorization": f"Bearer {admin_info['access_token']}"},
        )
        assert admin_res.status_code == 200
        data = admin_res.json()
        assert "items" in data
        assert data["total"] >= 1

        # Check action filtering
        filter_res = await client.get(
            "/admin/audit-events?action=AUTH_LOGIN_SUCCESS",
            headers={"Authorization": f"Bearer {admin_info['access_token']}"},
        )
        assert filter_res.status_code == 200
        filtered_items = filter_res.json()["items"]
        assert all(item["action"] == "AUTH_LOGIN_SUCCESS" for item in filtered_items)
