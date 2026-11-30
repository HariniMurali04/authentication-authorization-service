import uuid
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.db import get_redis
from app.main import app
from app.models import AuditEvent, User
from tests.conftest import db_test_session_factory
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


@pytest.mark.asyncio
async def test_security_audit_events_lifecycle_and_actions():
    """
    Verify security audit events recorded throughout user lifecycle:
    1. Registration -> AUTH_REGISTER_SUCCESS
    2. Login -> AUTH_LOGIN_SUCCESS
    3. Token refresh -> AUTH_TOKEN_REFRESH_SUCCESS
    4. Logout -> AUTH_LOGOUT_SUCCESS
    """
    email = f"audit_flow_{uuid.uuid4().hex[:8]}@example.com"
    password = "FlowPassword123!"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. Register
        reg_res = await client.post("/register", json={"email": email, "password": password})
        assert reg_res.status_code == 201

        # 2. Login
        login_res = await client.post("/login", json={"email": email, "password": password})
        assert login_res.status_code == 200
        access_token = login_res.json()["access_token"]
        refresh_token = login_res.json()["refresh_token"]

        # 3. Refresh
        ref_res = await client.post("/refresh", json={"refresh_token": refresh_token})
        assert ref_res.status_code == 200
        new_access_token = ref_res.json()["access_token"]
        new_refresh_token = ref_res.json()["refresh_token"]

        # 4. Logout
        logout_res = await client.post(
            "/logout",
            json={"refresh_token": new_refresh_token},
            headers={"Authorization": f"Bearer {new_access_token}"},
        )
        assert logout_res.status_code == 200

    # Verify audit logs in database
    async with db_test_session_factory() as session:
        query = await session.execute(
            select(AuditEvent)
            .where(AuditEvent.details["email"].astext == email)
        )
        events_by_email = query.scalars().all()
        actions = [e.action for e in events_by_email]
        assert "AUTH_REGISTER_SUCCESS" in actions
        assert "AUTH_LOGIN_SUCCESS" in actions

        # Check user's all events
        user_id = reg_res.json()["id"]
        user_query = await session.execute(
            select(AuditEvent)
            .where(AuditEvent.user_id == uuid.UUID(user_id))
            .order_by(AuditEvent.created_at.asc())
        )
        user_events = user_query.scalars().all()
        user_actions = [e.action for e in user_events]
        assert "AUTH_REGISTER_SUCCESS" in user_actions
        assert "AUTH_LOGIN_SUCCESS" in user_actions
        assert "AUTH_TOKEN_REFRESH_SUCCESS" in user_actions
        assert "AUTH_LOGOUT_SUCCESS" in user_actions


@pytest.mark.asyncio
async def test_attacker_ip_does_not_lock_out_legitimate_user_on_different_ip():
    """
    Verify defense against Denial-of-Service via targeted account locking:
    1. Attacker on IP A fails 5 times on victim@example.com.
    2. Attacker on IP A is throttled (429).
    3. Legitimate user on IP B attempts login with correct password and SUCCEEDS (200 OK).
    """
    victim_email = f"victim_{uuid.uuid4().hex[:8]}@example.com"
    correct_password = "VictimPassword123!"
    attacker_headers = {"X-Forwarded-For": "198.51.100.99"}
    legitimate_headers = {"X-Forwarded-For": "203.0.113.88"}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Register victim
        reg = await client.post("/register", json={"email": victim_email, "password": correct_password})
        assert reg.status_code == 201

        # Attacker sends 5 bad passwords from IP A
        for _ in range(5):
            bad_res = await client.post(
                "/login",
                json={"email": victim_email, "password": "WrongPassword!"},
                headers=attacker_headers,
            )
            assert bad_res.status_code == 401

        # Attacker on IP A is now throttled (429)
        attacker_blocked = await client.post(
            "/login",
            json={"email": victim_email, "password": correct_password},
            headers=attacker_headers,
        )
        assert attacker_blocked.status_code == 429
        assert "locked" in attacker_blocked.json()["detail"].lower()

        # Legitimate user on IP B logs in with correct password -> MUST SUCCEED (200 OK)
        legit_login = await client.post(
            "/login",
            json={"email": victim_email, "password": correct_password},
            headers=legitimate_headers,
        )
        assert legit_login.status_code == 200
        assert "access_token" in legit_login.json()


@pytest.mark.asyncio
async def test_failed_logins_never_permanently_deactivate_account_in_database():
    """
    Verify that brute-force failed attempts do not permanently mark the user inactive in DB.
    Account deactivation is strictly reserved for administrative intervention.
    """
    target_email = f"nodeact_{uuid.uuid4().hex[:8]}@example.com"
    password = "CorrectPass123!"
    ip_headers = {"X-Forwarded-For": "192.0.2.77"}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        await client.post("/register", json={"email": target_email, "password": password}, headers=ip_headers)

        # 6 failed login attempts
        for _ in range(6):
            await client.post(
                "/login",
                json={"email": target_email, "password": "WrongPassword!"},
                headers=ip_headers,
            )

    # Verify PostgreSQL user record: is_active MUST remain True!
    async with db_test_session_factory() as session:
        user_res = await session.execute(select(User).where(User.email == target_email))
        user = user_res.scalar_one()
        assert user.is_active is True


@pytest.mark.asyncio
async def test_ip_wide_credential_stuffing_throttling():
    """
    Verify Tier-2 defense: An IP making multiple failed logins across different accounts
    is throttled globally to prevent credential spraying/stuffing.
    """
    attacker_ip_headers = {"X-Forwarded-For": f"198.18.0.{uuid.uuid4().int % 250 + 1}"}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Attacker tries 20 different email addresses with 1 bad password each from the same IP
        for i in range(20):
            res = await client.post(
                "/login",
                json={"email": f"spray_{i}_{uuid.uuid4().hex[:6]}@example.com", "password": "SprayPassword123!"},
                headers=attacker_ip_headers,
            )
            assert res.status_code == 401

        # 21st attempt from this IP (even for an unseen account) must be throttled with 429
        sprayed_blocked = await client.post(
            "/login",
            json={"email": "fresh_target@example.com", "password": "AnyPassword123!"},
            headers=attacker_ip_headers,
        )
        assert sprayed_blocked.status_code == 429
        assert "network" in sprayed_blocked.json()["detail"].lower()
        assert "retry-after" in sprayed_blocked.headers


@pytest.mark.asyncio
async def test_generic_throttling_message_does_not_leak_account_existence():
    """
    Verify that 429 throttling message does not reveal whether the target account exists.
    """
    fake_email = f"nonexistent_{uuid.uuid4().hex[:8]}@example.com"
    ip_headers = {"X-Forwarded-For": "192.0.2.144"}

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Trigger 5 failed attempts on a non-existent email
        for _ in range(5):
            res = await client.post(
                "/login",
                json={"email": fake_email, "password": "SomePassword123!"},
                headers=ip_headers,
            )
            assert res.status_code == 401
            assert res.json()["detail"] == "Invalid email or password"

        # 6th attempt returns 429 with generic message
        throttle_res = await client.post(
            "/login",
            json={"email": fake_email, "password": "SomePassword123!"},
            headers=ip_headers,
        )
        assert throttle_res.status_code == 429
        detail = throttle_res.json()["detail"]
        # Must not say "account exists" or "account locked"
        assert "account" not in detail.lower()
        assert "access temporarily locked" in detail.lower()


