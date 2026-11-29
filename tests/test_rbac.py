import uuid
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.main import app
from app.models import Role, User
from app.routers.admin import get_or_create_role
from tests.conftest import db_test_session_factory


async def create_user_with_role(email: str, password: str, role_name: str) -> dict:
    """Helper to create a test user with a specific role directly in the database."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Register user
        reg_res = await client.post(
            "/register",
            json={"email": email, "password": password, "full_name": f"{role_name} User"},
        )
        assert reg_res.status_code == 201
        user_id = reg_res.json()["id"]

    if role_name != "user":
        async with db_test_session_factory() as session:
            result = await session.execute(select(User).where(User.id == uuid.UUID(user_id)))
            user = result.scalar_one()
            role = await get_or_create_role(session, role_name)
            user.roles.append(role)
            await session.commit()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        login_res = await client.post("/login", json={"email": email, "password": password})
        assert login_res.status_code == 200
        return {
            "id": user_id,
            "email": email,
            "access_token": login_res.json()["access_token"],
        }


@pytest.mark.asyncio
async def test_unauthenticated_request_to_admin_endpoint_returns_401():
    """Verify that accessing admin endpoints without authentication returns 401 Unauthorized."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get("/admin/users")

    assert response.status_code == 401
    assert "missing bearer token" in response.json()["detail"].lower()


@pytest.mark.asyncio
async def test_normal_user_denied_admin_endpoints_returns_403():
    """Verify that an authenticated user lacking the 'admin' role receives 403 Forbidden."""
    normal_email = f"user_{uuid.uuid4().hex[:8]}@example.com"
    user_info = await create_user_with_role(normal_email, "NormalPass123!", "user")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get(
            "/admin/users",
            headers={"Authorization": f"Bearer {user_info['access_token']}"},
        )

    assert response.status_code == 403
    assert "admin" in response.json()["detail"].lower()


@pytest.mark.asyncio
async def test_admin_can_list_users():
    """Verify that an authenticated admin can successfully retrieve the user list."""
    admin_email = f"admin_{uuid.uuid4().hex[:8]}@example.com"
    admin_info = await create_user_with_role(admin_email, "AdminPass123!", "admin")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get(
            "/admin/users",
            headers={"Authorization": f"Bearer {admin_info['access_token']}"},
        )

    assert response.status_code == 200
    data = response.json()
    assert "items" in data
    assert data["total"] >= 1
    assert any(item["email"] == admin_email for item in data["items"])


@pytest.mark.asyncio
async def test_normal_user_cannot_assign_roles():
    """Verify that normal users cannot invoke role management endpoints (403 Forbidden)."""
    user_email = f"user_{uuid.uuid4().hex[:8]}@example.com"
    target_email = f"target_{uuid.uuid4().hex[:8]}@example.com"

    user_info = await create_user_with_role(user_email, "UserPass123!", "user")
    target_info = await create_user_with_role(target_email, "TargetPass123!", "user")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post(
            f"/admin/users/{target_info['id']}/roles",
            json={"role_name": "admin"},
            headers={"Authorization": f"Bearer {user_info['access_token']}"},
        )

    assert response.status_code == 403


@pytest.mark.asyncio
async def test_admin_assign_and_remove_role_with_safe_reflection():
    """
    Verify complete role modification lifecycle:
    1. Admin assigns 'service' role to a user -> 200 OK.
    2. Admin assigns 'admin' role to the user -> user now has admin role.
    3. User can now access /admin/users.
    4. Admin removes 'admin' role -> 200 OK.
    5. User is immediately rejected with 403 when trying to access /admin/users again!
    """
    admin_email = f"adm_{uuid.uuid4().hex[:8]}@example.com"
    target_email = f"promoted_{uuid.uuid4().hex[:8]}@example.com"

    admin_info = await create_user_with_role(admin_email, "AdminPass123!", "admin")
    target_info = await create_user_with_role(target_email, "TargetPass123!", "user")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Step 1: Assign 'service' role
        res1 = await client.post(
            f"/admin/users/{target_info['id']}/roles",
            json={"role_name": "service"},
            headers={"Authorization": f"Bearer {admin_info['access_token']}"},
        )
        assert res1.status_code == 200
        assert "service" in res1.json()["roles"]

        # Step 2: Assign 'admin' role
        res2 = await client.post(
            f"/admin/users/{target_info['id']}/roles",
            json={"role_name": "admin"},
            headers={"Authorization": f"Bearer {admin_info['access_token']}"},
        )
        assert res2.status_code == 200
        assert "admin" in res2.json()["roles"]

        # Step 3: Target user accesses /admin/users -> 200 OK
        access_res = await client.get(
            "/admin/users",
            headers={"Authorization": f"Bearer {target_info['access_token']}"},
        )
        assert access_res.status_code == 200

        # Step 4: Admin removes 'admin' role
        del_res = await client.delete(
            f"/admin/users/{target_info['id']}/roles/admin",
            headers={"Authorization": f"Bearer {admin_info['access_token']}"},
        )
        assert del_res.status_code == 200
        assert "admin" not in del_res.json()["roles"]

        # Step 5: Immediate reflection check: Target user calls /admin/users -> 403 Forbidden!
        subsequent_res = await client.get(
            "/admin/users",
            headers={"Authorization": f"Bearer {target_info['access_token']}"},
        )
        assert subsequent_res.status_code == 403


@pytest.mark.asyncio
async def test_admin_disable_user_account():
    """
    Verify account disabling:
    1. Admin disables user account via PATCH /admin/users/{id}/disable -> 200 OK.
    2. Target user's subsequent request to /me is rejected with 401 'User account is deactivated'.
    3. Target user login attempts are rejected with 401 'Account is deactivated'.
    """
    admin_email = f"adm_dis_{uuid.uuid4().hex[:8]}@example.com"
    target_email = f"to_disable_{uuid.uuid4().hex[:8]}@example.com"

    admin_info = await create_user_with_role(admin_email, "AdminPass123!", "admin")
    target_info = await create_user_with_role(target_email, "TargetPass123!", "user")

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Disable target account
        disable_res = await client.patch(
            f"/admin/users/{target_info['id']}/disable",
            headers={"Authorization": f"Bearer {admin_info['access_token']}"},
        )
        assert disable_res.status_code == 200
        assert disable_res.json()["is_active"] is False

        # Target user tries calling /me with their existing token -> 401 Deactivated
        me_res = await client.get(
            "/me",
            headers={"Authorization": f"Bearer {target_info['access_token']}"},
        )
        assert me_res.status_code == 401
        assert "deactivated" in me_res.json()["detail"].lower()

        # Target user attempts logging in again -> 401 Deactivated
        login_res = await client.post(
            "/login",
            json={"email": target_email, "password": "TargetPass123!"},
        )
        assert login_res.status_code == 401
        assert "deactivated" in login_res.json()["detail"].lower()
