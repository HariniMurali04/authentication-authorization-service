import uuid
from datetime import datetime, timedelta, timezone
import pytest
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from app.main import app
from app.models import ApiKey
from app.security import hash_token
from tests.conftest import db_test_session_factory


async def register_and_get_user_token(email: str, password: str = "SecurePass123!") -> tuple[str, str]:
    """Helper to register and login a user, returning (user_id, access_token)."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        reg_res = await client.post(
            "/register",
            json={"email": email, "password": password, "full_name": "API Key Owner"},
        )
        assert reg_res.status_code == 201
        user_id = reg_res.json()["id"]

        login_res = await client.post("/login", json={"email": email, "password": password})
        assert login_res.status_code == 200
        return user_id, login_res.json()["access_token"]


@pytest.mark.asyncio
async def test_create_and_list_api_keys():
    """
    Verify API key generation:
    1. Raw secret_key is returned ONCE on creation.
    2. Raw secret_key is NEVER stored in PostgreSQL (stored as SHA-256).
    3. GET /api-keys lists keys with prefix and metadata, omitting the raw secret.
    """
    email = f"ak_owner_{uuid.uuid4().hex[:8]}@example.com"
    _, token = await register_and_get_user_token(email)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. Create API Key
        create_res = await client.post(
            "/api-keys",
            json={
                "name": "Production Ingestion Key",
                "scopes": ["read:data", "write:events"],
                "expires_in_days": 30,
            },
            headers={"Authorization": f"Bearer {token}"},
        )
        assert create_res.status_code == 201
        data = create_res.json()
        assert "secret_key" in data
        raw_key = data["secret_key"]
        prefix = data["prefix"]
        key_id = data["id"]
        assert raw_key.startswith("ak_live_")
        assert prefix == raw_key[:12]

        # 2. Check Database: Verify raw key is NEVER stored
        async with db_test_session_factory() as session:
            result = await session.execute(select(ApiKey).where(ApiKey.id == uuid.UUID(key_id)))
            db_record = result.scalar_one()
            assert db_record.hashed_key == hash_token(raw_key)
            assert raw_key not in db_record.hashed_key
            assert len(db_record.hashed_key) == 64

        # 3. List API Keys: Verify raw key is NOT present in list
        list_res = await client.get("/api-keys", headers={"Authorization": f"Bearer {token}"})
        assert list_res.status_code == 200
        keys_list = list_res.json()
        assert len(keys_list) >= 1
        listed_key = next(k for k in keys_list if k["id"] == key_id)
        assert listed_key["prefix"] == prefix
        assert "secret_key" not in listed_key
        assert "hashed_key" not in listed_key


@pytest.mark.asyncio
async def test_valid_api_key_access():
    """Verify that a valid API key with required scopes grants access via X-API-Key header."""
    email = f"ak_valid_{uuid.uuid4().hex[:8]}@example.com"
    _, token = await register_and_get_user_token(email)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Create key with 'read:data' scope
        create_res = await client.post(
            "/api-keys",
            json={"name": "Data Reader", "scopes": ["read:data"]},
            headers={"Authorization": f"Bearer {token}"},
        )
        raw_key = create_res.json()["secret_key"]

        # Call protected endpoint requiring 'read:data'
        service_res = await client.get("/service/data", headers={"X-API-Key": raw_key})
        assert service_res.status_code == 200
        assert service_res.json()["message"] == "Access granted to secure service data"

        # Call ping endpoint requiring any valid key
        ping_res = await client.get("/service/ping", headers={"X-API-Key": raw_key})
        assert ping_res.status_code == 200
        assert ping_res.json()["status"] == "ok"


@pytest.mark.asyncio
async def test_invalid_api_key_rejected():
    """Verify that an unrecognized API key is rejected with 401 Unauthorized."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.get(
            "/service/data",
            headers={"X-API-Key": "ak_live_completely_fabricated_key_999"},
        )

    assert response.status_code == 401
    assert "invalid api key" in response.json()["detail"].lower()


@pytest.mark.asyncio
async def test_insufficient_scope_api_key_rejected():
    """Verify that an API key lacking the required scope is rejected with 403 Forbidden."""
    email = f"ak_scope_{uuid.uuid4().hex[:8]}@example.com"
    _, token = await register_and_get_user_token(email)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Create key with 'write:orders' only (lacks 'read:data')
        create_res = await client.post(
            "/api-keys",
            json={"name": "Orders Only", "scopes": ["write:orders"]},
            headers={"Authorization": f"Bearer {token}"},
        )
        raw_key = create_res.json()["secret_key"]

        # Call endpoint requiring 'read:data'
        response = await client.get("/service/data", headers={"X-API-Key": raw_key})

    assert response.status_code == 403
    assert "insufficient scope" in response.json()["detail"].lower()


@pytest.mark.asyncio
async def test_expired_api_key_rejected():
    """Verify that an expired API key is rejected with 401 Unauthorized."""
    email = f"ak_exp_{uuid.uuid4().hex[:8]}@example.com"
    user_id, token = await register_and_get_user_token(email)

    # Manually create an expired API key in DB
    raw_key = f"ak_live_expired_{uuid.uuid4().hex[:16]}"
    hashed_key = hash_token(raw_key)
    past_expiry = datetime.now(timezone.utc) - timedelta(days=1)

    async with db_test_session_factory() as session:
        expired_key = ApiKey(
            user_id=uuid.UUID(user_id),
            name="Expired Key",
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
async def test_revoked_api_key_stops_working():
    """Verify that revoking an API key immediately causes it to be rejected with 401."""
    email = f"ak_rev_{uuid.uuid4().hex[:8]}@example.com"
    _, token = await register_and_get_user_token(email)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 1. Create Key
        create_res = await client.post(
            "/api-keys",
            json={"name": "Temporary Worker Key", "scopes": ["read:data"]},
            headers={"Authorization": f"Bearer {token}"},
        )
        raw_key = create_res.json()["secret_key"]
        key_id = create_res.json()["id"]

        # 2. Key works before revocation
        res1 = await client.get("/service/data", headers={"X-API-Key": raw_key})
        assert res1.status_code == 200

        # 3. Revoke Key
        del_res = await client.delete(
            f"/api-keys/{key_id}",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert del_res.status_code == 200
        assert "revoked" in del_res.json()["message"].lower()

        # 4. Key is rejected immediately after revocation
        res2 = await client.get("/service/data", headers={"X-API-Key": raw_key})
        assert res2.status_code == 401
        assert "revoked" in res2.json()["detail"].lower()
