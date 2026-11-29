import pytest
import uuid
from httpx import ASGITransport, AsyncClient
from sqlalchemy import select

from tests.conftest import db_test_session_factory
from app.main import app
from app.models import AuditEvent, User


@pytest.mark.asyncio
async def test_successful_registration():
    """Verify that a user can register with valid credentials, receiving 201 Created."""
    unique_email = f"user_{uuid.uuid4().hex[:8]}@example.com"
    payload = {
        "email": unique_email,
        "password": "SecurePassword123!",
        "full_name": "Test User",
    }

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/register", json=payload)

    assert response.status_code == 201
    data = response.json()
    assert data["email"] == unique_email
    assert data["full_name"] == "Test User"
    assert data["is_active"] is True
    assert "user" in data["roles"]
    assert "password" not in data
    assert "hashed_password" not in data

    # Verify directly in the database that password is stored as Argon2id hash, not plain text
    async with db_test_session_factory() as session:
        query = await session.execute(select(User).where(User.email == unique_email))
        db_user = query.scalar_one_or_none()
        assert db_user is not None
        assert db_user.hashed_password.startswith("$argon2id$")
        assert "SecurePassword123!" not in db_user.hashed_password


@pytest.mark.asyncio
async def test_duplicate_email_registration():
    """Verify that attempting to register with an existing email returns 409 Conflict."""
    unique_email = f"dup_{uuid.uuid4().hex[:8]}@example.com"
    payload = {
        "email": unique_email,
        "password": "SecurePassword123!",
        "full_name": "Initial User",
    }

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # First registration
        res1 = await client.post("/register", json=payload)
        assert res1.status_code == 201

        # Second registration with identical email
        res2 = await client.post("/register", json=payload)
        assert res2.status_code == 409
        assert "already registered" in res2.json()["detail"]


@pytest.mark.asyncio
async def test_invalid_email_registration():
    """Verify that malformed email strings are rejected with 422 Unprocessable Entity."""
    payload = {
        "email": "not-an-email",
        "password": "SecurePassword123!",
        "full_name": "Invalid Email",
    }

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/register", json=payload)

    assert response.status_code == 422


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "weak_password,reason",
    [
        ("short1!", "Password must be at least 8 characters long."),
        ("nocapitals123!", "Password must contain at least one uppercase letter."),
        ("NOLOWERCASE123!", "Password must contain at least one lowercase letter."),
        ("NoDigitsHere!", "Password must contain at least one digit."),
        ("NoSpecialChar123", "Password must contain at least one special character."),
    ],
)
async def test_weak_password_registration(weak_password, reason):
    """Verify that passwords failing complexity rules are rejected with 422 and a helpful message."""
    payload = {
        "email": f"weak_{uuid.uuid4().hex[:6]}@example.com",
        "password": weak_password,
        "full_name": "Weak Pass User",
    }

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post("/register", json=payload)

    assert response.status_code == 422
    response_text = response.text
    assert reason in response_text


@pytest.mark.asyncio
async def test_successful_login():
    """Verify that a registered user can log in successfully with valid credentials."""
    email = f"login_{uuid.uuid4().hex[:8]}@example.com"
    password = "CorrectPassword123!"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # Register user first
        reg_res = await client.post(
            "/register",
            json={"email": email, "password": password, "full_name": "Login User"},
        )
        assert reg_res.status_code == 201

        # Perform login
        login_res = await client.post(
            "/login",
            json={"email": email, "password": password},
        )
        assert login_res.status_code == 200
        data = login_res.json()
        assert data["message"] == "Login successful"
        assert data["email"] == email
        assert "user_id" in data


@pytest.mark.asyncio
async def test_incorrect_credentials_unknown_email():
    """Verify that an unknown email returns 401 with generic error message."""
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        response = await client.post(
            "/login",
            json={"email": "nonexistent_user_99@example.com", "password": "AnyPassword123!"},
        )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid email or password"


@pytest.mark.asyncio
async def test_incorrect_credentials_wrong_password():
    """Verify that a wrong password returns the exact same 401 generic error as an unknown email."""
    email = f"wrongpass_{uuid.uuid4().hex[:8]}@example.com"
    correct_password = "CorrectPassword123!"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        reg_res = await client.post(
            "/register",
            json={"email": email, "password": correct_password},
        )
        assert reg_res.status_code == 201

        # Attempt login with incorrect password
        response = await client.post(
            "/login",
            json={"email": email, "password": "WrongPassword123!"},
        )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid email or password"


@pytest.mark.asyncio
async def test_audit_logging_and_no_plain_passwords():
    """Verify that audit events are recorded and never contain plaintext passwords."""
    email = f"audit_{uuid.uuid4().hex[:8]}@example.com"
    password = "AuditPassword123!"

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        await client.post("/register", json={"email": email, "password": password})
        await client.post("/login", json={"email": email, "password": password})
        await client.post("/login", json={"email": email, "password": "BadPassword123!"})

    async with db_test_session_factory() as session:
        query = await session.execute(
            select(AuditEvent).order_by(AuditEvent.created_at.desc()).limit(10)
        )
        events = query.scalars().all()
        assert len(events) >= 3

        for event in events:
            # Check JSON details
            if event.details:
                details_str = str(event.details)
                assert password not in details_str
                assert "BadPassword123!" not in details_str
