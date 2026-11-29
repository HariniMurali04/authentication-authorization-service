# Authentication & Authorization Microservice (AuthService)

[![CI / Security Pipeline](https://github.com/harinimurali/auth-service/actions/workflows/ci.yml/badge.svg)](https://github.com/harinimurali/auth-service/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%20%7C%203.14-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg)](https://fastapi.tiangolo.com)
[![Security: Bandit](https://img.shields.io/badge/security-bandit%20clean-green.svg)](https://github.com/PyCQA/bandit)
[![Dependencies: Audited](https://img.shields.io/badge/pip--audit-0%20CVEs-green.svg)](https://pypi.org/project/pip-audit/)

A production-conscious, reusable identity, access management (IAM), and machine-to-machine (M2M) token authority built with **Python**, **FastAPI**, **PostgreSQL**, and **Redis**.

---

## 1. System Architecture

```mermaid
graph TD
    Client["Clients & External Consumers (SPA, Mobile, Microservices)"]
    Gateway["FastAPI Gateway Layer (CORS, Security Headers, Rate Limiting)"]
    AuthN["Authentication Engine (Argon2id Hasher, Timing Defense)"]
    TokenMgr["Token Engine (RS256 Asymmetric Signer, Rotation Manager)"]
    RBAC["Authorization Engine (RBAC Dependency, Live DB Role Guard)"]
    APIKeys["M2M Key Manager (SHA-256 Hasher, Scopes Evaluator)"]
    PG[("PostgreSQL 16 (Persistent Store: Users, Roles, Keys, Audit Events)")]
    RD[("Redis 7 (Transient Store: JTI Blacklist, Rate Limits, Lockout)")]

    Client -->|HTTPS / REST API| Gateway
    Gateway --> AuthN
    Gateway --> TokenMgr
    Gateway --> RBAC
    Gateway --> APIKeys

    AuthN -->|Query & Persist Users| PG
    AuthN -->|Check & Record Failures| RD
    TokenMgr -->|Lock & Rotate Session Families| PG
    TokenMgr -->|Query JTI Blacklist| RD
    RBAC -->|Evaluate Live User Roles| PG
    APIKeys -->|Validate SHA-256 Digest| PG
```

---

## 2. Key Features

- **Argon2id Memory-Hard Hashing:** State-of-the-art password defense ($m=65536\text{ KiB}, t=3, p=4$) against GPU and ASIC attacks.
- **Timing & Enumeration Mitigation:** Constant-time dummy verification when an email is not found ensures identical latency between valid and invalid usernames.
- **Asymmetric RS256 JWTs:** Private key signs tokens; public key verifies signatures, enabling zero-trust downstream microservice verification.
- **Refresh Token Rotation (RTR) & Reuse Detection:** Every refresh invalidates the used token. If an already-used token is presented again, the service revokes the entire session family.
- **Redis JTI Blacklist:** Immediate, stateless logout by blacklisting the access token's `jti` in Redis with TTL matching remaining token lifespan.
- **Role-Based Access Control (RBAC):** Native support for `user`, `admin`, and `service` roles with live PostgreSQL reflection on administrative actions.
- **Machine-to-Machine API Keys:** High-entropy random API keys (`ak_live_...`) hashed with SHA-256. Raw secrets are shown strictly once.
- **Brute-Force & Account Lockout:** Redis tracks failed attempts per account and IP; 5 consecutive failures triggers a 300-second lockout (`HTTP 429`).
- **Defensive Security Headers:** Middleware attaches `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `X-XSS-Protection: 1; mode=block`, and `Referrer-Policy: strict-origin-when-cross-origin`.
- **Tamper-Evident Audit Logging:** Immutable security audit logging for all authentication events, role changes, and key lifecycles.

---

## 3. Tech Stack

- **Framework:** FastAPI (Python 3.12+)
- **Database:** PostgreSQL 16 (Async SQLAlchemy 2.0 & `asyncpg`, with `NullPool` test isolation)
- **Migrations:** Alembic (Asynchronous migration environment)
- **Transient Memory Store:** Redis 7 (`redis.asyncio`)
- **Password Hasher:** `argon2-cffi`
- **Cryptography & JWT:** `PyJWT` & `cryptography`
- **Validation:** Pydantic v2 & `pydantic-settings`
- **Test Suite:** `pytest`, `pytest-asyncio`, `httpx` (57 tests passing)
- **Containerization:** Docker & Docker Compose
- **Security Scanners:** Bandit, pip-audit

---

## 4. Environment Variables

Configure these settings in `.env` (use `.env.example` as a template):

| Variable | Description | Default / Example |
| :--- | :--- | :--- |
| `ENVIRONMENT` | Runtime environment (`development`, `test`, `production`) | `development` |
| `DEBUG` | Enable debug mode / SQL echo | `True` |
| `APP_NAME` | Service title for OpenAPI / Swagger | `AuthService` |
| `APP_PORT` | Port exposed by service | `8000` (or `8001` with Docker Compose) |
| `POSTGRES_USER` | PostgreSQL superuser | `postgres` |
| `POSTGRES_PASSWORD` | PostgreSQL password | `your_secure_password` |
| `POSTGRES_HOST` | PostgreSQL host | `localhost` (or `db` inside Docker network) |
| `POSTGRES_PORT` | PostgreSQL port | `5432` |
| `POSTGRES_DB` | PostgreSQL database name | `auth_db` |
| `DATABASE_URL` | Async SQLAlchemy connection URL | `postgresql+asyncpg://postgres:...@localhost:5432/auth_db` |
| `SYNC_DATABASE_URL` | Sync connection URL for Alembic | `postgresql+psycopg2://postgres:...@localhost:5432/auth_db` |
| `REDIS_URL` | Redis connection URL | `redis://localhost:6379/0` (or `redis://redis:6379/0`) |
| `JWT_ALGORITHM` | Token signing algorithm | `RS256` |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Access token lifespan | `15` |
| `REFRESH_TOKEN_EXPIRE_DAYS` | Refresh token lifespan | `7` |
| `JWT_PRIVATE_KEY_PATH` | Path to RSA private key PEM file | `certs/private_key.pem` |
| `JWT_PUBLIC_KEY_PATH` | Path to RSA public key PEM file | `certs/public_key.pem` |
| `ALLOWED_ORIGINS` | Permitted CORS origins (JSON array or comma-separated) | `["http://localhost:3000","http://localhost:8000"]` |

---

## 5. Local Setup Instructions

### Prerequisites
- Python 3.12+ (or 3.14)
- Docker & Docker Compose
- Git

### Step 1: Clone Repository & Create Virtual Environment
```bash
git clone https://github.com/harinimurali/auth-service.git
cd auth-service

# Create virtual environment
python -m venv .venv

# Activate virtual environment
# Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# Linux/macOS:
source .venv/bin/activate
```

### Step 2: Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 3: Configure Environment
```bash
cp .env.example .env
```
*(Review and edit `.env` to match your local credentials)*

### Step 4: Start Infrastructure (PostgreSQL & Redis)
```bash
docker compose up -d db redis
```

### Step 5: Run Database Migrations
```bash
alembic upgrade head
```

### Step 6: Start Development Server
```bash
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
- Interactive Swagger UI: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
- Health Check: [http://127.0.0.1:8000/health](http://127.0.0.1:8000/health)

---

## 6. How to Run with Docker Compose

To start the full stack (FastAPI service + PostgreSQL + Redis) in isolated containers:

```bash
# Build and start all services
docker compose up -d

# View running container status
docker compose ps

# View service logs
docker compose logs -f app
```
- App is accessible at: [http://localhost:8001/docs](http://localhost:8001/docs)
- Health check: [http://localhost:8001/health](http://localhost:8001/health)

---

## 7. Example cURL Commands for Major Flows

### 1. User Registration (`POST /register`)
```bash
curl -X POST http://localhost:8000/register \
  -H "Content-Type: application/json" \
  -d '{
    "email": "jane@example.com",
    "password": "StrongPassword123!",
    "full_name": "Jane Doe"
  }'
```

### 2. User Login (`POST /login`)
```bash
curl -X POST http://localhost:8000/login \
  -H "Content-Type: application/json" \
  -d '{
    "email": "jane@example.com",
    "password": "StrongPassword123!"
  }'
```
*Response contains `access_token` and `refresh_token`.*

### 3. Access Protected User Profile (`GET /me`)
```bash
curl -X GET http://localhost:8000/me \
  -H "Authorization: Bearer <ACCESS_TOKEN>"
```

### 4. Refresh Token Rotation (`POST /refresh`)
```bash
curl -X POST http://localhost:8000/refresh \
  -H "Content-Type: application/json" \
  -d '{
    "refresh_token": "<REFRESH_TOKEN>"
  }'
```

### 5. Logout & Invalidate Session (`POST /logout`)
```bash
curl -X POST http://localhost:8000/logout \
  -H "Authorization: Bearer <ACCESS_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{
    "refresh_token": "<REFRESH_TOKEN>"
  }'
```

### 6. Admin: List All Users (`GET /admin/users`)
```bash
curl -X GET "http://localhost:8000/admin/users?page=1&limit=20" \
  -H "Authorization: Bearer <ADMIN_ACCESS_TOKEN>"
```

### 7. Admin: Assign Role (`POST /admin/users/{user_id}/roles`)
```bash
curl -X POST http://localhost:8000/admin/users/<USER_UUID>/roles \
  -H "Authorization: Bearer <ADMIN_ACCESS_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{
    "role_name": "admin"
  }'
```

### 8. Admin: Disable User Account (`PATCH /admin/users/{user_id}/disable`)
```bash
curl -X PATCH http://localhost:8000/admin/users/<USER_UUID>/disable \
  -H "Authorization: Bearer <ADMIN_ACCESS_TOKEN>"
```

### 9. Admin: View Audit Trail Logs (`GET /admin/audit-events`)
```bash
curl -X GET "http://localhost:8000/admin/audit-events?action=AUTH_LOGIN_SUCCESS" \
  -H "Authorization: Bearer <ADMIN_ACCESS_TOKEN>"
```

### 10. Create Machine-to-Machine API Key (`POST /api-keys`)
```bash
curl -X POST http://localhost:8000/api-keys \
  -H "Authorization: Bearer <ACCESS_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "ETL Ingestion Pipeline",
    "scopes": ["read:data"],
    "expires_in_days": 90
  }'
```

### 11. Authenticate with API Key (`GET /service/data`)
```bash
curl -X GET http://localhost:8000/service/data \
  -H "X-API-Key: <RAW_API_KEY>"
```

### 12. Revoke API Key (`DELETE /api-keys/{key_id}`)
```bash
curl -X DELETE http://localhost:8000/api-keys/<API_KEY_UUID> \
  -H "Authorization: Bearer <ACCESS_TOKEN>"
```

---

## 8. Testing & Security Scanning

### Run Complete Pytest Suite
```bash
pytest -v
```

### Run Static Security Scanner (Bandit)
```bash
bandit -r app
```

### Run Dependency Vulnerability Audit (pip-audit)
```bash
pip-audit
```

---

## 9. Security Notes and Honest Limitations

In accordance with transparent engineering practices, here are architectural boundaries and intentional limitations of this microservice:

1. **TLS / HTTPS Termination:**
   - This service runs HTTP directly on port 8000. In production architectures, TLS/HTTPS must be terminated at an API Gateway, Ingress Controller (e.g. NGINX, Traefik), or Cloud Load Balancer (AWS ALB / GCP Cloud Armor). Transport layer encryption is required so bearer tokens are never exposed in plaintext over public networks.
2. **Email Delivery & Verification:**
   - The user model contains an `is_verified` boolean flag. Sending actual transactional verification emails requires an external SMTP server or email API provider (e.g., SendGrid, AWS SES, Resend), which is out of scope for this core microservice.
3. **Multi-Factor Authentication (MFA / 2FA):**
   - The current service relies on password + RS256 token authentication. Time-based One-Time Password (TOTP via RFC 6238 / Google Authenticator) or WebAuthn/FIDO2 keys are not yet implemented.
4. **Key Management in Distributed Production:**
   - RSA private keys in development are read from local files (`certs/private_key.pem`). In production Kubernetes or cloud environments, private keys should be injected via a dedicated secrets manager (HashiCorp Vault, AWS Secrets Manager, or GCP Secret Manager).
