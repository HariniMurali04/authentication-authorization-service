# Authentication & Authorization Microservice (AuthService)

[![CI / Security Pipeline](https://github.com/HariniMurali04/authentication-authorization-service/actions/workflows/ci.yml/badge.svg)](https://github.com/HariniMurali04/authentication-authorization-service/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%20%7C%203.14-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115+-009688.svg)](https://fastapi.tiangolo.com)
[![Security: Bandit](https://img.shields.io/badge/security-bandit%20clean-green.svg)](https://github.com/PyCQA/bandit)
[![Dependencies: Audited](https://img.shields.io/badge/pip--audit-0%20CVEs-green.svg)](https://pypi.org/project/pip-audit/)

A production-conscious, reusable identity, access management (IAM), and machine-to-machine (M2M) token authority built with **Python**, **FastAPI**, **PostgreSQL 16**, and **Redis 7**.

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
    RD[("Redis 7 (Transient Store: Revocation Blacklist, Rate Limits, Lockout)")]

    Client -->|HTTPS / REST API| Gateway
    Gateway --> AuthN
    Gateway --> TokenMgr
    Gateway --> RBAC
    Gateway --> APIKeys

    AuthN -->|Query & Persist Users| PG
    AuthN -->|Check & Record Failures| RD
    TokenMgr -->|Lock & Rotate Session Families| PG
    TokenMgr -->|Query JTI Revocation Blacklist| RD
    RBAC -->|Evaluate Live User Roles| PG
    APIKeys -->|Validate SHA-256 Digest| PG
```

---

## 2. Key Features

- **Argon2id Memory-Hard Password Hashing:** Configured with OWASP-recommended parameters ($m=64\text{ MB}, t=3, p=4$) to resist GPU and ASIC cracking attacks.
- **Timing & Enumeration Mitigation:** Constant-time dummy verification ensures identical latency between registered and unregistered emails, preventing account enumeration.
- **Asymmetric RS256 JWT Access Tokens:** Minted using an RSA 2048-bit private key and verified via public key, enabling zero-trust signature verification by downstream microservices without exposing the private key.
- **Refresh Token Rotation (RTR) & Reuse Detection:** Every refresh cycle revokes the presented refresh token and issues a new pair. If an already-used token is submitted, the service detects a session hijack and revokes the entire session family atomically.
- **Redis-Backed Immediate Token Revocation:** On logout, the access token's unique identifier (`jti`) is written to Redis with a TTL matching its remaining lifetime. Subsequent requests presenting that access token are rejected immediately before its natural expiration.
- **Live Role-Based Access Control (RBAC):** Native support for `user`, `admin`, and `service` roles. Authorization checks query live PostgreSQL state, ensuring immediate revocation without waiting for token expiration.
- **Hashed Machine-to-Machine API Keys:** High-entropy random API keys (`ak_live_...`) with scope enforcement (`read:data`). Keys are stored exclusively as SHA-256 hashes; plaintext secrets are displayed strictly once upon creation.
- **Denial-of-Service-Resistant Brute-Force Throttling:** Multi-tier Redis protection:
  - **Tier 1:** Composite `(Client IP + Account)` throttling blocks attackers without locking out legitimate users on other devices/networks (preventing Denial of Service).
  - **Tier 2:** Global IP threshold blocks credential spraying across multiple accounts.
  - **Tier 3:** Distributed botnet cooldown defense.
  - **Zero Permanent Lockout:** Failed password attempts never alter `user.is_active` in the database.
- **Defensive HTTP Security Headers:** Enforces `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `X-XSS-Protection: 0` (modern OWASP standard), `Referrer-Policy: strict-origin-when-cross-origin`, and `Permissions-Policy`.
- **Dual-Context Content-Security-Policy (CSP):** Strict `default-src 'none'; frame-ancestors 'none'` for API and data endpoints; tailored CDN policy for Swagger UI (`/docs`) and ReDoc (`/redoc`).
- **Safe Conditional HSTS:** `Strict-Transport-Security` is omitted over plain HTTP to preserve local development, and automatically emitted under HTTPS or when `ENFORCE_HTTPS=True`.
- **Security Audit Logging:** Relational audit trail in PostgreSQL capturing critical identity and security lifecycle events with client IP and user-agent metadata.

---

## 3. Tech Stack

- **Framework:** FastAPI (Python 3.12+)
- **Database:** PostgreSQL 16 (Async SQLAlchemy 2.0 & `asyncpg`, with `NullPool` test isolation)
- **Migrations:** Alembic (Asynchronous migration environment)
- **Transient Memory Store:** Redis 7 (`redis.asyncio`)
- **Password Hasher:** `argon2-cffi`
- **Cryptography & JWT:** `PyJWT` & `cryptography` (RS256)
- **Validation & Settings:** Pydantic v2 & `pydantic-settings`
- **Testing:** `pytest`, `pytest-asyncio`, `httpx` (69 passing tests)
- **Containerization:** Docker & Docker Compose
- **Security Scanners:** Bandit (AST security), pip-audit (dependency CVE audit)

---

## 4. Environment Variables

Configure these settings in `.env` (use `.env.example` as a template):

| Variable | Description | Default / Example |
| :--- | :--- | :--- |
| `ENVIRONMENT` | Runtime environment (`development`, `test`, `production`) | `development` |
| `DEBUG` | Enable debug mode / SQL echo | `True` |
| `APP_NAME` | Service title for OpenAPI / Swagger | `AuthService` |
| `APP_PORT` | Port exposed by service | `8000` (or `8001` via Docker Compose) |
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
| `MAX_FAILED_LOGIN_ATTEMPTS` | Failed login limit per (Client IP + Account) pair before temporary lock | `5` |
| `LOCKOUT_DURATION_SECONDS` | Lockout duration for throttled client IP / account pair | `300` (5 minutes) |
| `IP_FAILED_LOGIN_THRESHOLD` | Threshold across all accounts per IP (stops credential spraying) | `20` |
| `IP_LOCKOUT_DURATION_SECONDS` | Lockout duration for offending network/IP | `900` (15 minutes) |
| `ACCOUNT_DISTRIBUTED_FAILURE_THRESHOLD` | Distributed botnet failure threshold across multiple IPs | `15` |
| `ACCOUNT_COOLDOWN_SECONDS` | Temporary cooldown duration for distributed botnet attempts | `15` |
| `RATE_LIMIT_LOGIN_PER_MINUTE` | General request rate limit for login endpoint | `100` |
| `RATE_LIMIT_REGISTER_PER_MINUTE` | General request rate limit for registration endpoint | `50` |
| `ENFORCE_HTTPS` | Force HSTS emission regardless of scheme (for strict SSL setups) | `False` |
| `HSTS_MAX_AGE` | HSTS cache duration in seconds | `31536000` (1 year) |
| `HSTS_INCLUDE_SUBDOMAINS` | Whether to include subdomains in HSTS policy | `True` |
| `HSTS_PRELOAD` | Whether to request HSTS browser preload list inclusion | `False` |

---

## 5. Local Setup Instructions

### Prerequisites
- Python 3.12+ (or 3.14)
- Docker & Docker Compose
- Git

### Step 1: Clone Repository & Create Virtual Environment
```bash
git clone https://github.com/HariniMurali04/authentication-authorization-service.git
cd authentication-authorization-service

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

### Step 4: Generate Ephemeral RSA Keypair (If Not Already Present)
```bash
mkdir -p certs
python -c "
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
with open('certs/private_key.pem', 'wb') as f:
    f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
with open('certs/public_key.pem', 'wb') as f:
    f.write(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
"
```

### Step 5: Start Infrastructure (PostgreSQL & Redis)
```bash
docker compose up -d db redis
```

### Step 6: Run Database Migrations
```bash
alembic upgrade head
```

### Step 7: Start Development Server
```bash
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
- Interactive Swagger UI: [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
- Interactive ReDoc: [http://127.0.0.1:8000/redoc](http://127.0.0.1:8000/redoc)
- Health Check: [http://127.0.0.1:8000/health](http://127.0.0.1:8000/health)

---

## 6. How to Run with Docker Compose

To start the complete multi-service stack (FastAPI app + PostgreSQL + Redis) in isolated containers:

```bash
# Build and start all services in the background
docker compose up -d

# View container status and health probes
docker compose ps

# Follow container logs
docker compose logs -f app
```
- App Swagger UI: [http://localhost:8001/docs](http://localhost:8001/docs)
- Health Check: [http://localhost:8001/health](http://localhost:8001/health)

*(Note: The host port is mapped to `8001:8000` via `${APP_HOST_PORT:-8001}` to avoid collisions with any existing local services running on port 8000).*

---

## 7. Example cURL Commands for Major Flows

All endpoints support both top-level and `/api/v1` prefixes (e.g. `/register` and `/api/v1/auth/register`).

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
*Response: HTTP 201 Created with sanitized user profile and default `user` role.*

### 2. User Login (`POST /login`)
```bash
curl -X POST http://localhost:8000/login \
  -H "Content-Type: application/json" \
  -d '{
    "email": "jane@example.com",
    "password": "StrongPassword123!"
  }'
```
*Response: HTTP 200 OK containing `access_token` (RS256 JWT, 15m) and `refresh_token` (opaque, 7d).*

### 3. Access Protected User Profile (`GET /me`)
```bash
curl -X GET http://localhost:8000/me \
  -H "Authorization: Bearer <ACCESS_TOKEN>"
```
*Response: HTTP 200 OK with authenticated user details, verified against live status in PostgreSQL and Redis revocation blacklist.*

### 4. Refresh Token Rotation (`POST /refresh`)
```bash
curl -X POST http://localhost:8000/refresh \
  -H "Content-Type: application/json" \
  -d '{
    "refresh_token": "<REFRESH_TOKEN>"
  }'
```
*Response: HTTP 200 OK with new access token and newly rotated refresh token.*

### 5. Immediate Token Revocation (`POST /logout`)
```bash
curl -X POST http://localhost:8000/logout \
  -H "Authorization: Bearer <ACCESS_TOKEN>" \
  -H "Content-Type: application/json" \
  -d '{
    "refresh_token": "<REFRESH_TOKEN>"
  }'
```
*Response: HTTP 200 OK. The access token's `jti` is blacklisted in Redis; subsequent attempts to use this access token return HTTP 401 Unauthorized.*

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
*Response: HTTP 200 OK. Sets `user.is_active = False` and revokes all active refresh tokens in PostgreSQL.*

### 9. Admin: View Security Audit Logs (`GET /admin/audit-events`)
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
    "name": "Data Ingestion Pipeline",
    "scopes": ["read:data"],
    "expires_in_days": 90
  }'
```
*Response: HTTP 201 Created containing the raw plaintext `secret_key` (displayed strictly once).*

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
*(69 unit and integration tests passing covering auth, tokens, RBAC, API keys, security headers, rate limiting, and audit logging).*

### Run Static Security Scanner (Bandit)
```bash
bandit -r app
```
*(AST-level security analysis checking for hardcoded credentials, insecure crypto, and injection flaws).*

### Run Dependency Vulnerability Audit (pip-audit)
```bash
pip-audit
```
*(Scans installed packages against the Open Source Vulnerability (OSV) database).*

---

## 9. Security Notes, Honest Limitations, and Future Improvements

In accordance with transparent engineering principles, the following architectural boundaries and intentional scope limitations are documented:

1. **TLS / HTTPS Termination & HSTS:**
   - This service runs on HTTP internally within Docker networks or local environments. In production, TLS/HTTPS must be terminated at an API Gateway, Ingress Controller (e.g. NGINX, Traefik), or Cloud Load Balancer (AWS ALB / GCP Cloud Armor).
   - **HSTS Safety:** `Strict-Transport-Security` is conditionally applied: it is omitted on plain HTTP requests so local development is never broken, and automatically emitted when HTTPS is detected (via `https://` scheme or `X-Forwarded-Proto: https`) or when `ENFORCE_HTTPS=True`.
2. **Denial-of-Service-Resistant Brute-Force Throttling:**
   - Instead of a single global counter locking the account across all IPs, throttling is enforced on a composite `(Client IP + Account)` pair. If an attacker repeatedly fails passwords on a victim's email, only the attacker's IP is throttled with HTTP 429; the legitimate user logging in from their trusted network remains unaffected. Failed attempts never alter `user.is_active` in PostgreSQL, preventing permanent account lockout.
3. **Security Audit Logging vs. Cryptographic Hash Chaining:**
   - Current audit logs are stored in a relational PostgreSQL table (`audit_events`). While the application exposes no modification or deletion endpoints, logs are **not cryptographically hash-chained** (i.e. no Merkle tree or `previous_hash` digest). Direct database alterations by a superuser cannot be mathematically detected.
   - *Future Improvement:* For high-compliance financial environments, either implement cryptographic hash chaining (with serialized locking tradeoffs) or stream logs to append-only cloud storage (AWS CloudWatch with Retention Lock or GCP Cloud Storage Bucket Lock).
4. **Email Delivery & Verification:**
   - The user model contains an `is_verified` boolean flag. Sending actual transactional verification emails requires an external SMTP server or email API provider (e.g., SendGrid, AWS SES, Resend), which is out of scope for this core microservice.
5. **Multi-Factor Authentication (MFA / 2FA):**
   - The current service relies on password + RS256 token authentication. Time-based One-Time Password (TOTP via RFC 6238 / Google Authenticator) or WebAuthn/FIDO2 keys are not yet implemented.
6. **Key Management in Distributed Production:**
   - RSA private keys in development are read from local files (`certs/private_key.pem`). In production Kubernetes or cloud environments, private keys should be injected via a dedicated secrets manager (HashiCorp Vault, AWS Secrets Manager, or GCP Secret Manager).
