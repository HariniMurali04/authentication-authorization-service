# Authentication & Authorization Service (AuthService)

A production-ready, reusable authentication and authorization microservice built with **Python**, **FastAPI**, **PostgreSQL**, and **Redis**.

Designed as a centralized Identity & Access Management (IAM) engine featuring asymmetric **RS256 JWTs**, **Refresh Token Rotation (RTR)** with breach/reuse detection, **Argon2id** password hashing, **Redis JTI blacklisting**, and **Role-Based Access Control (RBAC)**.

---

## 1. Tech Stack

- **Framework:** FastAPI (Python 3.12+)
- **Database:** PostgreSQL 16 (via async SQLAlchemy 2.0 & asyncpg)
- **Migrations:** Alembic (asynchronous environment)
- **In-Memory Store:** Redis 7 (Rate limiting & JTI blocklist)
- **Password Hashing:** `argon2-cffi` (Memory-hard Argon2id)
- **Token Signing:** `PyJWT` & `cryptography` (RS256 asymmetric)
- **Validation:** Pydantic v2 & `pydantic-settings`
- **Testing:** pytest, `pytest-asyncio`, httpx
- **Containerization:** Docker & Docker Compose
- **Security Auditing:** Bandit, pip-audit

---

## 2. Project Directory Structure

```
auth-service/
├── alembic/                  # Database migration scripts & async environment
│   ├── versions/             # Individual migration versions
│   └── env.py                # Alembic migration runner
├── app/
│   ├── main.py               # FastAPI application entrypoint & health checks
│   ├── config.py             # Pydantic Settings & environment config
│   ├── db.py                 # Async SQLAlchemy engine & Redis client setup
│   ├── models.py             # SQLAlchemy Declarative ORM models
│   ├── schemas.py            # Pydantic request/response schemas
│   ├── security.py           # Cryptographic primitives (Argon2id, SHA-256)
│   ├── deps.py               # Shared FastAPI dependency injections
│   └── routers/              # Modular API route controllers
│       └── __init__.py
├── docs/
│   └── spec.md               # Complete architecture and API specification
├── tests/                    # Automated test suites
│   ├── __init__.py
│   └── test_health.py        # System health & connectivity tests
├── .env.example              # Sample environment configuration template
├── .gitignore                # Git ignore rules (secrets, venvs, caches)
├── alembic.ini               # Alembic configuration
├── docker-compose.yml        # Multi-container setup (PostgreSQL & Redis)
├── Dockerfile                # Multi-stage production container build
├── requirements.txt          # Python project dependencies
└── README.md                 # Project documentation & runbook
```

---

## 3. Quickstart & Local Setup

### Prerequisites
- Python 3.12+ (or 3.14)
- Docker & Docker Compose
- Git

### Step 1: Clone Repository & Create Virtual Environment
```bash
git clone <repo-url> auth-service
cd auth-service

# Create virtual environment
python -m venv .venv

# Activate virtual environment
# On Windows (PowerShell):
.\.venv\Scripts\Activate.ps1
# On Linux/macOS:
source .venv/bin/activate
```

### Step 2: Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 3: Configure Environment Variables
Copy `.env.example` to `.env` and adjust credentials as needed:
```bash
cp .env.example .env
```
> **Security Rule:** Never commit `.env` or RSA private keys to version control.

### Step 4: Start Infrastructure (PostgreSQL & Redis)
Use Docker Compose to start the isolated PostgreSQL 16 and Redis 7 containers:
```bash
docker compose up -d db redis
```
Verify containers are healthy:
```bash
docker compose ps
```

### Step 5: Run Database Migrations
Apply the initial schema migrations to PostgreSQL:
```bash
alembic upgrade head
```

### Step 6: Start the Development Server
```bash
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```
- Interactive API Docs (Swagger): [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
- Alternative API Docs (ReDoc): [http://127.0.0.1:8000/redoc](http://127.0.0.1:8000/redoc)
- Health Check: [http://127.0.0.1:8000/health](http://127.0.0.1:8000/health)

---

## 4. Testing & Quality Assurance

### Run Unit & Integration Tests
```bash
pytest -v
```

### Security Scanning
Run static security analysis:
```bash
bandit -r app
```
Audit dependencies for known CVE vulnerabilities:
```bash
pip-audit
```
