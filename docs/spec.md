# Technical Specification: Authentication & Authorization Service

**Document Version:** 1.0.0  
**Status:** Approved for Implementation (Phase 1)  
**Author:** Senior Backend Engineering & Mentorship Team  

---

## 1. Project Objective and Use Cases

### 1.1 Objective
The Authentication & Authorization Service is a production-grade, reusable identity and access management (IAM) microservice. It provides secure identity verification, role-based access control (RBAC), fine-grained token lifecycle management, API key management for machine-to-machine (M2M) communication, and tamper-evident audit logging.

Built with **Python**, **FastAPI**, **PostgreSQL**, **Redis**, **SQLAlchemy**, and **Alembic**, this microservice is designed to act as the central authentication authority for modern distributed microservice architectures.

### 1.2 Core Use Cases
1. **User Identity Lifecycle:**
   - User self-registration with argon2id password hashing and email verification readiness.
   - Secure credential verification with defense against timing attacks and enumeration.
2. **Session & Token Management:**
   - Issuance of RS256-signed asymmetric JSON Web Tokens (JWTs) with a 15-minute access token window.
   - Refresh token rotation with family-based reuse detection to invalidate compromised sessions.
   - Explicit session revocation (logout) and Redis-backed instant token blacklisting.
3. **Role-Based Access Control (RBAC):**
   - Granular assignment and revocation of roles (e.g., `user`, `admin`, `auditor`).
   - Declarative route-level authorization guards for FastAPI dependencies.
4. **Machine-to-Machine (M2M) API Key Management:**
   - Issuance of scoped API keys for automated pipelines and external consumers.
   - Cryptographic hashing (SHA-256) of API keys at rest; plaintext shown strictly once upon generation.
5. **Security & Compliance Auditing:**
   - Immutable audit logging for critical security events (login success/failure, role assignment, token revocation, key generation).

---

## 2. System Architecture

### 2.1 High-Level Component Diagram

```
+-----------------------------------------------------------------------------------+
|                                 Client Applications                               |
|              (Single Page Apps, Mobile Clients, Microservices, CLI)               |
+-----------------------------------------------------------------------------------+
                                   |         |
                  HTTPS / REST API |         | Bearer JWT / X-API-Key
                                   v         v
+-----------------------------------------------------------------------------------+
|                                FastAPI Gateway Layer                              |
|  - CORS & Security Headers Middleware                                             |
|  - Rate Limiting Middleware (Redis Leaky/Token Bucket)                            |
|  - Request Validation & Serialization (Pydantic v2)                               |
+-----------------------------------------------------------------------------------+
                                   |
         +-------------------------+-------------------------+
         |                                                   |
         v                                                   v
+----------------------------------+        +----------------------------------+
|      Authentication Domain       |        |       Authorization Domain       |
| - Argon2id Password Hasher       |        | - RBAC Permission Evaluator      |
| - RS256 JWT Signer / Verifier    |        | - API Key Scoping & Validation   |
| - Token Rotation Manager         |        | - Route Protection Dependencies  |
+----------------------------------+        +----------------------------------+
         |                                                   |
         +-------------------------+-------------------------+
                                   |
         +-------------------------+-------------------------+
         |                                                   |
         v                                                   v
+----------------------------------+        +----------------------------------+
|       PostgreSQL 16 Database     |        |          Redis Cache / Store     |
|   (Relational Persistent Store)  |        |    (In-Memory Transient Store)   |
| - users & roles                  |        | - Revoked JWT Blacklist (JTI)    |
| - user_roles junction            |        | - IP & User Rate Limit Counters  |
| - refresh_tokens                 |        | - Active Session Cache           |
| - api_keys                       |        |                                  |
| - audit_events                   |        |                                  |
+----------------------------------+        +----------------------------------+
```

### 2.2 Architectural Responsibilities
- **FastAPI Layer:** Handles asynchronous request parsing, route handling, dependency injection, and uniform JSON responses.
- **PostgreSQL Layer:** Source of truth for identity, state, cryptographic hashes, and audit events. Managed via SQLAlchemy (async) and Alembic migrations.
- **Redis Layer:** In-memory, ultra-fast store for sub-millisecond token revocation checks (`JTI` blocklist with TTL matching JWT expiration) and distributed rate limiting.
- **Crypto Engine:** Uses `argon2-cffi` for state-of-the-art password hashing and `cryptography`/`PyJWT` for RS256 asymmetric signature verification.

---

## 3. API Endpoints Specification

### 3.1 Public & Authentication Endpoints

#### 1. `POST /api/v1/auth/register`
- **Purpose:** Register a new user account.
- **Rate Limit:** 5 requests / minute / IP.
- **Request Body:**
  ```json
  {
    "email": "user@example.com",
    "password": "StrongPassword123!",
    "full_name": "Jane Doe"
  }
  ```
- **Response `201 Created`:**
  ```json
  {
    "id": "e5b88827-0cf7-4f6c-829d-dfbe23f95b9d",
    "email": "user@example.com",
    "full_name": "Jane Doe",
    "is_active": true,
    "created_at": "2026-11-29T10:00:00Z"
  }
  ```
- **Error Responses:** `400 Bad Request` (Weak password), `409 Conflict` (Email already registered).

#### 2. `POST /api/v1/auth/login`
- **Purpose:** Authenticate credentials; issue Access and Refresh tokens.
- **Rate Limit:** 5 attempts / minute / IP.
- **Request Body:**
  ```json
  {
    "email": "user@example.com",
    "password": "StrongPassword123!"
  }
  ```
- **Response `200 OK`:**
  ```json
  {
    "access_token": "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6...",
    "refresh_token": "4f9c5d2b-67b1-4d7a-8b1c-99c0ecf1e29a",
    "token_type": "Bearer",
    "expires_in": 900
  }
  ```
- **Error Responses:** `401 Unauthorized` ("Invalid email or password" - generic to prevent enumeration), `429 Too Many Requests`.

#### 3. `POST /api/v1/auth/refresh`
- **Purpose:** Exchange a valid refresh token for a new access token and rotated refresh token.
- **Request Body:**
  ```json
  {
    "refresh_token": "4f9c5d2b-67b1-4d7a-8b1c-99c0ecf1e29a"
  }
  ```
- **Response `200 OK`:**
  ```json
  {
    "access_token": "eyJhbGciOiJSUzI1NiIs...",
    "refresh_token": "82a1d74e-33ef-4b2a-bf51-11d04ea7e31c",
    "token_type": "Bearer",
    "expires_in": 900
  }
  ```
- **Error Responses:** `401 Unauthorized` (Token invalid, expired, revoked, or reuse detected).

#### 4. `POST /api/v1/auth/logout`
- **Purpose:** Invalidate the current session. Blacklists the current access token in Redis until its natural expiration and revokes the associated refresh token.
- **Headers:** `Authorization: Bearer <access_token>`
- **Request Body:**
  ```json
  {
    "refresh_token": "82a1d74e-33ef-4b2a-bf51-11d04ea7e31c"
  }
  ```
- **Response `200 OK`:**
  ```json
  {
    "message": "Successfully logged out."
  }
  ```

---

### 3.2 User Profile Endpoints

#### 5. `GET /api/v1/users/me`
- **Purpose:** Retrieve the profile of the currently authenticated user.
- **Headers:** `Authorization: Bearer <access_token>`
- **Response `200 OK`:**
  ```json
  {
    "id": "e5b88827-0cf7-4f6c-829d-dfbe23f95b9d",
    "email": "user@example.com",
    "full_name": "Jane Doe",
    "roles": ["user"],
    "created_at": "2026-11-29T10:00:00Z"
  }
  ```
- **Error Responses:** `401 Unauthorized` (Token expired or blacklisted).

---

### 3.3 Administrative Endpoints (Requires `admin` Role)

#### 6. `GET /api/v1/admin/users`
- **Purpose:** Paginated list of registered users.
- **Headers:** `Authorization: Bearer <access_token>`
- **Query Params:** `page=1&limit=20`
- **Response `200 OK`:**
  ```json
  {
    "items": [
      {
        "id": "e5b88827-0cf7-4f6c-829d-dfbe23f95b9d",
        "email": "user@example.com",
        "full_name": "Jane Doe",
        "roles": ["user"],
        "is_active": true,
        "created_at": "2026-11-29T10:00:00Z"
      }
    ],
    "total": 1,
    "page": 1,
    "limit": 20
  }
  ```

#### 7. `POST /api/v1/admin/users/{user_id}/roles`
- **Purpose:** Assign a role to a user.
- **Headers:** `Authorization: Bearer <access_token>`
- **Request Body:**
  ```json
  {
    "role_name": "admin"
  }
  ```
- **Response `200 OK`:**
  ```json
  {
    "user_id": "e5b88827-0cf7-4f6c-829d-dfbe23f95b9d",
    "roles": ["user", "admin"]
  }
  ```

#### 8. `DELETE /api/v1/admin/users/{user_id}/roles/{role_name}`
- **Purpose:** Remove a role from a user.
- **Headers:** `Authorization: Bearer <access_token>`
- **Response `200 OK`:**
  ```json
  {
    "user_id": "e5b88827-0cf7-4f6c-829d-dfbe23f95b9d",
    "roles": ["user"]
  }
  ```

---

### 3.4 API Key Management Endpoints (M2M)

#### 9. `POST /api/v1/api-keys`
- **Purpose:** Generate a new API key for automation or client microservices.
- **Headers:** `Authorization: Bearer <access_token>`
- **Request Body:**
  ```json
  {
    "name": "CI-CD Deployment Key",
    "scopes": ["read:profile", "write:deployments"],
    "expires_in_days": 90
  }
  ```
- **Response `201 Created`:**
  ```json
  {
    "id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
    "name": "CI-CD Deployment Key",
    "prefix": "ak_live_7f8a",
    "secret_key": "ak_live_7f8a91b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0",
    "scopes": ["read:profile", "write:deployments"],
    "expires_at": "2027-02-27T10:00:00Z",
    "warning": "Store this key immediately. It will never be shown again."
  }
  ```

#### 10. `GET /api/v1/api-keys`
- **Purpose:** List all API keys belonging to the authenticated user (keys are masked).
- **Headers:** `Authorization: Bearer <access_token>`
- **Response `200 OK`:**
  ```json
  [
    {
      "id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
      "name": "CI-CD Deployment Key",
      "prefix": "ak_live_7f8a",
      "scopes": ["read:profile", "write:deployments"],
      "is_active": true,
      "created_at": "2026-11-29T10:00:00Z",
      "expires_at": "2027-02-27T10:00:00Z"
    }
  ]
  ```

#### 11. `DELETE /api/v1/api-keys/{key_id}`
- **Purpose:** Revoke/deactivate an API key immediately.
- **Headers:** `Authorization: Bearer <access_token>`
- **Response `200 OK`:**
  ```json
  {
    "message": "API key revoked successfully."
  }
  ```

---

## 4. Database Schema Design (PostgreSQL)

```mermaid
erDiagram
    users ||--o{ user_roles : has
    roles ||--o{ user_roles : assigned_to
    users ||--o{ refresh_tokens : owns
    users ||--o{ api_keys : generates
    users ||--o{ audit_events : triggers

    users {
        uuid id PK
        varchar email UK
        varchar hashed_password
        varchar full_name
        boolean is_active
        boolean is_verified
        timestamp created_at
        timestamp updated_at
    }

    roles {
        uuid id PK
        varchar name UK
        varchar description
        timestamp created_at
    }

    user_roles {
        uuid user_id PK, FK
        uuid role_id PK, FK
        timestamp assigned_at
    }

    refresh_tokens {
        uuid id PK
        uuid user_id FK
        varchar token_hash UK
        uuid family_id
        boolean is_revoked
        timestamp expires_at
        timestamp created_at
    }

    api_keys {
        uuid id PK
        uuid user_id FK
        varchar name
        varchar prefix
        varchar hashed_key UK
        jsonb scopes
        boolean is_active
        timestamp expires_at
        timestamp created_at
    }

    audit_events {
        uuid id PK
        uuid user_id FK "nullable"
        varchar action
        varchar ip_address
        varchar user_agent
        varchar status
        jsonb details
        timestamp created_at
    }
```

### Table Definitions

#### 1. `users`
- `id` (UUID, Primary Key, default `gen_random_uuid()`): Unique identifier.
- `email` (VARCHAR(255), Unique, Indexed, Not Null): Case-insensitive lowercase email.
- `hashed_password` (VARCHAR(255), Not Null): Argon2id password hash string.
- `full_name` (VARCHAR(150), Nullable): User's legal or preferred name.
- `is_active` (BOOLEAN, default `TRUE`, Not Null): Account status flag.
- `is_verified` (BOOLEAN, default `FALSE`, Not Null): Email verification flag.
- `created_at` (TIMESTAMPTZ, default `NOW()`, Not Null).
- `updated_at` (TIMESTAMPTZ, default `NOW()`, Not Null).

#### 2. `roles`
- `id` (UUID, Primary Key, default `gen_random_uuid()`).
- `name` (VARCHAR(50), Unique, Not Null): E.g., `user`, `admin`, `auditor`.
- `description` (VARCHAR(255), Nullable).
- `created_at` (TIMESTAMPTZ, default `NOW()`, Not Null).

#### 3. `user_roles` (Junction Table)
- `user_id` (UUID, FK -> `users.id` ON DELETE CASCADE, Composite PK).
- `role_id` (UUID, FK -> `roles.id` ON DELETE CASCADE, Composite PK).
- `assigned_at` (TIMESTAMPTZ, default `NOW()`, Not Null).

#### 4. `refresh_tokens`
- `id` (UUID, Primary Key, default `gen_random_uuid()`).
- `user_id` (UUID, FK -> `users.id` ON DELETE CASCADE, Not Null, Indexed).
- `token_hash` (VARCHAR(64), Unique, Not Null): SHA-256 hash of the random opaque token.
- `family_id` (UUID, Not Null, Indexed): Identifies the rotation session tree for reuse detection.
- `is_revoked` (BOOLEAN, default `FALSE`, Not Null).
- `expires_at` (TIMESTAMPTZ, Not Null, Indexed).
- `created_at` (TIMESTAMPTZ, default `NOW()`, Not Null).

#### 5. `api_keys`
- `id` (UUID, Primary Key, default `gen_random_uuid()`).
- `user_id` (UUID, FK -> `users.id` ON DELETE CASCADE, Not Null, Indexed).
- `name` (VARCHAR(100), Not Null): Descriptive label.
- `prefix` (VARCHAR(16), Not Null, Indexed): Public prefix (e.g., `ak_live_7f8a`) for fast lookup.
- `hashed_key` (VARCHAR(64), Unique, Not Null): SHA-256 hash of the full secret key.
- `scopes` (JSONB, Not Null, default `'[]'`): Array of permitted scopes/actions.
- `is_active` (BOOLEAN, default `TRUE`, Not Null).
- `expires_at` (TIMESTAMPTZ, Nullable).
- `created_at` (TIMESTAMPTZ, default `NOW()`, Not Null).

#### 6. `audit_events`
- `id` (UUID, Primary Key, default `gen_random_uuid()`).
- `user_id` (UUID, FK -> `users.id` ON DELETE SET NULL, Nullable, Indexed).
- `action` (VARCHAR(100), Not Null, Indexed): E.g., `AUTH_LOGIN_SUCCESS`, `AUTH_LOGIN_FAILURE`, `ROLE_ASSIGNED`.
- `ip_address` (VARCHAR(45), Nullable): IPv4 or IPv6 client address.
- `user_agent` (VARCHAR(512), Nullable).
- `status` (VARCHAR(20), Not Null): `SUCCESS` or `FAILURE`.
- `details` (JSONB, Nullable): Contextual metadata (e.g., modified fields, reason for failure).
- `created_at` (TIMESTAMPTZ, default `NOW()`, Not Null, Indexed).

---

## 5. JWT Architecture & Token Standards

### 5.1 Cryptographic Algorithm: RS256 (Asymmetric)
- **Why RS256 over HS256?**
  - **HS256 (Symmetric):** Uses a shared secret. Any internal microservice that verifies the token must know the secret, meaning a compromised consumer service can forge tokens for the entire ecosystem.
  - **RS256 (Asymmetric):** The Auth Service holds the **Private Key** (RSA 2048-bit minimum) and is the **only** entity capable of minting tokens. Any downstream microservice requires only the **Public Key** to verify signatures, establishing zero-trust token verification without risking signature forgery.

### 5.2 Token Lifetimes
- **Access Token:** **15 minutes** (900 seconds). Minimizes the blast radius if an access token is intercepted.
- **Refresh Token:** **7 days** (604,800 seconds). Stored hashed in the database; rotates on every refresh.

### 5.3 JWT Claims Structure (Payload)
```json
{
  "iss": "auth-service.local",
  "sub": "e5b88827-0cf7-4f6c-829d-dfbe23f95b9d",
  "iat": 1795946400,
  "exp": 1795947300,
  "jti": "d04e304b-97fa-42f7-b08e-561b34e2c091",
  "roles": ["user", "admin"]
}
```

#### Claim Descriptions:
- `iss` (Issuer): Identifies the authority that issued the JWT.
- `sub` (Subject): The UUID of the authenticated user.
- `iat` (Issued At): Unix timestamp of generation.
- `exp` (Expiration): Unix timestamp of expiry (`iat + 900`).
- `jti` (JWT ID): Unique UUID for this specific token. Enables Redis blacklisting for immediate token revocation prior to expiry.
- `roles`: List of active roles for instantaneous authorization checks without database roundtrips.

---

## 6. Security Threat Modeling & Mitigations

| Threat | Impact | Technical Mitigation Strategy |
| :--- | :--- | :--- |
| **Password Guessing & Brute Force** | Account takeover, resource exhaustion | 1. **Argon2id hashing:** Memory-hard against GPU/ASIC cracking ($m=65536, t=3, p=4$).<br>2. **Redis-backed rate limiting:** IP-level and account-level throttling (max 5 failed attempts / min).<br>3. Account lockout/cool-off upon successive failures. |
| **User Enumeration** | Attacker maps valid emails in the system | 1. **Constant-time password comparison:** Always execute dummy hash computation on invalid user to prevent timing attacks.<br>2. **Uniform error responses:** Return identical `"Invalid email or password"` on both invalid user and wrong password.<br>3. Registration endpoint returns ambiguous `"Registration received"` or standardized responses without revealing existing state directly. |
| **Stolen Access Tokens** | Impersonation of legitimate user | 1. **Short token lifespan:** 15-minute validity window.<br>2. **Redis JTI Blacklist:** Upon logout or password change, `jti` is pushed to Redis with TTL equal to remaining token lifetime.<br>3. Mandatory TLS/HTTPS in transit. |
| **Replayed / Stolen Refresh Tokens** | Persistent unauthorized session renewal | 1. **Refresh Token Rotation (RTR):** Every call to `/refresh` invalidates the old refresh token and issues a new one.<br>2. **Token Family Tracking:** If a previously used refresh token is presented again, the system flags a **Breach/Reuse Event** and immediately revokes all refresh tokens belonging to that `family_id`. |
| **Tampered JWTs** | Privilege escalation (e.g., modifying `roles` to `admin`) | 1. **RS256 Signature Verification:** Tokens are verified against the Auth Service's RSA Public Key.<br>2. Strict algorithm pinning: Reject tokens specifying `alg: "none"` or mismatched algorithms.<br>3. Cryptographic rejection of any altered payload. |
| **Unauthorized Role Access (IDOR / Elevation)** | Normal user accesses administrative functions | 1. **Declarative FastAPI Dependencies:** `Depends(require_role("admin"))` verifies unpacked claims before route logic execution.<br>2. Least privilege principle: Default newly registered users strictly to the `user` role. |
| **API Key Misuse** | Exposure of service keys in logs or git repos | 1. **One-way hashing:** Store only SHA-256 hashes of API keys in PostgreSQL.<br>2. **Prefix masking:** Store `ak_live_7f8a...` for indexing and identification, but never plaintext.<br>3. **Scope restriction & Instant revocation:** Enforce minimum needed scopes and provide an immediate revocation endpoint. |

---

## 7. Core Architectural Flows

### 7.1 Login Flow
1. Client submits email and plaintext password to `POST /api/v1/auth/login`.
2. Gateway verifies rate limits via Redis.
3. Service queries `users` table by email. If not found, a dummy Argon2 verification runs to prevent timing leakage before returning `401 Unauthorized`.
4. Service verifies password against `hashed_password` using Argon2id.
5. If valid, service fetches user's active roles from `user_roles`.
6. Service creates a unique `family_id`, generates a cryptographically secure random refresh token string, hashes it with SHA-256, and stores it in `refresh_tokens`.
7. Service mints a 15-minute RS256 JWT access token with user `id`, `roles`, and a new `jti`.
8. Records `AUTH_LOGIN_SUCCESS` in `audit_events`.
9. Returns access token, raw refresh token, and metadata to client.

### 7.2 Protected Endpoint Flow
1. Client calls a protected endpoint (e.g., `GET /api/v1/users/me`) providing `Authorization: Bearer <access_token>`.
2. FastAPI dependency extracts token, decodes header, and validates RS256 signature using the RSA Public Key.
3. Verifies `exp` (must not be expired) and `iss`.
4. Queries Redis cache: `EXISTS blacklist:<jti>`. If found, token has been revoked; returns `401 Unauthorized`.
5. If route requires a role (e.g., `admin`), checks if `"admin"` is present in the `roles` claim array. If not, returns `403 Forbidden`.
6. Injects authenticated user context (`UserClaims`) into path operation function.

### 7.3 Refresh Token Flow (with Reuse Detection)
1. Client sends raw `refresh_token` to `POST /api/v1/auth/refresh`.
2. Service computes SHA-256 hash of the provided token.
3. Looks up token record in `refresh_tokens`.
4. **Reuse Detection Check:**
   - If the token record exists but `is_revoked == TRUE`: An attacker or out-of-sync client is reusing an old token! The service instantly flags an alert, revokes **all** tokens sharing that `family_id`, records `SECURITY_TOKEN_REUSE_DETECTED` in `audit_events`, and returns `401 Unauthorized`.
5. If token is valid, active, and not expired:
   - Marks the used token as `is_revoked = TRUE`.
   - Generates a **new** refresh token in the same `family_id`.
   - Mints a **new** RS256 access token.
   - Commits changes to the database.
   - Returns new access token and new rotated refresh token.

---

## 8. Sequence Diagrams

### 8.1 Login Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    actor Client
    participant API as FastAPI Auth Service
    participant Redis as Redis (Rate Limit & Cache)
    participant DB as PostgreSQL
    participant Audit as Audit Logger

    Client->>API: POST /api/v1/auth/login {email, password}
    API->>Redis: Check rate limit for IP / Email
    alt Rate limit exceeded
        Redis-->>API: Limit exceeded
        API-->>Client: 429 Too Many Requests
    else Rate limit permitted
        API->>DB: Query user by email
        alt User not found
            DB-->>API: None
            API->>API: Execute dummy Argon2 verify (mitigate timing attack)
            API->>Audit: Log AUTH_LOGIN_FAILURE
            API-->>Client: 401 Unauthorized ("Invalid email or password")
        else User found
            DB-->>API: User record (hashed_password, is_active)
            API->>API: Argon2id.verify(hashed_password, password)
            alt Password incorrect or user inactive
                API->>Audit: Log AUTH_LOGIN_FAILURE
                API-->>Client: 401 Unauthorized ("Invalid email or password")
            else Password valid
                API->>DB: Fetch user roles
                DB-->>API: ["user"]
                API->>API: Generate new family_id & opaque refresh token
                API->>API: Hash refresh token with SHA-256
                API->>DB: INSERT INTO refresh_tokens (token_hash, family_id, expires_at)
                API->>API: Sign RS256 JWT (sub, jti, exp: +15m, roles)
                API->>Audit: Log AUTH_LOGIN_SUCCESS
                API-->>Client: 200 OK {access_token, refresh_token, expires_in: 900}
            end
        end
    end
```

### 8.2 Protected Endpoint Authorization Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    actor Client
    participant Route as FastAPI Route Handler
    participant Guard as Auth & RBAC Dependency
    participant Redis as Redis Blocklist
    participant Service as Business Service Logic

    Client->>Route: GET /api/v1/admin/users (Bearer <access_token>)
    Route->>Guard: Validate credentials & evaluate permissions
    Guard->>Guard: Verify RS256 signature using Public Key
    alt Signature invalid or token expired
        Guard-->>Client: 401 Unauthorized ("Token invalid or expired")
    else Signature valid & unexpired
        Guard->>Redis: EXISTS blacklist:<jti>
        alt JTI exists in Redis
            Redis-->>Guard: True (Blacklisted)
            Guard-->>Client: 401 Unauthorized ("Token has been revoked")
        else JTI not blacklisted
            Redis-->>Guard: False
            Guard->>Guard: Check roles claim: contains "admin"?
            alt Role missing
                Guard-->>Client: 403 Forbidden ("Insufficient permissions")
            else Role authorized
                Guard->>Route: Pass UserClaims(sub, roles)
                Route->>Service: Execute administrative business logic
                Service-->>Route: Return user list data
                Route-->>Client: 200 OK {items: [...], total: 1}
            end
        end
    end
```

### 8.3 Refresh Token Rotation & Reuse Detection Sequence Diagram

```mermaid
sequenceDiagram
    autonumber
    actor Client
    participant API as FastAPI Auth Service
    participant DB as PostgreSQL
    participant Audit as Audit Logger

    Client->>API: POST /api/v1/auth/refresh {refresh_token}
    API->>API: Compute SHA-256(refresh_token)
    API->>DB: SELECT * FROM refresh_tokens WHERE token_hash = ?
    
    alt Token not found
        DB-->>API: None
        API-->>Client: 401 Unauthorized ("Invalid refresh token")
    else Token found
        DB-->>API: Record(id, family_id, is_revoked, expires_at)
        
        alt is_revoked == TRUE (TOKEN REUSE DETECTED!)
            API->>DB: UPDATE refresh_tokens SET is_revoked = TRUE WHERE family_id = ?
            API->>Audit: Log SECURITY_TOKEN_REUSE_DETECTED (family_id, user_id)
            API-->>Client: 401 Unauthorized ("Compromised session detected. Please log in again.")
        else Token expired
            API-->>Client: 401 Unauthorized ("Refresh token has expired")
        else Token valid & active
            API->>DB: UPDATE refresh_tokens SET is_revoked = TRUE WHERE id = token_id
            API->>API: Generate new refresh_token for same family_id
            API->>DB: INSERT INTO refresh_tokens (new_hash, family_id, expires_at)
            API->>API: Sign new RS256 Access Token (new jti, 15m exp)
            API->>DB: Commit transaction
            API->>Audit: Log AUTH_TOKEN_REFRESH_SUCCESS
            API-->>Client: 200 OK {access_token, new_refresh_token, expires_in: 900}
        end
    end
```
