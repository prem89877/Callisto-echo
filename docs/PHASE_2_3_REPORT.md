# Phase 2.3 — Authentication & User Identity (Supabase Auth)

## Status — read this first
Implemented, but **only part of it could be executed** in the authoring sandbox: it had no
network and no FastAPI / SQLAlchemy / pydantic-settings / httpx installed, and installs were
blocked. Nothing below is reported as passed unless it actually ran.

| Check | Result |
|---|---|
| `ruff check .` | **passed** |
| `ruff format --check` (new/changed files) | **passed** |
| `python -m compileall app tests` | **passed** |
| `mypy app/auth app/schemas/auth.py --ignore-missing-imports` | **passed** (8 files). The rest of `app/` could not be type-checked: FastAPI/SQLAlchemy stubs missing |
| `pytest tests/test_auth_verifier.py` (51), `test_auth_jwks.py` (10), `test_auth_schemas.py` (15) | **76 passed** (run with `--noconftest`; they need only PyJWT, cryptography, pydantic) |
| `pytest tests/test_auth_endpoints.py`, `test_auth_config.py`, `test_auth_supabase_client.py`, updated `test_cors.py` | **written, NOT run** (need fastapi / pydantic-settings / httpx) |
| Rest of existing suite (health, db, migrations, errors, docs …) | **NOT run** (needs fastapi, sqlalchemy) |
| Backend server (`uvicorn app.main:app`) | **NOT run** |
| TypeScript check / frontend build | not applicable: no frontend files changed |
| **Live Supabase integration** | **NOT tested** (no project, no credentials, no network) |

Run on your machine: `cd backend && pip install -r requirements-dev.txt && pytest && ruff check . && mypy`

## Architecture
Supabase Auth is the identity provider; no custom password system exists.

- `app/auth/verifier.py` — `SupabaseJwtVerifier` (framework-independent). Order: size/shape check →
  unverified header only to enforce the allowed `alg` → key lookup → `jwt.decode` verifying
  signature, `exp`, `nbf`, `iss`, `aud` and required claims (`exp sub aud iss`) → build identity
  (`sub` must be a UUID, `role == authenticated`).
  - `jwks` mode: ES256/RS256, keys from `<SUPABASE_URL>/auth/v1/.well-known/jwks.json` via PyJWT's
    `PyJWKClient` (cached, 30 s refetch cooldown so random `kid`s cannot hammer Supabase).
  - `legacy_secret` mode: HS256 only. The mode is configured, never inferred from the token.
- `app/auth/models.py` — `AuthenticatedUser` (frozen): `id` (verified `sub`, the authoritative user
  id), `email`, `role`, `is_anonymous`, `session_id`, `authentication_level`, `auth_provider`
  (from server-controlled `app_metadata`), `token_expires_at`. `user_metadata` is never read.
- `app/auth/supabase_client.py` — async httpx client for Supabase Auth REST (signup, password
  login, refresh, logout, session check). Upstream error text is never forwarded to clients.
- `app/auth/http_errors.py` — consistent 401/503 errors with `WWW-Authenticate`.
- `app/api/deps.py` — `get_access_token`, `get_current_user`, `CurrentUserDep` for all future
  protected routes. Verification runs in a threadpool (a JWKS cache miss is blocking I/O).
- `app/api/v1/endpoints/auth.py` — the endpoints.

## Endpoints
`POST /api/v1/auth/signup`, `POST /auth/login`, `POST /auth/refresh`, `POST /auth/logout`
(Bearer, `?scope=local|global|others`), `GET /api/v1/auth/me` (Bearer).
Refresh was added beyond the literal list because expired-token handling needs it.

## Files
Created: `app/auth/{__init__,exceptions,models,verifier,supabase_client,http_errors,service}.py`,
`app/api/v1/endpoints/auth.py`, `app/schemas/auth.py`, `tests/auth_helpers.py`,
`tests/test_auth_{verifier,jwks,schemas,config,supabase_client,endpoints}.py`,
`docs/PHASE_2_3_REPORT.md`.
Modified: `app/core/config.py`, `app/core/exceptions.py` (`AppError.headers`),
`app/core/lifespan.py`, `app/main.py`, `app/api/deps.py`, `app/api/v1/router.py`,
`tests/conftest.py`, `tests/test_cors.py`, `requirements.txt`, `requirements-dev.txt`,
`pyproject.toml` (mypy), `.env.example`, `.env.production.example`, `README.md`.

## Dependencies
Added: `PyJWT[crypto]>=2.15,<3` (needs `PyJWKClient(cooldown_duration=)`; verified against 2.15.0),
`httpx>=0.27,<1` (moved from dev to runtime). Dev: `mypy`.

## Environment variables
`SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_JWT_MODE`, `SUPABASE_JWT_SECRET` (legacy only, ≥32
chars), `SUPABASE_JWT_ISSUER`, `SUPABASE_JWT_AUDIENCE`, `SUPABASE_JWKS_URL`,
`SUPABASE_JWKS_CACHE_SECONDS`, `SUPABASE_HTTP_TIMEOUT`, `AUTH_JWT_LEEWAY_SECONDS`,
`AUTH_VERIFY_SESSION_REMOTE`. Details and Supabase dashboard steps: `backend/README.md`.

## Security measures
Fail closed (503 when unconfigured; never a bypass) · algorithm allow-list, `none` and
HS256-with-public-key confusion rejected · forged tokens never reported as "expired" ·
issuer/audience/claims/role checks · anon & service-role key JWTs rejected · identical message
for every invalid-token cause · request bodies forbid extra fields (no client-supplied ids) ·
passwords and refresh tokens are `SecretStr`, validation errors don't echo input · tokens and
passwords never logged (tests assert this) · generic signup failure (no account enumeration) ·
`Cache-Control: no-store` on auth responses · no redirects followed to Supabase · no service-role
key anywhere · explicit-origin CORS already allowed `Authorization` (tests added) · production
requires https `SUPABASE_URL`.

## Bug found by testing
A token whose algorithm does not match the key type (e.g. RS256 token vs EC key) made PyJWT raise
`TypeError`, which would have been a 500. Now mapped to 401 `invalid_token` (covered by a test).

## Remaining limitations
- The unrun tests (above) and the whole existing suite must be run once with dependencies installed;
  small fixes may be needed.
- Access tokens stay valid after logout until `exp` unless `AUTH_VERIFY_SESSION_REMOTE=true`.
- No in-app rate limiting for signup/login (relies on Supabase's limits).
- JWKS key rotation is picked up after the 30 s cooldown / cache expiry.
- Email is taken from the token; whether it is *confirmed* is guaranteed only if the project has
  "Confirm email" enabled (Supabase issues no session before confirmation).
- `allow_credentials=True` in CORS is unchanged from earlier phases (cookies are not used).
- Not implemented (out of scope): login UI, OAuth, profiles, teams, billing.
