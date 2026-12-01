# CALLISTO ECHO — Backend (Phase 11.5)

FastAPI foundation + PostgreSQL (Supabase) database infrastructure + Supabase Auth verification. No business tables, LLM or workers yet (later phases).

## Run locally

```bash
cd backend
python -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements-dev.txt
cp .env.example .env               # Windows: copy .env.example .env
APP_ENV=development UVICORN_RELOAD=true python run.py
```

Frontend runs on http://localhost:3000 (`npm run dev` in the project root).

- http://localhost:8000/api/v1/ — API info
- http://localhost:8000/api/v1/health — liveness (never touches the database)
- http://localhost:8000/api/v1/health/ready — readiness (real DB connection test; 503 if it fails)
- http://localhost:8000/api/v1/auth/me — current user (needs `Authorization: Bearer <access token>`)
- http://localhost:8000/docs — Swagger UI · http://localhost:8000/redoc — ReDoc
- http://localhost:8000/api/v1/openapi.json — OpenAPI schema

Docs are disabled when `APP_ENV=production`.

## Deployment

See [DEPLOYMENT.md](DEPLOYMENT.md) for Docker, production runtime, environment variables, proxy configuration, health checks, and troubleshooting. Use `python run.py` for both local and production startup; listener settings are controlled by `HOST` and `PORT`.

## Quality checks

```bash
cd backend
pytest
ruff check .
```

## Configuration

| Variable | Default | Notes |
|---|---|---|
| `APP_NAME` | `CALLISTO ECHO` | |
| `APP_ENV` | `development` | `development` / `test` / `production` |
| `DEBUG` | `false` | must be `false` in production |
| `HOST` | `0.0.0.0` | Uvicorn bind address |
| `PORT` | `8000` | Uvicorn listening port |
| `LOG_LEVEL` | `info` | Runtime log level |
| `CORS_ALLOW_CREDENTIALS` | `false` | Enable only for cookie-based browser credentials |
| `API_DOCS_ENABLED` | unset | Defaults on outside production and off in production |
| `API_V1_PREFIX` | `/api/v1` | starts with `/`, no trailing `/` |
| `FRONTEND_URL` | `http://localhost:3000` | also added to allowed CORS origins |
| `CORS_ORIGINS` | localhost:3000, 127.0.0.1:3000 | comma-separated or JSON list; no wildcards |
| `DATABASE_URL` | unset | `postgresql+asyncpg://...`; required in production (needs `ssl=require`) |
| `DB_POOL_SIZE` | `5` | 1–50 |
| `DB_MAX_OVERFLOW` | `10` | 0–50 |
| `DB_POOL_TIMEOUT` | `30` | seconds to wait for a pooled connection |
| `DB_CONNECT_TIMEOUT` | `10` | seconds to open a connection (also bounds the readiness check) |
| `DB_ECHO` | `false` | SQL logging; forbidden in production |
| `SUPABASE_URL` | unset | `https://<ref>.supabase.co`; https required in production |
| `SUPABASE_ANON_KEY` | unset | anon/publishable key; needed for signup/login/refresh/logout only |
| `SUPABASE_JWT_MODE` | `jwks` | `jwks` (ES256/RS256) or `legacy_secret` (HS256) |
| `SUPABASE_JWT_SECRET` | unset | legacy mode only, min 32 chars; secret, never logged |
| `SUPABASE_JWT_ISSUER` | `<SUPABASE_URL>/auth/v1` | expected `iss` |
| `SUPABASE_JWT_AUDIENCE` | `authenticated` | expected `aud` |
| `SUPABASE_JWKS_URL` | `<SUPABASE_URL>/auth/v1/.well-known/jwks.json` | |
| `SUPABASE_JWKS_CACHE_SECONDS` | `600` | JWKS cache lifetime |
| `SUPABASE_HTTP_TIMEOUT` | `10` | seconds, for JWKS and Auth API calls |
| `AUTH_JWT_LEEWAY_SECONDS` | `10` | clock-skew tolerance (0–60) |
| `AUTH_VERIFY_SESSION_REMOTE` | `false` | also validate the session with Supabase on each request |

Precedence: process env > `.env.<APP_ENV>` > `.env`. `APP_ENV` must be set in the
process environment to select the `.env.<APP_ENV>` overlay. Production requires
https origins. Only `*.example` files are committed.

## Database (Supabase PostgreSQL)

Get the connection string from Supabase Dashboard > Connect and use the `postgresql+asyncpg://`
scheme (`postgres://` / `postgresql://` and libpq `sslmode=` are converted automatically).
URL-encode special characters in the password.

- Session pooler (port 5432): default choice for a long-running API server and for migrations.
- Transaction pooler (port 6543): prepared statements are disabled automatically.
- Never use the service-role key here, and never in frontend code. This phase does not use it.

The engine is created at startup but connects lazily, so the app starts even if the database is
down; `/api/v1/health/ready` then returns 503 with a safe reason (`timeout` / `connection_failed`).
Use `DbSessionDep` (`app/api/deps.py`) in routes. It yields one session per request, always
closes it, and never auto-commits.

### Migrations

```bash
cd backend                              # DATABASE_URL must be set (env or .env)
alembic upgrade head                    # apply
alembic downgrade -1                    # revert one step
alembic revision --autogenerate -m "describe change"
alembic current                         # show applied revision
alembic upgrade head --sql              # print SQL without connecting
```

`0001_baseline` creates no tables. Import new model modules in `app/db/models/__init__.py`
so autogenerate can see them. Review autogenerated migrations before applying them.

## Structure

```
backend/
  app/
    main.py            create_app() + `app`
    api/deps.py        shared dependencies
    api/v1/            router.py, endpoints/{health,info}.py
    core/              config, exceptions, lifespan, logging_config
    db/                base, engine, session, health, models/
    middleware/        request_context.py (request id, logging, safe 500s)
    schemas/           common (error envelope), health, info
    services/          system.py
    utils/             clock.py
  migrations/          Alembic env + versions/
  alembic.ini
  tests/
```

Config lives in `core/config.py` (no separate `config/` package: one file, no benefit).

## Error format

```json
{"error": {"code": "not_found", "message": "Not Found", "request_id": "..."}}
```

500s always return a generic message; the traceback is only logged server-side.
Database errors become `503 database_unavailable` or `500 database_error` with no SQL, host or
credentials. In production only the exception class name is logged.

## Authentication (Supabase Auth)

Supabase Auth is the only identity provider: passwords are handled by Supabase and are never
stored or logged by this API. The API verifies Supabase access tokens (JWTs) and exposes the
verified identity to routes.

### Supabase project configuration

1. **Dashboard > Project Settings > API**: copy the *Project URL* → `SUPABASE_URL`, and the
   *anon / publishable key* → `SUPABASE_ANON_KEY`. Do **not** use the `service_role` / secret key.
2. **Dashboard > Project Settings > JWT Keys**: check the signing-key type.
   - Asymmetric keys (ES256 / RS256, default for new projects) → `SUPABASE_JWT_MODE=jwks`.
   - Legacy HS256 shared secret → `SUPABASE_JWT_MODE=legacy_secret` and `SUPABASE_JWT_SECRET`.
3. **Authentication > Providers > Email**: enable it. With *Confirm email* on, `POST /auth/signup`
   returns `email_confirmation_required: true` and no session; with it off it returns a session.
4. **Authentication > URL Configuration**: set the Site URL / redirect URLs to the frontend URL.
5. Local Supabase CLI: `SUPABASE_URL=http://127.0.0.1:54321` (http is rejected in production).

### Endpoints

| Method | Path | Auth | Notes |
|---|---|---|---|
| `POST` | `/api/v1/auth/signup` | – | `{email, password}` (8–72 chars) → `201` |
| `POST` | `/api/v1/auth/login` | – | `{email, password}` → session |
| `POST` | `/api/v1/auth/refresh` | – | `{refresh_token}` → new session (use after a `token_expired` 401) |
| `POST` | `/api/v1/auth/logout` | Bearer | `?scope=local\|global\|others` → `204` |
| `GET` | `/api/v1/auth/me` | Bearer | verified identity |

Request bodies reject unknown fields, so a client cannot submit a user id. Auth responses carry
`Cache-Control: no-store`.

### Protecting a route

```python
from app.api.deps import CurrentUserDep

@router.get("/things")
async def list_things(user: CurrentUserDep) -> ...:
    owner_id = user.id        # verified Supabase user id (UUID): the only identity to trust
```

### What is verified on every request

Signature (via JWKS or the legacy secret), expiry (`exp`, with a small leeway), issuer (`iss`),
audience (`aud`), the allowed algorithm (ES256/RS256 in `jwks` mode, HS256 in `legacy_secret`
mode: `none` and algorithm-confusion tokens are rejected before any key is used), required
claims (`exp`, `sub`, `aud`, `iss`), `sub` is a UUID, and `role == "authenticated"` (so the anon
and service-role API-key JWTs are never accepted). `user_metadata` (user-editable) is never read.

### Error contract

All failures use the standard error envelope.

| Status | `error.code` | When |
|---|---|---|
| 401 | `not_authenticated` | no / non-Bearer `Authorization` header |
| 401 | `invalid_token` | malformed, forged, wrong issuer/audience/algorithm/claims (same message for all) |
| 401 | `token_expired` | valid signature but expired: refresh and retry |
| 401 | `invalid_credentials` | login: wrong email or password |
| 503 | `auth_not_configured` | Supabase settings missing: the API fails closed |
| 503 | `auth_unavailable` | JWKS endpoint / Supabase Auth unreachable (not a statement about the token) |

401 responses include a `WWW-Authenticate: Bearer` header.

### Limitations

- Access tokens are stateless: after logout they stay valid until `exp` (default 1 h) unless
  `AUTH_VERIFY_SESSION_REMOTE=true`.
- No rate limiting of its own on signup/login (Supabase applies its own limits).
- The test suite never contacts a real Supabase project.
