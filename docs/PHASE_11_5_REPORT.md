# CALLISTO ECHO — Phase 11.5 Report

## Files created

- `backend/run.py` — environment-driven Uvicorn entry point.
- `backend/Dockerfile` — non-root container image and liveness health check.
- `backend/.dockerignore` — excludes local secrets, caches, and tests from image context.
- `backend/DEPLOYMENT.md` — provider-neutral runtime, Docker, environment, and troubleshooting guide.
- `backend/tests/test_runtime_config.py` — runtime and docs configuration coverage.

## Files modified

- `backend/app/core/config.py` — HOST, PORT, LOG_LEVEL, configurable docs exposure, and CORS credentials settings.
- `backend/app/main.py` — applies configured CORS credentials behavior.
- `backend/app/core/logging_config.py` — uses configured log level and prevents production debug logging.
- `backend/.env.example` and `backend/.env.production.example` — safe runtime/CORS/docs examples.
- `backend/README.md` — updated startup and deployment references.
- `backend/tests/conftest.py` — isolates the new environment variables in tests.
- `backend/tests/test_cors.py` — validates default-deny credentials and explicit opt-in.

## Architecture

The existing single FastAPI application remains the service boundary. Uvicorn is started through `python run.py`, reading host, port, worker count, reload, proxy trust, log level, and graceful-shutdown timeout from environment variables. Existing FastAPI lifespan management continues to own the SQLAlchemy engine and Supabase Auth HTTP client lifecycle. Docker runs as an unprivileged user; its health check targets liveness, while the existing readiness endpoint continues to validate the database.

CORS origins remain exact and explicit. Credentialed CORS defaults off because the current API uses Bearer JWT authorization; it can be enabled explicitly if cookie credentials become necessary. API docs default on outside production and off in production, with an explicit override.

## Dependencies

No new runtime or development dependencies were added. Existing bounded dependency ranges were retained.

## Validation actually performed

- `python -m compileall -q app run.py`: passed.
- Development startup through `python run.py`: passed; `GET /api/v1/health` returned HTTP 200 and shutdown completed cleanly.
- `python -m pytest -q`: 258 passed, 22 failed because this execution environment lacks `aiosqlite` and `asyncpg`; failures are in existing DB engine/session/health/migration paths and a production docs startup test that initializes the database engine. These are declared in project dependency files; install `requirements-dev.txt` to run the complete suite.
- `ruff check .`: not run; Ruff is not installed in this execution environment.
- Docker build: not run; Docker CLI/daemon is unavailable.
- Production runner smoke test: could not complete because `asyncpg` is not installed in this execution environment. The production settings were accepted, but startup stopped when SQLAlchemy imported its PostgreSQL driver.
- No live Supabase credentials or database were supplied, so no external database/auth connectivity test was claimed.

## Required production configuration

At minimum: `APP_ENV=production`, `DATABASE_URL` (PostgreSQL with `ssl=require` or stricter), `FRONTEND_URL` and `CORS_ORIGINS` (exact HTTPS origins), plus `SUPABASE_URL` and `SUPABASE_ANON_KEY` for Auth API operations. Configure JWT mode and legacy secret only if the Supabase project uses legacy HS256. Set `HOST`, `PORT`, `UVICORN_WORKERS`, and trusted proxy IPs as required by the platform. Store credentials in the platform secret manager.

## Commands

Local development:

```bash
cd backend
python -m pip install -r requirements-dev.txt
APP_ENV=development UVICORN_RELOAD=true python run.py
```

Production process:

```bash
cd backend
python -m pip install -r requirements.txt
APP_ENV=production python run.py
```

Docker:

```bash
docker build -f backend/Dockerfile -t callisto-echo-backend:phase-11.5 backend
docker run --rm -p 8000:8000 --env-file /secure/path/backend.env callisto-echo-backend:phase-11.5
```

Quality checks:

```bash
cd backend
pytest
ruff check .
python -m compileall -q app run.py
```

## Remaining requirements / status

A deployment operator must supply real production secrets, database connectivity, frontend origins, proxy trust configuration, and hosting-specific port settings. Run the full test suite and Docker build in an environment with project dependencies and Docker available. This phase does not deploy the service. Phase 11.5 is complete; no later roadmap phase was started.
