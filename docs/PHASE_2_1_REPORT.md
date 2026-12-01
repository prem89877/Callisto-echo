# Phase 2.1 — Backend Foundation & FastAPI Setup

## Status
Code written. **Not executed in the authoring environment** (no network, so dependencies
could not be installed). Verified there: all files compile (`python -m compileall`).
NOT run: pip install, uvicorn, pytest, ruff, live endpoint/CORS/docs checks.

Run the checks yourself (see `backend/README.md`) and record results below.

| Check | Result |
|---|---|
| `pip install -r requirements-dev.txt` | _not run_ |
| `pytest` | _not run_ |
| `ruff check .` | _not run_ |
| `uvicorn app.main:app` + `/api/v1/health`, `/api/v1/`, `/docs`, `/redoc` | _not run_ |

## Endpoints
- `GET /api/v1/health` — status, version, api_version, environment, timestamp
- `GET /api/v1/` — API info
- `GET /docs`, `/redoc`, `/api/v1/openapi.json` (disabled in production)

## Decisions
- `FRONTEND_URL` is merged into allowed CORS origins; wildcards rejected everywhere.
- Production: `DEBUG=false` and https-only origins enforced at startup.
- 500s are produced in `RequestContextMiddleware` (inside CORS) so browsers still get CORS headers.
- `debug` is not passed to FastAPI (Starlette debug mode leaks tracebacks).
- Config in `core/config.py` instead of a separate `config/` package.

## Known issues / caveats
- Dependency versions are ranges, not pinned lockfile; not verified against live installs.
- `.env.<APP_ENV>` overlay needs `APP_ENV` in the process environment.
