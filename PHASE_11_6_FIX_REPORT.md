# CALLISTO ECHO — Phase 11.6 Fix & Verification Report

**Environment limits for this run:** no network (pip/npm registry unreachable), no Docker CLI, no Supabase/PostgreSQL credentials. Installed Python packages relevant to the project: only `PyJWT 2.7.0` and `cryptography` (no fastapi, sqlalchemy, pydantic, httpx, pytest, ruff, mypy). No `node_modules`. Everything below is what was actually executed or read; nothing is estimated.

## A. Executive Summary
- **Initial audit:** PARTIALLY READY (backend 258 pass / 22 fail-blocked; frontend 12 pass / 1 fail; typecheck, lint, Docker, live DB not verified).
- **Reproduced:** frontend failure (`ERR_MODULE_NOT_FOUND: marked`), 12 pass / 1 fail.
- **Root cause found (frontend):** `package-lock.json` is out of sync with `package.json` — `marked` (`18.0.10`) is declared and imported (`lib/message-content.ts`, `components/chat/markdown-renderer.tsx`) but has no entry in the lockfile (neither in root `dependencies` nor as `node_modules/marked`). `npm ci` will fail on any machine until the lockfile is regenerated online.
- **Source fixes made (3 verified defects, 4 files):** Ruff E501 (2 files), Ruff I001 import order (1 file), Docker HEALTHCHECK hard-coded port/prefix (1 file).
- **Deep static audit:** full read of config, auth verifier/deps/endpoints/Supabase client, error handling, middleware, logging, DB engine/session/health/migrations, env examples, Dockerfile/.dockerignore, frontend Markdown renderer. No security defect found.
- **Not possible here:** dependency install, backend tests, typecheck, ESLint, Ruff/mypy, build, Docker, live DB.
- **Final verdict: PARTIALLY READY.**

## B. Failure-by-Failure Analysis
| Failure | Root cause | File | Fix | Verification |
|---|---|---|---|---|
| Frontend test `tests/message-content.test.ts` | `marked` not installed; lockfile lacks `marked` | `package-lock.json` (NOT modified) | Not fixed: needs online `npm install` for a real entry + integrity hash. I did not hand-write one (would fabricate a hash; `marked@18.0.10` could not be checked against the registry). | Reproduced 12 pass / 1 fail; unchanged after my edits (expected). |
| 22 backend tests | Declared deps `asyncpg` (`requirements.txt`) / `aiosqlite` (`requirements-dev.txt`) not installed. Declarations are in the correct files; `aiosqlite` correctly stays dev-only. | — | No manifest change needed. | **Not reproduced**: fastapi/sqlalchemy/pytest also absent here, so no backend test ran. Environment cause is plausible but unconfirmed by me. |
| TypeScript blocked | No `node_modules` | — | None possible | BLOCKED |
| Lint not verified (found by manual scan) | (1) `config.py:313` and `run.py:24` exceed line-length 100 (E501). (2) `verifier.py` imports unsorted (I001; introduced in Phase 11.4). | `backend/app/core/config.py`, `backend/run.py`, `backend/app/auth/verifier.py` | Reformatted lines (same logic); sorted imports. | `compileall` PASS; heuristic isort-order scan of all backend `.py` files now clean; no line > 100 in changed files. Real Ruff NOT RUN. |
| Docker HEALTHCHECK (new finding) | Hard-coded `127.0.0.1:8000/api/v1/health`, while `PORT` and `API_V1_PREFIX` are configurable (DEPLOYMENT.md says port can change). With any other `PORT`, container would be reported unhealthy even though app is fine. | `backend/Dockerfile` | HEALTHCHECK now reads `PORT` and `API_V1_PREFIX` (defaults 8000 and /api/v1). | Extracted the exact command and ran it against a local stub server: returns 0 with custom port+prefix, 1 on wrong path. This is NOT a Docker build/run. |

## C. Files Changed
- `backend/app/core/config.py` — `docs_enabled`: long return split into `if`/`return` (same logic).
- `backend/run.py` — long `reload` expression split into `reload_flag` + `reload` (same logic).
- `backend/app/auth/verifier.py` — import statements sorted (no behavioural change).
- `backend/Dockerfile` — HEALTHCHECK uses `PORT` and `API_V1_PREFIX`.

## D. Dependency Changes
None. `package-lock.json` must be regenerated (see I).

## E. Test Results
| Check | Before | After | Result |
|---|---|---|---|
| Backend tests (`pytest -q`) | 258 pass, 22 fail/blocked | not runnable (deps absent) | BLOCKED |
| Frontend tests (`npm test`) | 12 pass, 1 fail | 12 pass, 1 fail | FAIL (missing `marked`) |
| Python compile (`python -m compileall -q app migrations run.py tests`) | PASS | PASS | PASS |
| Ad-hoc JWT verifier checks (11 cases, PyJWT 2.7.0, stubbed user model; NOT the project suite) | — | 11/11 behaved as expected: valid accepted; expired, wrong aud, wrong iss, `service_role`, missing/invalid `sub`, forged signature, `alg:none`, malformed, HS256-token-vs-JWKS-mode (algorithm confusion) all rejected | PASS (supplementary only) |
| TypeScript | Blocked | Blocked | BLOCKED |
| ESLint | Not verified | Not verified | NOT VERIFIED |
| Ruff / mypy | Not run | Manual E501 + import-order scans only | NOT VERIFIED |
| Frontend build | — | Not run | BLOCKED |
| Docker build/run | Not verified | Not verified | NOT VERIFIED |
| Live DB / Supabase | Not verified | Not verified | NOT VERIFIED |

## F. Infrastructure Verification (static review)
- **Dockerfile:** `python:3.12-slim`, runtime deps only, non-root user, `HOST=0.0.0.0`, `APP_ENV=production`, no secrets, `.dockerignore` excludes `.env*` (keeps `*.example`) and tests. HEALTHCHECK fixed (above). Build/run NOT VERIFIED.
- **Config:** production forces DEBUG off, https origins, PostgreSQL with `ssl=require`+, DB_ECHO off; SQLite only with `APP_ENV=test`; placeholders (`<...>`) rejected; legacy JWT secret min 32 chars; https required for Supabase URLs. Reviewed; no defect.
- **DB:** asyncpg for production, Supabase transaction-pooler (port 6543) disables prepared-statement caches; lazy connect; readiness does a real `SELECT 1` with timeout; engine disposed in lifespan `finally`; sessions request-scoped, no auto-commit. Alembic reads URL from settings. Reviewed; no defect. Live connection NOT VERIFIED.
- **Env examples:** consistent with code; placeholders fail validation (safe); service-role key explicitly prohibited.

## G. Security Findings (static review; not a penetration test or certification)
- No confirmed vulnerability. Verified by reading and by the supplementary JWT checks: algorithm allow-list chosen by config (not token), signature+exp+iss+aud+required claims enforced, `role` must be `authenticated`, identity only from verified `sub`, request bodies reject unknown fields (`extra=forbid`), `user_metadata` excluded from identity.
- CORS: explicit origins only, wildcard rejected, credentials opt-in, https enforced in production.
- Errors/logging: generic 500 envelope, validation errors omit submitted input, DB error text not exposed, tokens/passwords not logged, request IDs validated.
- Frontend: no service-role/`NEXT_PUBLIC` secrets; Markdown rendered via lexer tokens into React elements (raw HTML stays text, links limited to http/https/mailto, images rendered as safe links); the only `dangerouslySetInnerHTML` is a static theme-init constant.
- Observation (not a defect): in production, missing Supabase config makes protected routes return 503 rather than failing startup.
- **Not tested:** runtime auth/CORS/protected-route behaviour via the project test suite, real Supabase tokens, secret scanning beyond reading, dependency CVEs.

## H. Remaining Blockers
1. `package-lock.json` missing `marked` → regenerate online; verify `marked@18.0.10` exists.
2. Backend deps not installed → 22 tests unconfirmed; full suite unrun.
3. TypeScript, ESLint, Ruff, mypy, `next build` not run.
4. Docker build/run not run (HEALTHCHECK change unverified in a real container).
5. Live Supabase/PostgreSQL checks need credentials.

## I. Exact Rerun Commands
```bash
# Frontend (repo root) — regenerates lockfile with marked
npm install
git diff package-lock.json   # confirm marked entry added
npm ci && npm test && npm run typecheck && npm run lint && npm run build

# Backend
cd backend
python -m pip install -r requirements-dev.txt
python -m compileall -q app migrations run.py tests
pytest -q
ruff check app migrations tests
mypy app

# Docker (repo root)
docker build -f backend/Dockerfile -t callisto-echo-backend:phase-11.6 backend
docker run --rm -d --name ce -p 8000:8000 --env-file backend/.env.production callisto-echo-backend:phase-11.6   # use real values from a secret manager
docker inspect --format '{{.State.Health.Status}}' ce   # expect: healthy
```

## J. Final Verdict
**PARTIALLY READY** — required checks remain blocked/unverified.
