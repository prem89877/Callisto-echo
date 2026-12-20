# CALLISTO ECHO Backend — Deployment & Runtime (Phase 11.5)

This guide prepares the existing FastAPI service for deployment. It does not deploy the service or assume a hosting vendor.

## Runtime architecture

A single FastAPI application is served by Uvicorn. `run.py` reads listener, worker, logging and proxy settings from the environment. The existing async SQLAlchemy engine and Supabase Auth HTTP client are created in the FastAPI lifespan and closed during graceful shutdown. PostgreSQL remains the only application database. The container runs as an unprivileged user and exposes port 8000 by default.

## Environment variables

Set secrets in your hosting platform's secret manager; do not bake `.env` files into images.

| Variable | Default | Purpose |
|---|---|---|
| `APP_ENV` | `development` | `development`, `test`, or `production`; selects `.env.<APP_ENV>` overlay |
| `HOST` | `0.0.0.0` | Uvicorn bind address; use `0.0.0.0` in containers |
| `PORT` | `8000` | Uvicorn listening port (1–65535) |
| `UVICORN_WORKERS` | `1` | Worker processes (1–64); scale only after sizing DB pool capacity |
| `UVICORN_RELOAD` | `false` | Development-only reload; incompatible with multiple workers |
| `UVICORN_PROXY_HEADERS` | `true` | Honor forwarded scheme/client headers |
| `UVICORN_FORWARDED_ALLOW_IPS` | `127.0.0.1` | Trusted proxy IPs/CIDRs; set to the actual proxy addresses, not `*` by default |
| `UVICORN_GRACEFUL_SHUTDOWN_SECONDS` | `30` | Graceful shutdown timeout (1–600 seconds) |
| `LOG_LEVEL` | `info` | `critical`, `error`, `warning`, `info`, `debug`, `trace`; production debug is capped at info |
| `CORS_ORIGINS` | localhost origins | Comma-separated or JSON list of exact browser origins; no wildcard |
| `FRONTEND_URL` | `http://localhost:3000` | Additional allowed origin |
| `CORS_ALLOW_CREDENTIALS` | `false` | Enable only for cookie/credentialed browser requests; Bearer JWT does not require it |
| `API_DOCS_ENABLED` | unset | Docs default enabled outside production and disabled in production; explicit true/false overrides |
| `DATABASE_URL` | unset | PostgreSQL async URL; required in production, TLS required by existing validation |
| `DB_POOL_SIZE` | `5` | Per-worker SQLAlchemy pool size |
| `DB_MAX_OVERFLOW` | `10` | Per-worker overflow connections |
| `DB_POOL_TIMEOUT` | `30` | Pool checkout timeout in seconds |
| `DB_CONNECT_TIMEOUT` | `10` | Database connection timeout in seconds |
| `DB_ECHO` | `false` | SQL echo; forbidden in production |
| `SUPABASE_URL` | unset | Supabase project URL |
| `SUPABASE_ANON_KEY` | unset | Supabase anon/publishable key for Auth API operations; never use service-role key |
| `SUPABASE_JWT_MODE` | `jwks` | `jwks` or `legacy_secret`, matching project signing configuration |
| `SUPABASE_JWT_SECRET` | unset | Legacy HS256 secret only |
| `SUPABASE_JWT_ISSUER` | derived | Expected JWT issuer override |
| `SUPABASE_JWT_AUDIENCE` | `authenticated` | Expected JWT audience |
| `SUPABASE_JWKS_URL` | derived | Optional JWKS endpoint override |
| `SUPABASE_JWKS_CACHE_SECONDS` | `600` | JWKS cache duration |
| `SUPABASE_HTTP_TIMEOUT` | `10` | Supabase HTTP timeout |
| `AUTH_JWT_LEEWAY_SECONDS` | `10` | JWT clock skew tolerance |
| `AUTH_VERIFY_SESSION_REMOTE` | `false` | Ask Supabase to validate active session on protected requests |

### UMCS Context Assembly (Prompt 8)

| Variable | Default | Purpose |
| --- | --- | --- |
| `UMCS_CONTEXT_DEFAULT_MODEL` | `default` | Model id used when the client does not specify one |
| `UMCS_CONTEXT_DEFAULT_BUDGET_TOKENS` | `32000` | Default token budget per assembly request |
| `UMCS_CONTEXT_RESERVED_SYSTEM_TOKENS` | `4000` | Tokens reserved for system instructions |
| `UMCS_CONTEXT_RESERVED_USER_TOKENS` | `2000` | Tokens reserved for the user command |
| `UMCS_CONTEXT_CHARS_PER_TOKEN_APPROX` | `4` | Conservative chars-per-token estimate |
| `UMCS_CONTEXT_REQUIRE_VERIFIED_MODEL` | `false` | Refuse to serve unverified models when true |

**Unverified-quota warning:** the historical Gemini model names and limits
recorded in the planning document (3.8 Flash / 3.6 Flash / 3 Flash / 2.5 Flash
with RPM 5, TPM 250 000, RPD 20) are marked **UNVERIFIED** in the model
registry. Validate each value against current official Google documentation
before enabling them in production. Context-window capacity and API quotas
(RPM/TPM/RPD) are distinct and may differ per model.

`APP_ENV` should be set in the process environment so the matching `.env.<APP_ENV>` file is selected. Process environment variables take precedence over `.env.<APP_ENV>`, which takes precedence over `.env`. Only example env files are committed. Production requires a valid PostgreSQL URL with SSL and explicit HTTPS frontend origins. Never commit real credentials.

## Local development

```bash
cd backend
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
python -m pip install -r requirements-dev.txt
cp .env.example .env  # Windows: Copy-Item .env.example .env
APP_ENV=development UVICORN_RELOAD=true python run.py
```

PowerShell equivalent: `$env:APP_ENV="development"; $env:UVICORN_RELOAD="true"; python run.py`.

Liveness: `GET http://localhost:8000/api/v1/health` (no DB dependency). Readiness: `GET http://localhost:8000/api/v1/health/ready` (checks DB and returns 503 if unavailable). Interactive docs are enabled by default in development.

## Production process (without Docker)

Provide production environment variables through the process manager/hosting platform. Set `APP_ENV=production`, `AISL_PROVENANCE_SIGNING_KEY` (at least 32 bytes, required; use `AISL_PROVENANCE_SIGNING_KEY_PREVIOUS` for verify-only key rotation), `RAZORPAY_WEBHOOK_SECRET` (the webhook route answers 503 without it), `DATABASE_URL`, exact `CORS_ORIGINS`, `FRONTEND_URL`, and the Supabase settings needed by your auth mode. Then:

```bash
cd backend
python -m pip install -r requirements.txt
APP_ENV=production python run.py
```

Set `UVICORN_WORKERS` according to CPU and database connection limits. Total possible DB connections are approximately `workers * (DB_POOL_SIZE + DB_MAX_OVERFLOW)` per service instance. If behind a reverse proxy, set `UVICORN_FORWARDED_ALLOW_IPS` to its trusted IP/CIDR range. Do not use `*` unless the proxy trust boundary is intentionally unrestricted and understood.

## Docker build and run

From the repository root:

```bash
docker build -f backend/Dockerfile -t callisto-echo-backend:phase-11.5 backend
docker run --rm -p 8000:8000 \
  -e APP_ENV=production \
  -e DATABASE_URL="$DATABASE_URL" \
  -e FRONTEND_URL="https://your-frontend.example" \
  -e CORS_ORIGINS="https://your-frontend.example" \
  -e SUPABASE_URL="$SUPABASE_URL" \
  -e SUPABASE_ANON_KEY="$SUPABASE_ANON_KEY" \
  callisto-echo-backend:phase-11.5
```

Supply the real `DATABASE_URL` and Supabase values from a secure environment; the command above intentionally reads them from shell variables. The Docker health check calls the liveness endpoint, not readiness, so a temporary database outage does not cause the process to be treated as dead. Container port can be changed with `PORT` and the published host mapping must match it.

## Validation and troubleshooting

```bash
cd backend
pytest
ruff check .
python -m compileall -q app run.py
```

- Startup exits early for invalid settings; inspect the variable names and safe validation message, not secret values.
- `/api/v1/health` is process liveness; `/api/v1/health/ready` is database readiness.
- A 503 readiness response usually means the DB URL/network/TLS/credentials need checking. Never paste connection strings into logs or tickets.
- CORS errors mean the browser origin is not an exact member of `CORS_ORIGINS` or `FRONTEND_URL` (scheme and port matter).
- Production docs are disabled by default. Set `API_DOCS_ENABLED=true` only if public API schema exposure is approved.
- If requests report the wrong scheme/client address behind a proxy, verify proxy header forwarding and narrow `UVICORN_FORWARDED_ALLOW_IPS` to trusted proxies.
- Graceful shutdown allows in-flight work to finish up to `UVICORN_GRACEFUL_SHUTDOWN_SECONDS`; the app lifespan closes Supabase HTTP and SQLAlchemy resources.

## Prompt 7 — Retrieval Performance Tuning

### pgvector Configuration
- HNSW index: `ix_umcs_embeddings_vector_hnsw` (cosine, 1536-dim)
- Default `ef_search`: 40 (configurable via `UMCS_RETRIEVAL_DEFAULT_EF_SEARCH`)
- Max `ef_search`: 400 (configurable via `UMCS_RETRIEVAL_MAX_EF_SEARCH`)
- Iterative scan: enabled by default (`UMCS_RETRIEVAL_ITERATIVE_SCAN_ENABLED`)

### Composite Indexes (Migration 0024)
- `ix_memory_records_owner_status_kind`: owner + status + kind
- `ix_memory_records_owner_category`: owner + category
- `ix_memory_records_owner_origin`: owner + origin_type
- Exact match reuses the existing `ix_memory_records_content_hash_owner` (owner + content_sha256); no btree on raw `content` (up to 20,000 chars)

### Timeout Configuration
- Default retrieval timeout: 5s (`UMCS_RETRIEVAL_DEFAULT_TIMEOUT_SECONDS`)
- Max allowed: 30s
- Prevents runaway queries under load

### Tuning Recommendations
- Increase `ef_search` for better recall at cost of latency
- Disable iterative scan for low-latency requirements
- Adjust `min_similarity` threshold based on embedding quality
- Monitor `elapsed_ms` and `scanned_candidates` metrics

## Deployment status

No deployment is performed by this phase. A successful image build or local runtime check is not evidence of deployment to a hosting provider.

## AISL shared provenance store (migration 0032)

- Production keeps provenance records in PostgreSQL (`public.aisl_provenance_records`), never in process memory. Without a PostgreSQL `DATABASE_URL`, memory writes answer 503 `provenance_unavailable` (fail closed).
- Apply migration `0032` (`alembic upgrade head`) before deploying this version. On Supabase apply it manually, only after approval.
- Env: `AISL_PROVENANCE_TTL_SECONDS` (default 86400, 60..604800), `AISL_PROVENANCE_MAX_PER_OWNER` (default 10000).
- Purge expired rows manually or from an external scheduler (no built-in scheduler): `SELECT public.aisl_provenance_purge_expired();`
- Key rotation: keep `AISL_PROVENANCE_SIGNING_KEY_PREVIOUS` for at least `AISL_PROVENANCE_TTL_SECONDS` after switching the signing key.

## AISL agent transport (mTLS, G6)

- Off by default. `AISL_AGENT_TRANSPORT_ENABLED=true` needs `AISL_AGENT_MTLS_CA_FILE`, `AISL_AGENT_MTLS_CERT_FILE` and `AISL_AGENT_MTLS_KEY_FILE` (paths from your secret manager; never commit them). Optional: `AISL_AGENT_MTLS_HOST` (default 127.0.0.1), `AISL_AGENT_MTLS_PORT` (default 8443, separate from the API port), `AISL_AGENT_MTLS_CERT_EXPIRY_WARN_DAYS` (default 14).
- Agent client certificates must carry the SAN `URI:spiffe://callisto/agent/<agent-id>`; the CA must sign both server and agent certificates. TLS 1.2+ only.
- The app refuses to start when enabled and a file is missing/unreadable/invalid/expired, or when the integration has not injected `app.state.aisl_agent_identities` and `app.state.aisl_agent_capability_verifier`. Without `app.state.aisl_agent_handler` valid messages get a `no_handler` error.
- Run one worker per listener (the port is bound per process). Replay protection is in-memory (per process); shared Redis replay is an open item.
- Rotation: replace the files and restart; during a CA change trust both CAs until every agent has a new certificate.
