# CALLISTO ECHO — Problem 4 (AASF) — Prompt 1/9
# Existing Architecture Review & Integration Planning

**Status:** Review only. No implementation code was written. Nothing here is implemented or tested.
**Basis:** Static read of `callisto-echo.zip` (227 entries). Nothing was installed, built or run.

---

## 0. Headline finding

**None of the 12 modules named in the prompt exist in this codebase** (CCTDE, WORE, AISL, NEIA, IARE, CIMS, UMCS, TOME, SREM, BREM, Local Native Browser, Action Intent Ledger). A case-insensitive search for each acronym, plus `ledger`, `playwright`, `agent`, `vault`, `payment`, `approval`, `AASF`, returned **zero matches in backend code or backend config** (the only hits for generic words like `browser`/`notification` are frontend UI code, e.g. toasts and clipboard helpers).

The project is currently a **foundation**: a Next.js chat UI that runs on a local simulation, plus a FastAPI backend with health, info and Supabase-Auth endpoints and an empty database. Per `backend/README.md`: "No business tables, LLM or workers yet."

Consequence: AASF cannot yet be wired to existing WORE/AISL/SREM/etc. Either those modules live in another repository/zip not provided, or they are not built yet. **This is unresolved and must be confirmed by you before Prompt 2.**

---

## 1. Existing architecture report

### 1.1 Folder structure (actual)
```
/                       Next.js 16 frontend (app/, components/, config/, hooks/, lib/, types/, tests/, docs/)
/backend                FastAPI backend
  app/core              config.py, exceptions.py, lifespan.py, logging_config.py
  app/api               deps.py, v1/router.py, v1/endpoints/{health,info,auth}.py
  app/auth              verifier.py, supabase_client.py, models.py, service.py, exceptions.py, http_errors.py
  app/db                base.py, engine.py, session.py, health.py, models/ (EMPTY registry)
  app/middleware        request_context.py (request-ID, logging, safe 500)
  app/schemas           common, health, info, auth
  app/services          system.py only
  app/utils             clock.py
  migrations/versions   20261201_0001_baseline.py (intentionally empty)
  tests/                ~20 pytest files (config, cors, errors, health, db_*, auth_*, migrations)
```

### 1.2 Per-area findings (from the checklist in the prompt)

| Area | Finding |
|---|---|
| Backend architecture | FastAPI app factory (`create_app`), settings in `app.state`, lifespan creates DB engine + Supabase client. Layout is router → deps → service/client. Pydantic v2, SQLAlchemy 2 async, asyncpg, Alembic. |
| Frontend architecture | Next.js 16 / React 19 / Tailwind 4. Chat UI only. `hooks/use-simulated-generation.ts` states "Nothing leaves the browser": **the frontend does not call the backend at all.** Attachments keep only the file name. |
| Supabase integration | Auth only: signup/login/refresh/logout/me via `SupabaseAuthClient`; JWT verification via JWKS (default) or legacy secret. No Supabase Storage, Realtime or RLS usage in code. |
| PostgreSQL | Engine/session/readiness infrastructure exists. **Zero tables.** Baseline migration `0001` is empty. `db/models/__init__.py` registers nothing. |
| Authentication | Solid. `AuthenticatedUser` (frozen) carries `id`, `email`, `role`, `is_anonymous`, `session_id`, `authentication_level` (aal1/aal2), `auth_provider`, `token_expires_at`. Algorithm allow-list is config-driven; `auth_verify_session_remote` (default `False`) optionally checks the session with Supabase. `CurrentUserDep` is the standard protected-route dependency. |
| API routes | `GET /`, `GET /health`, `GET /health/ready`, `POST` ×4 and `GET /auth/me` under `/auth`. Prefix `/api/v1`. |
| Existing security modules | Only auth verifier, CORS rules, error envelope that hides internals, request-ID validation, secret handling (`SecretStr`). **No** prompt-injection, taint, classification, approval or policy code. |
| Browser automation | None. |
| Agent execution | None. No worker, queue, scheduler or LLM client. |
| Notification architecture | None (frontend toasts are UI-only). |
| Testing infrastructure | Backend pytest (config in `pyproject.toml`), Ruff, mypy (strict-ish). Frontend: Node test runner on `tests/*.test.ts`. |
| Shared utilities | `app/utils/clock.py`, `core/exceptions.py` (`AppError` with `code`), `schemas/common.py` (`ErrorResponse`). |

### 1.3 Project health (from your own `PHASE_11_6_FIX_REPORT.md`, not re-verified by me)
Verdict there: **PARTIALLY READY.** Open items: `package-lock.json` lacks `marked`; backend tests not runnable without deps; TypeScript/ESLint/Ruff/mypy/Docker/live DB not run.

---

## 2. Existing module responsibility matrix

| Module | Role in prompt | Found in code? | Evidence | Status |
|---|---|---|---|---|
| CCTDE | (expansion not given) | No | 0 matches | **Missing** |
| WORE | Execution runs, checkpoints, workflow states | No | 0 matches | **Missing** |
| AISL | Injection detection, threat/sensitivity classification, taint | No | 0 matches | **Missing** |
| NEIA | Browser source provenance | No | 0 matches | **Missing** |
| IARE | (expansion not given) | No | 0 matches | **Missing** |
| CIMS | External notification provider adapters | No | 0 matches | **Missing** |
| UMCS | Memory + Sensitive Vault storage boundaries | No | 0 matches | **Missing** |
| TOME | (expansion not given) | No | 0 matches | **Missing** |
| SREM | Central Notification Service | No | 0 matches | **Missing** |
| BREM | (expansion not given) | No | 0 matches | **Missing** |
| Local Native Browser | Browser sessions | No | 0 matches | **Missing** |
| Action Intent Ledger | Central action ledger (A4) | No | 0 matches, no ledger table | **Missing** |
| Auth (Supabase) | Identity | Yes | `backend/app/auth/*` | **Exists** |
| Request context / error envelope | Cross-cutting | Yes | `middleware/`, `core/exceptions.py` | **Exists** |

Expansions for CCTDE, IARE, TOME, BREM were not provided. I did not guess them.

---

## 3. A1–A12 amendment integration matrix

Only the titles of A1–A12 were provided, not their full text. Status below is judged against titles and the ownership rules; detailed acceptance criteria are **unresolved**.

| # | Amendment | Existing foundation | Status | Blocked by |
|---|---|---|---|---|
| A1 | Local Browser Session Security | None | Missing | Local Native Browser, NEIA |
| A2 | Payment Safety | None | Missing | AASF core, ledger, approvals |
| A3 | Human Approval & Standing Approval | `CurrentUserDep`, `authentication_level` (aal2 can support step-up) | Missing (identity base only) | AASF core, DB tables, SREM |
| A4 | Centralized Action Intent Ledger | DB infra + Alembic only | Missing | DB tables |
| A5 | Data Classification & Sensitive Vault | None; `SecretStr` for config only | Missing | AISL (classification), UMCS (vault) |
| A6 | Absolute 30-Minute Email Verification | Supabase signup exists; email-confirm behaviour is Supabase-side | Missing / partly dependent on Supabase settings | See conflict C2 |
| A7 | Browser Session Expiry Detection | JWT expiry only (not browser sessions) | Missing | Local Native Browser |
| A8 | Notification Integration & Security | None | Missing | SREM, CIMS |
| A9 | Side-Effect Classification | None | Missing | AASF core, action catalogue |
| A10 | Configurable High-Value Order Threshold | `Settings` pattern (pydantic-settings) can host it | Missing (config pattern available) | A2 |
| A11 | Admin Access & Privacy Security | Only `role == authenticated` is accepted; **no admin role concept exists** | Missing | Role model decision (C4) |
| A12 | Complete MVP & Pilot Security Readiness | Partial: CORS, error hygiene, secret handling, prod config validation | Partially | Everything above |

---

## 4. Missing functionality report
1. Every module in section 2 (all 12).
2. Any business table; any ledger, approval, policy, audit or vault storage.
3. Frontend → backend integration (UI is simulated).
4. Background workers / queue (WORE will need one; none exists).
5. Authorization beyond authentication: no roles, scopes, ownership checks, admin model.
6. Rate limiting and brute-force controls (only Supabase-side 429 mapping).
7. Audit logging as a durable store (only process logs).
8. Notification delivery, approval UI, payment flow.

## 5. Duplicate functionality report
- `backend/tests/generation.test.ts` and `backend/tests/toast.test.ts` are **byte-identical** to `tests/generation.test.ts` / `tests/toast.test.ts` (frontend tests misplaced in the Python test folder).
- `backend/PHASE_11_5_REPORT.md` is **byte-identical** to `docs/PHASE_11_5_REPORT.md`.
- No duplicated PDP, notification or ledger logic exists (nothing exists). Rule going forward: AASF must not create them.

*I did not delete anything (prompt forbids it); cleanup is a recommendation only.*

---

## 6. Dependency diagram
```mermaid
flowchart LR
  AUTH[Supabase Auth + CurrentUserDep]:::ok --> AASF
  DB[(PostgreSQL + Alembic)]:::ok --> LEDGER[Action Intent Ledger]:::miss
  LEDGER --> AASF[AASF - PDP]:::miss
  AISL[AISL signals]:::miss --> AASF
  UMCS[UMCS / Sensitive Vault]:::miss --> AASF
  NEIA[NEIA provenance]:::miss --> AISL
  AASF -->|decision| WORE[WORE execution]:::miss
  AASF -->|notify request| SREM[SREM Notification Service]:::miss
  SREM --> CIMS[CIMS provider adapters]:::miss
  WORE --> LNB[Local Native Browser]:::miss
  classDef ok fill:#d4f4dd,stroke:#2a7;
  classDef miss fill:#fde2e2,stroke:#c44;
```
Green = exists, red = not found in this repo.

## 7. Component architecture diagram (target)
```mermaid
flowchart TB
  subgraph Frontend
    UI[Chat UI] --> APPR[Approval UI - future]
  end
  subgraph Backend[FastAPI]
    API[/api/v1 routes/] --> AASF
    subgraph AASF[AASF - single PDP]
      POL[Policy engine] --- RISK[Risk + side-effect classifier]
      POL --- APP[Approval + standing approval]
      POL --- SES[Session security]
      POL --- PAY[Payment safety]
      POL --- VER[Approval verification]
    end
    AASF --> LEDGER[Action Intent Ledger]
  end
  AISL -.signals.-> AASF
  AASF -->|authorized action| WORE
  AASF -->|notification request| SREM
```

## 8. Data-flow diagram (controlled action)
```mermaid
sequenceDiagram
  participant LLM as LLM/Agent
  participant WORE
  participant AASF as AASF (PDP)
  participant AISL
  participant L as Ledger
  participant SREM
  participant U as User
  LLM->>WORE: proposes action (untrusted)
  WORE->>AASF: authorize(action intent, user, context)
  AASF->>AISL: fetch security signals
  AASF->>L: record intent + decision
  alt approval required
    AASF->>SREM: request approval notification
    SREM->>U: deliver
    U->>AASF: approve/deny (authenticated)
  end
  AASF-->>WORE: decision (allow/deny/needs-approval)
  WORE->>WORE: execute only if allowed
```
The LLM never calls AASF to approve itself; approval input comes only from the authenticated user.

## 9. Trust-boundary diagram
```mermaid
flowchart LR
  subgraph Untrusted
    LLMOUT[LLM output]
    WEB[Web content / NEIA sources]
    FE[Frontend input]
  end
  subgraph Semi[Signals only]
    AISL2[AISL signals]
  end
  subgraph Trusted[Server trust zone]
    AASF2[AASF PDP]
    LED[Ledger]
    AUTH2[Verified JWT identity]
  end
  LLMOUT --> AISL2 --> AASF2
  WEB --> AISL2
  FE -->|bearer token| AUTH2 --> AASF2
  AASF2 --> LED
```
Existing rule already in code that AASF should reuse: identity comes only from the verified `sub`; never from body/query/headers.

---

## 10. Proposed AASF folder structure (proposal; nothing created)
```
backend/app/aasf/
  __init__.py
  README.md
  config.py            # AASF settings (A10 threshold etc.) via existing Settings pattern
  contracts.py         # request/decision types shared with WORE/AISL
  pdp.py               # single decision entry point
  risk.py              # risk + side-effect classification (A9)
  approvals.py         # human + standing approval (A3)
  verification.py      # approval verification, 30-min rule (A6)
  session_security.py  # A1/A7 decisions (consumes browser signals)
  payment.py           # A2/A10
  recovery.py          # controlled recovery decisions
  ledger.py            # A4 access layer (table owner decision pending, see C3)
  classification_policy.py   # A5 policy only; classification itself stays in AISL
  admin_privacy.py     # A11
  audit.py
backend/app/api/v1/endpoints/aasf.py
backend/app/db/models/aasf_*.py
backend/app/schemas/aasf.py
backend/tests/aasf/
```
AASF contains **no** notification delivery, no taint tracking, no vault storage, no execution state.

## 11. Database change plan (proposal only)
Current: zero tables. All names below are **proposed, not existing**; final schema is unresolved until Prompt 2+.

| Proposed table | Purpose | Amendment |
|---|---|---|
| `aasf_action_intents` | Central ledger of intended actions | A4 |
| `aasf_decisions` | PDP decisions (append-only) | core |
| `aasf_approvals` | Human approvals incl. expiry, verification state | A3, A6 |
| `aasf_standing_approvals` | Scoped standing approvals | A3 |
| `aasf_policy_settings` | Per-user/org thresholds | A10 |
| `aasf_audit_events` | Security audit trail | A11, A12 |

Rules: Alembic revision after `0001`; Row-Level Security decision needed (code currently uses a direct asyncpg connection, which bypasses RLS unless roles are set — **unresolved**); sensitive vault data stays in UMCS, not here.

## 12. API integration plan (proposal)
- Internal Python interface first: `pdp.authorize(...)` consumed in-process by WORE (no HTTP hop; avoids a second trust boundary).
- HTTP routes under `/api/v1/aasf/*` only for user-facing approval actions (list pending, approve, deny, revoke standing approval), all behind `CurrentUserDep`.
- Reuse existing `ErrorResponse` envelope and `AppError`.
- Register in `api/v1/router.py` and add `aasf` to `OPENAPI_TAGS` in `main.py`.

## 13. Security risk report

| ID | Risk | Severity | Note |
|---|---|---|---|
| R1 | AASF built before WORE/AISL/ledger exist → contracts guessed | High | Confirm where those modules live |
| R2 | `auth_verify_session_remote=False` by default: revoked sessions stay valid until JWT expiry | High for approvals | Approvals/payments should require remote session check or short token age |
| R3 | No admin role model; A11 undefined | High | Decide role source (server-controlled `app_metadata` only, never `user_metadata`) |
| R4 | Approval spoofing via LLM/web content | High | Approval input must come only from authenticated user channel |
| R5 | No RLS plan with direct DB connection | Medium | See section 11 |
| R6 | No rate limiting on auth/approval endpoints | Medium | |
| R7 | Process logs are the only audit trail | Medium | Needs append-only audit table |
| R8 | Frontend is simulated; no approval UI | Medium | |
| R9 | Test/lint/build never verified (per 11.6 report) | Medium | AASF would sit on an unverified base |
| R10 | Stray frontend tests in `backend/tests` | Low | Cleanup |

## 14. Technical conflicts and unresolved items

- **C1 (blocking):** Prompt assumes existing modules; repo has none. Unresolved — need the other repo/zip or confirmation they are unbuilt.
- **C2:** A6 "absolute 30-minute email verification." Email confirmation timing is controlled by Supabase (OTP/link expiry setting), not by this backend. "Absolute" (non-extendable, single-use) enforcement may need AASF to track its own verification record rather than rely on Supabase alone. I could not verify Supabase's configurable limits from the repo; check your Supabase project settings. **Unresolved.**
- **C3:** Ownership of the Action Intent Ledger tables: AASF decides, WORE owns execution state. Proposal: ledger is an AASF-governed store written via one module; WORE only references ledger IDs. Needs your confirmation.
- **C4:** A11 needs an admin concept; current verifier rejects any role other than `authenticated`. Admin must be an application-level attribute from trusted `app_metadata`, not a new Supabase role. Needs decision.
- **C5:** A1/A7 (browser sessions) are only partly decidable by AASF: detection belongs to the browser layer; AASF only decides on the signal. Feasible, but needs the signal contract.
- **C6:** `lifespan` degrades to 503 when auth is unconfigured; AASF must **fail closed** (deny) when it cannot decide, never fail open.

## 15. Implementation sequence for Prompts 2–9
Titles of Prompts 2–9 were not provided, so this is a dependency-ordered proposal, not a mapping:

1. **P2** — AASF contracts, decision types, config (no storage). Unblocked.
2. **P3** — DB migration + Action Intent Ledger (A4), audit table.
3. **P4** — Risk and side-effect classification (A9) + core PDP.
4. **P5** — Human approval, standing approval, verification (A3, A6).
5. **P6** — Payment safety + threshold (A2, A10).
6. **P7** — Session security and browser signals (A1, A7); needs browser-signal contract.
7. **P8** — Data classification policy, vault boundary, admin/privacy, notification requests (A5, A8, A11) — needs AISL/UMCS/SREM contracts.
8. **P9** — MVP/pilot readiness: tests, threat review, A12 checklist.

Hard prerequisites before P3: confirm C1, C3. Before P7/P8: contracts or stubs for AISL, UMCS, SREM, NEIA, Local Native Browser.

---

## 16. Final response

- **What already exists:** FastAPI foundation, Supabase Auth verification with session ID and AAL, DB engine/Alembic (no tables), error envelope, request IDs, config validation, UI shell.
- **What is missing:** All 12 named modules, all AASF storage, all A1–A12 logic, workers, notifications, admin model.
- **Needs modification (later):** `api/v1/router.py`, `main.py` (OpenAPI tags), `core/config.py` (AASF settings), `db/models/__init__.py`, new Alembic revision, possibly `api/deps.py` (stricter session check for approvals).
- **Dependencies first:** resolve C1 and C3; then contracts for WORE and AISL; ledger tables before approvals.
- **Ready for incremental AASF implementation?** **Conditionally.** The foundation is clean enough for AASF contracts and ledger (P2–P3). Integration with WORE/AISL/SREM/UMCS/NEIA cannot proceed until those modules are located or their contracts defined. The base itself is still PARTIALLY READY per your 11.6 report.

Nothing in this document has been implemented or tested.
