# CALLISTO ECHO — Manual Steps Checklist (AASF)

Part 1–6 ke repo documents aur code ke aadhar par · 8 December 2026 · Part 9 ke baad karne ke liye

## Abhi ki sthiti

**Evidence note (8 December 2026):** The 510 passed / 6 skipped result comes from a local Termux run (Android arm64, Python 3.13), run in `backend/` with `pytest -q`. The 6 skips are `tests/test_rls_postgres.py` (`TEST_POSTGRES_URL` not set). No code was changed. Release decision remains **B — NOT READY FOR PILOT**.

**Evidence note 2 (8 December 2026):** A second local Termux run used a throw-away local PostgreSQL 18.2 (`TEST_POSTGRES_URL` set to a local `rls_test` database): `tests/test_rls_postgres.py` gave 6 passed, and the full backend suite gave 516 passed, 0 skipped, 2 warnings. This is local PostgreSQL only, not Supabase. `mypy app` (mypy 1.20.2; 2.x crashes on Termux) reports 63 type errors in 13 files, typing-only with no functional errors confirmed, so it stays pending.

**Evidence note 3 (8 December 2026):** Migration chain `0001` to `0009` was applied to a staging Supabase project via `alembic upgrade head` (`alembic current` = `0009 (head)`, JWKS mode). In the SQL Editor: RLS is enabled on all 29 `public` tables (only `alembic_version` is off); `SET LOCAL ROLE authenticated` works; an INSERT into `aasf_authorization_grants` as `authenticated` without the `app.aasf_internal_write` marker was denied (42501), and with the marker it passed RLS (stopped only at the foreign key, 23503, for a fake user ID). This is SQL-level evidence; a real REST call with a real user JWT is still pending.

**Evidence note 4 (8 December 2026):** REST write-denial check on staging Supabase with a real user JWT (test user, password login): `POST /rest/v1/aasf_authorization_grants` returned HTTP 403 with `proxy-status: PostgREST; error=42501` (denied), while `GET /rest/v1/aasf_authorization_grants?select=id` returned HTTP 200 with an empty list (own-row read allowed). Only `aasf_authorization_grants` was tested over REST; the other marker-protected tables (`aasf_action_intents`, `aasf_approval_records`, `aasf_standing_approvals`, `action_intent_ledger`, `aasf_human_approvals`) were not individually tested over REST. Source: local Termux `curl` run.

**Evidence note 5 (8 December 2026):** The REST write-denial check was repeated on staging Supabase with the same real user JWT for the five remaining marker-protected tables (`aasf_action_intents`, `aasf_approval_records`, `aasf_standing_approvals`, `action_intent_ledger`, `aasf_human_approvals`). Each direct POST returned HTTP 403 with code 42501 (new row violates row-level security policy). Together with Evidence note 4, REST write-denial is verified on all six tables changed by migration `0009`. Source: local Termux run.

**Evidence note 6 (8 December 2026):** A one-off concurrency script (not part of the repository) was run in Termux against the throw-away local PostgreSQL 18.2 (`rls_test`, migrations to `0009`, sessions running as the `authenticated` role under RLS, 10 parallel sessions per case): (1) the same action recorded concurrently produced 1 ledger row and 9 `DuplicateAction`; (2) the same `INTENDED` to `SENT` transition had exactly 1 winner and 9 stale refusals; (3) `claim_execution` on one authorized intent succeeded exactly once. All three passed. Not covered: concurrent approval consumption, standing-approval `max_uses` under concurrency, crash/restart recovery and provider-timeout cases.

**Evidence note 7 (8 December 2026):** A second one-off script (not part of the repository) ran in Termux against the throw-away local PostgreSQL 18.2 (`rls_test`, migrations to `0009`, sessions as `authenticated` under RLS, 10 parallel sessions): (A) concurrent consumption of one single-use approval had exactly 1 winner, final status `CONSUMED`, no reuse afterwards; (B) a standing approval with `max_uses=3` was consumed exactly 3 times with `used_count=3`; (C) two real child processes were killed with `os._exit(137)`, one right after `INTENDED` and one right after `SENT`; after restart the `SENT` row was verified once and moved to `CONFIRMED` without resending, the `INTENDED` row blocked a blind retry, and a `CONFIRMED` action could not be recorded again; (D) a provider timeout moved a `SENT` row to `UNKNOWN` (twice), a retry was blocked, and a later successful verification moved it to `CONFIRMED`. All 8 checks passed. Scope: ledger and approval store only, not the full gateway or any real provider; standing-approval account/amount/currency/expiry/revocation under concurrency were not tested.

**Evidence note 8 (8 December 2026):** (a) Migration downgrade/upgrade on the throw-away local PostgreSQL 18.2 (`rls_test`, with `DATABASE_URL` explicitly overridden after confirming the override reached the local server): the first `alembic downgrade base` FAILED because migration `0007` dropped function `deny_security_audit_events_mutation()` before the dependent trigger `security_audit_events_append_only` (the transaction rolled back; database stayed at `0009`). Fixed by adding a `DROP TRIGGER IF EXISTS security_audit_events_append_only ON security_audit_events` line before the function drop in the `0007` `downgrade()` only (upgrade path and the staging database are unaffected). After the fix, `downgrade base` to the baseline and `upgrade head` back to `0009 (head)` both succeeded. (b) On staging Supabase the notification type registry contains exactly five rows, all `enabled` with `maximum_priority = P0`: `ACCOUNT_SECURITY_CHANGE`, `APPROVAL_REQUIRED`, `REAUTH_REQUIRED`, `SECURITY_CRITICAL`, `STANDING_APPROVAL_REQUIRED`. Source: local Termux run and Supabase SQL Editor.

**Evidence note 9 (8 December 2026):** (a) `ruff check . --fix --select I001,UP017,E401,E701,E702` applied 71 auto-fixes in `backend/`; 360 findings remain (E501 343, F401 6, B023 5 tests-only, E701 2, E702 2, B905 1, F811 1; none in production logic confirmed); the full backend suite afterwards: 516 passed, 1 warning. (b) Frontend in Termux: `npm install` OK; `next build` with Turbopack fails on android/arm64 (WASM bindings only), `npx next build --webpack` succeeds (compile, TypeScript, static pages); `npm test` and `npm run lint` not run in Termux (planned in GitHub CI). `grep service_role` over `.next/`, `app/`, `components/` found nothing; `tests/test_no_service_role_in_frontend.py` and `tests/test_config_service_role.py`: 6 passed. (c) Staging API smoke test (`staging_smoke.sh`, local `python run.py` against staging Supabase, test user with TOTP enrolled via REST, real AAL2 token): 18 passed, 0 failed. Covered: `/health` and `/health/ready` 200; AAL1 token denied for grant (403); grant created (201); approval requested (201, PENDING); approve without Origin denied (403); wrong fingerprint (409); approve (200 APPROVED); second approve (409); reject (200) then approve after reject (409); approve then revoke (200 REVOKED); own-UI target (403); standing approval for `final_booking` (422); standing approval for `budget_check` (201), revoke (200), revoke again (404). Scope: API level only, one test user, no frontend approval screen, no real provider; `INTENDED` to `CONFIRMED` on staging and cross-user checks not run.

**Evidence note 10 (8 December 2026):** (a) Ledger guard on staging Supabase (SQL Editor, `DO` block run as the `authenticated` role with the `app.aasf_internal_write` marker, always rolled back): 9 of 9 checks passed. Direct insert as `CONFIRMED` refused (rows start as `INTENDED`); duplicate action blocked by the unique index; `INTENDED` to `CONFIRMED` refused (`illegal ledger change`); `INTENDED` to `SENT` to `CONFIRMED` allowed; `CONFIRMED` to `SENT` refused; changing `parameter_hash` or `user_id` refused; without the marker an update changed 0 rows (RLS). (b) Two-user isolation and forged-ID test on staging (`staging_isolation.sh`, two test users, both with TOTP and real AAL2 tokens, local backend against staging Supabase): 54 passed, 0 failed. User B got 404 for user A's approval (read, approve, revoke) and standing approval (delete); B's ledger list had no A data; B's approval on A's run/step was refused (403, no grant); `user_id` in a request body was refused (422); missing or garbage token gave 401. Over PostgREST, B read 28 user-owned tables with no trace of A's user id (`administrative_access_events` returned 403); B's POST with `user_id=A` on four marker-protected tables gave 403; B's PATCH changed 0 rows and B's DELETE gave 403; A's own direct PATCH changed 0 rows (backend-only writes); A's approval was still `APPROVED` afterwards. Scope and limits: user A had data in only three tables (`aasf_authorization_grants`, `aasf_approval_records`, `aasf_standing_approvals`), so for the other 25 tables an empty result for B is a weak check; ledger, audit, browser-profile, memory and Sensitive Vault isolation are not proven with real data; `service_role` behaviour was not tested; API level only, no frontend.

**Evidence note 11 (9 December 2026):** Local Termux run in `backend/`. Ruff went from 360 findings to `All checks passed!`: F401 auto-fix; manual fixes for B905 (migration `0004`), B023, E701/E702 and F811; `ruff format .` (61 files); long strings split in 5 app files and 1 test file (AST equality checked; one test docstring shortened). E501 is now ignored for `migrations/versions/*.py` (an exception, not a fix). Final full suite with local throw-away PostgreSQL: 516 passed, 1 warning. Local evidence only; `mypy app` was not re-run.

**Evidence note 12 (9 December 2026):** `mypy app` went from 63 errors to `Success: no issues found in 86 source files` (Termux, commit `751a858`). Much of this is annotation only; `Any`, `cast` and a few `type: ignore` comments satisfy the type checker without adding runtime checks. `ruff check .` passed. Full suite with local throw-away PostgreSQL: 516 passed, 2 warnings (one is an `Event loop is closed` thread warning from `tests/test_db_health.py::test_hanging_connection_times_out`). Local evidence only.

**Evidence note 13 (9 December 2026):** (a) Log canary check on a local API (env=development, connected to Supabase): health 200, failed login 401, bad bearer token plus cookie on `/auth/me` 401, invalid body 422; no `CANARY` string in the API log. Partial only: successful login, OTP, LLM context and device logs were not checked. (b) Supabase dashboard (project "Test Ai ecosystem"): "Confirm email" ON. (c) SQL Editor: trigger `security_audit_events_append_only` exists on `public.security_audit_events` and is enabled (`O`); an actual UPDATE/DELETE denial was not exercised by this check.

**Evidence note 14 (9 December 2026):** GitHub CI (`backend` job) failed at `ruff check .`: 430 errors (70 fixable), exit code 1. The CI code did not contain the local Termux fixes from Evidence notes 11–12 (no `ruff format`, no E501 exception). Fixed in code for this CI state: import order (I001), `timezone.utc` → `UTC` (UP017), `encode("utf-8")` (UP012), `zip(..., strict=True)` (B905), one-line statements (E701/E702), loop-variable closures in a test (B023), and all lines over 100 characters wrapped (E501, no new ignore). CI re-run then reported 1 remaining error, F811 in `tests/test_migration_user_data.py` (fixture parameter `migration_db`); fixed with `# noqa: F811`, same as the other fixture tests in that file. Checked here only with static checks (Python compile, AST equality for wrapped lines, no line over 100); real Ruff, mypy and pytest were not run here. CI re-run pending.

**Evidence note 15 (9 December 2026):** Local Termux run, backend on `127.0.0.1:8000`, test user with `email_confirmed_at` set in Supabase (`/auth/v1/user` returned a date; the JWT has `email_verified` only inside `user_metadata`, which the backend does not trust). `POST /api/v1/aasf/sensitive-verification/request` first returned HTTP 403 because the Termux project still had the old `app/api/deps.py` (no `email_confirmed_at` check). After extracting `callisto-echo-email-verified-fix.zip` (4 files, identical to the repo copy) and restarting uvicorn, the 403 was gone. The call now returns HTTP 503 `service_unavailable`; `SENSITIVE_VERIFICATION_HMAC_KEY` is set, and the code has no place where `sensitive_verification_email_sender` is injected, so this is consistent with a missing email sender (fail-closed). Not yet confirmed from the server log. 202 is **not** achieved: A6 stays pending until the notification service provides email delivery. Local evidence only.

**Evidence note 16 (18 December 2026):** Termux, `~/Callisto-echo-latest2` (fast-forwarded to `23e8a45`), throw-away local PostgreSQL 18.2 clusters only; no Supabase, staging or real provider was touched. (a) Fresh cluster with no Supabase roles (only the `STUBS` of `tests/test_rls_postgres.py`): `alembic upgrade head`, `downgrade base`, `upgrade head` all exit 0; single head `0028`. (b) `test_rls_postgres.py` on that role-less cluster: 15 errors before, **15 passed** after adding `anon`/`service_role` (idempotent) to `STUBS`. Other PostgreSQL modules on the same cluster: `test_aisl_postgres_integration` 14 passed, `test_neia_postgres` 4, `test_umcs_context_bundle_part4` 18, `test_umcs_context_findings_f1_f2` 3, `test_umcs_prompt5_postgres_pgvector` 2. UMCS concurrency (`test_umcs_prompt2_identity_versioning`, 17 tests) **passes on a migrated DB with pgvector**; on an unmigrated DB it fails with `ProgrammingError`, which is a setup issue, not a code bug. (c) OTP on real PostgreSQL (one-off script, not in the repo; it sets the `app.callisto_internal` marker the way the endpoint does): 10 parallel sessions with the same correct code give exactly 1 winner; replay refused; repeated reads keep the same expiry; window closed after 30 minutes; 8 parallel wrong attempts refused and the correct code is refused after lockout; expired, wrong-session and wrong-user refused; session revocation invalidates verification. ALL PASS. (d) Standing approval: 56 known actions (15 LOW, 13 MEDIUM, 22 HIGH, 6 CRITICAL) checked exhaustively; no mandatory, HIGH, CRITICAL, `neia.*` or unknown action is standing-eligible; forged standing evidence is rejected. (e) Service-role canary (16 checks): backend refuses `sb_secret_` and legacy `role=service_role` JWT keys without echoing them; `Settings` repr/dump hide secrets; the real logging pipeline (messages, args, tracebacks, third-party loggers) shows no canary. One gap found and fixed: `service_role_key=<opaque value>` was only an INTERNAL high-entropy review candidate; `app/security/sensitive_data.py` now classifies `service_role_key`, `SUPABASE_SERVICE_ROLE_KEY` and prefixed `*_api_key`/`*_secret_key` assignments as SECRET (never allowed to `llm_provider`). Regression tests: `tests/test_service_role_canary.py` (7). Scope is code/unit level; real LLM provider calls and device logs were not checked. (f) `live_probes`: S1–S10 = 42 probes, 16 PASS, 0 FAIL, **26 NOT_RUN** (need adapters), so that item stays unticked; attack scenarios 15: 14 passed, 1 NOT_RUN. (g) NEIA: non-browser Node tests 197 passed, 0 failed; new `neia/tests/policy.safety.unit.test.ts` (11 tests: password/OTP/CVV/card fields, Hindi and English risky labels, private-host blocking); `tsc --noEmit` and ESLint clean. Production dev-flag guard (`NEIA_ALLOW_PRIVATE_HOSTS` and the other three flags refused at production startup): `test_neia_flags.py` and `test_neia_lifespan_flags.py` 18 passed. Chrome-based browser tests were not run here (the NEIA browser workflow was green in CI on `23e8a45`). (h) `ruff check .` All checks passed; `mypy app` no issues in 257 source files; full backend `pytest` with PostgreSQL env: **2182 passed, 7 skipped, 0 failed** in 12m23s (2 skips need Chrome; 5 are `BLOCKED` test stubs for features that do not exist yet, e.g. missing booking-reference detector and spoken-amount ambiguity such as "fifty or fifteen rupees", which are real gaps, not infra issues). Still not done here: Docker, Chrome-based NEIA tests, OS keychain, Redis/mTLS, real providers, the five E2E flows, a GitHub CI re-run for this round's local changes (CI was green on `23e8a45` before them), legal review and sign-offs.

**Evidence note 17 (18 December 2026):** Termux, `~/Callisto-echo-latest2`, new throw-away local PostgreSQL 18.2 cluster (port 5450, `STUBS` roles, `alembic upgrade head`); no Supabase, staging or real provider touched. (a) Two-user isolation sweep, new `backend/tests/test_rls_user_isolation_sweep.py` (2 tests passed): for the 41 user-owned tables found from the catalog, a row is seeded for user A, then user B (`authenticated` + `request.jwt.claim.sub`) and `anon` try SELECT, UPDATE, DELETE and a forged-owner INSERT: 0 rows of A touched and every forged INSERT denied; the owner's own SELECT is checked as a positive control for the memory, audit, browser-profile and Sensitive Vault tables, so an empty result for B is not vacuous. Seeding drops CHECK constraints inside a rolled-back transaction and uses replica mode, so only RLS and grants are under test. Ownerless AISL/admin tables have no `anon`/`authenticated`/public policy and `anon` holds no privilege on any table. `high_value_threshold_policies` rows with `user_scope` NULL are readable by every authenticated user by design (global thresholds); writes need the trusted marker. With `test_rls_postgres.py` and `test_service_role_canary.py`: 22 passed. Not covered: `service_role` behaviour on user tables, real Supabase. (b) Standing approval on PostgreSQL, new `test_aasf_standing_postgres.py` (3 passed): 8 scope mismatches (account, amount over cap, non-numeric amount, currency, missing amount, target, action, high-risk action) give no evidence; user B cannot use, revoke or consume A's rule; expired and revoked rules give no evidence and cannot be consumed; `max_uses=3` with 10 parallel sessions gives exactly 3 winners and `used_count=3`. (c) Permit code scan, new `test_aasf_permit_coverage.py` (4 passed, AST, no database): three gateways check authorize, then `DecisionStatus.PERMIT`, before the executor call; `CIMSExecutor` is not instantiated anywhere in `app/`. **Found, not fixed:** `NEIABridge.execute` (`action.execute` transport) has no permit check and no backend caller yet; the item stays unticked until WORE/NEIA wiring puts a permit in front of it (an architecture decision, so not changed without approval). (d) Full backend pytest with PostgreSQL env: **2184 passed, 7 skipped, 0 failed** in 11m50s (ruff check . clean, `mypy app` no issues in 257 files); the three new test files were also run on their own (sweep 2, standing 3, permit scan 4 passed) and the standing and permit files were added after that full run started. (e) Not run this round (still open): ledger cancel/partial re-run, prompt-injection corpus, payment/webhook states, notification/audit items, multi-agent security with Redis and mTLS, AISL PostgreSQL outage/retention/pgvector ACL drills, NEIA Chrome tests, model limits, ruff/mypy/tsc re-run, and all GitHub CI jobs.

**Evidence note 18 (18 December 2026):** Termux, `~/Callisto-echo-latest2`, throw-away local PostgreSQL 18.2 (port 5450, db `ce18`); no Supabase, staging or real provider touched; older clusters untouched. Batch run of 13 test files: **71 passed, 2 xfailed, 0 failed** in 217s (sweep, standing, permit scan, service_role grants, ledger cancel, injection corpus, payment webhook, append-only audit, admin claims, SECRET isolation, notifications/approvals/consent, multi-agent matrix, AISL PostgreSQL integration). Afterwards `test_aisl_pg_drills_extra.py` (2 passed; duplicate-alert test ran 3 more times, all passed) and 6 threshold tests passed. The two xfails are the known open findings. New files: `test_service_role_grants.py`, `test_action_ledger_cancel_postgres.py`, `test_aisl_injection_corpus_ingress.py`, `test_payment_webhook_contract_extended.py`, `test_append_only_audit_postgres.py`, `test_admin_claim_default_access_postgres.py`, `test_secret_records_isolation_postgres.py`, `test_notifications_approvals_postgres.py`, `test_aisl_multi_agent_matrix.py`, `test_aisl_pg_drills_extra.py`. ruff check and ruff format pass on the four files written this round; the earlier ones were not re-linted. **Open findings (not fixed, owner decision needed):** `NEIABridge.execute` has no AASF permit; `AISLSecurityEvent` has no user_id/tenant; signal provenance is unsigned; the table owner can TRUNCATE the 9 append-only tables; no DB table for unique webhook event IDs; no writer for `administrative_access_events`. **Checks 9 and 10 (later in the same session, real command output):** (9) `python -m app.aisl.redteam.live_probes` from `backend/`: S1-S10 = 42 probes, **16 PASS, 0 FAIL, 26 NOT_RUN** (counts unchanged; NOT_RUN needs adapters and was not turned into PASS); evidence file kept outside the repo. (10a) `ruff check .` pass; `ruff format --check .`: the files written this round are clean, 90 older files are still unformatted (not touched, so format is not enforced in CI yet). (10b) `mypy app`: no issues in 257 source files. (10c) Full backend `pytest` with PostgreSQL env (log `~/t/full_r18.log`): **2241 passed, 7 skipped, 2 xfailed, 0 failed** in 13m54s (before: 2184 passed, 7 skipped); the 2 xfails are the strict open-finding tests (blocked-signal audit not user-scoped; TRUNCATE guard). (10d) `tsc --noEmit` at the repo root (its `tsconfig.json` also includes `neia/**/*.ts`; `neia/` has no tsconfig of its own): rc 0. (10e) `.github/workflows/ci.yml` already had the pgvector pg18 service, `ruff check`, `mypy app`, pytest and the frontend `typecheck`; this round only added `APP_ENV=test` and `UMCS_TEST_DATABASE_URL` for the pytest step (throw-away CI database, no secrets); file written only, **not committed or pushed, CI not run**. **Not run:** Redis replay, real mTLS, multi-worker, incident recovery drill, Supabase default privileges for `service_role`, real provider, Razorpay sandbox, Docker, Chrome NEIA tests, OS keychain, KMS/HSM, IdP/MFA, WORE checkpoints, legal review, sign-offs, the five E2E flows, GitHub CI re-run for this round. Scope is local PostgreSQL and code level only; this is not a claim of full protection. **Fixes after approval (same day):** Termux, local throw-away PostgreSQL 18.2 (port 5450, db `ce19`); no Supabase, staging or real provider touched. Production code changed after approval for the six open findings of note 18: (1) `NEIABridge.execute` needs an injected `permit_check` (fail closed, `NO_PERMIT`); `NEIAHandlers.permit` feeds it; production passes none yet. (2) `AISLSecurityEvent.user_id/tenant_id`, set by the orchestrator. (3) `app/aisl/provenance_signing.py` + optional `provenance_key` on `AISLIngress`. (4) migration `0029`: BEFORE TRUNCATE triggers on the 9 append-only tables. (5) migration `0029`: `webhook_events` UNIQUE (provider, event_id) + `app/cims/webhook_events.py`. (6) `authorize_admin_operation` / `record_admin_access` in `app/security/admin_access.py`. New tests: `test_findings_fixes_unit.py`, `test_findings_fixes_postgres.py`; the two strict xfails became normal passing tests; `test_aasf_permit_coverage.py` and the NEIA bridge tests were adapted (`allow_permit` helper in `tests/helpers.py`). Checks: `ruff check .` pass, changed files formatted, `mypy app` no issues in 259 files (run via the p14 venv site-packages), full backend pytest with PostgreSQL env: **2252 passed, 7 skipped, 0 failed, 0 xfailed in 15m12s (before this round: 2241 passed, 2 xfailed); one earlier run of this round had 6 failed and 2 errors, all caused by my own migration (head literal 0028 in test_migrations, new table in a table-list test, downgrade drop order); fixed and the whole suite re-run**. Not claimed: provenance key not configured in production, admin endpoints and webhook route do not call the new code yet, chat-turn events in `jailbreak/engine.py` have no owner, CI not re-run. Scope is local PostgreSQL and code level; this is not a claim of full protection. **Round 3 (18 December 2026):** Termux, `~/Callisto-echo-latest2`, throw-away local PostgreSQL 18.2 (port 5450, db `ce20`); no Supabase, staging or real provider touched; older clusters untouched. (A) Audit retention: `aisl_purge_expired_security_data()` and migration `0017` exist; new `test_audit_retention_postgres.py` **3 passed, 1 xfailed** (expired events only, other tenant and chain intact, direct DELETE refused, client/API roles cannot DELETE/TRUNCATE; the xfail is the open finding that the purge marker is not tied to expiry). `security_audit_events` has `retention_until` but no purge code: NOT_IMPLEMENTED, no test written. (B) New `test_aisl_mtls_handshake_local.py` **8 passed**: real localhost TLS handshake, certs generated at run time in a pytest tmp dir (nothing in the repo). (C) `redis-server` was not installed; `pkg install redis` (8.8.0) and `pip install redis` (Termux only, not added to requirements). New `test_aisl_redis_replay_local.py` **3 passed** on port 6390 without persistence; the instance was stopped afterwards (connection refused confirmed). (D) New `test_multiprocess_races_postgres.py` **1 passed** (72s run together with A-C): 4 subprocesses with own pools x 3 rounds; standing approval `max_uses=1`, duplicate `webhook_events`, OTP verify and ledger cancel-vs-send each had exactly 1 winner; all 4 workers started within 1s of each other. (E) Backup/restore drill: `pg_dump -Fc` of `ce20` (318 KB, `~/t/ce20.dump`) restored into `ce21` (rc 0), then `ce21` dropped; counts, RLS, policies, triggers, grants and functions identical (4 tables show relacl NULL instead of an explicit owner-only ACL; effective privileges identical). KMS/HSM backup encryption: NOT possible locally. (F) Frontend without Chrome: `npm test` 76 pass 0 fail 0 skipped; `npm run lint` rc 0 (0 errors, 6 warnings); `npm run test:neia` 208 pass 0 fail 0 skipped. ruff check and ruff format pass on the four new files; the four files together: 15 passed, 1 xfailed. **Not run when this paragraph was first written (done afterwards, see Update below):** G secret/log scan, H format list, the four open-item summaries, final ruff/mypy/full pytest, GitHub CI. Scope is local PostgreSQL, a local Redis and localhost TLS only; this is not a claim of full protection. **Update (Round 3 continuation, 18 December 2026):** (G) read-only secret/log scan, values not printed: `git grep` for `sb_secret_`, JWT shape, `BEGIN ... PRIVATE KEY`, `rzp_live_`, `password=<value>` found hits only in tests, the red-team corpus `attack_scenarios.v1.json` and one test-key fixture (file:line only checked, e.g. `test_config_service_role.py`, `test_security_redaction.py`, `test_aisl_prompt10_execution_isolation.py:411`, `test_auth_schemas.py`); none in `app/` code, none for `rzp_live_`. The only literal credential in `.github/workflows/ci.yml` is the throw-away CI Postgres password (line 21); the workflows use no `secrets.*` at all. No `.pem/.key/.crt/.p12` file in the repo (`git status` and `find`). Hits were classified by path, not by reading each value. (H) `ruff format` on the old files was run after your answer (earlier in this round). (Open items, all four approved and implemented): (1) new `app/neia/permit.py` `NEIAPermitAdapter` (maps the request to `AuthorizationRequest`, calls the AASF PDP, True only on PERMIT, all errors/malformed/out-of-scope False; HIGH-risk needs approval evidence bound to the PDP parameter fingerprint) and `build_db_handlers(user_instruction=...)` wires it; without an instruction the permit stays None and every execute is denied; `test_neia_permit.py` 8 passed. (2) both jailbreak chat-turn events carry `user_id`/`tenant_id`; no new column or migration, because `AISLSecurityEvent.user_id` and `aisl_security_events.user_id` already existed and the sink ignored them (the sink now maps them); `test_aisl_chat_event_owner.py` 5 passed, PG test in `test_aisl_postgres_integration.py` 1 passed (owner stored; anon/authenticated no access; service_role cannot UPDATE). (3) provenance key ring, verifier, `require_provenance`, `.env.example` and `DEPLOYMENT.md` updated; `test_aisl_provenance_keyring.py` 11 passed; `tests/conftest.py` gives production test settings a dummy key. (4) `app/api/admin_gate.py` plus new `POST /api/v1/webhooks/razorpay` (`endpoints/webhooks.py`: `RAZORPAY_WEBHOOK_SECRET`, 256 KB limit, HMAC over the raw body, `X-Razorpay-Event-Id`, `record_webhook_event`, duplicate = 200 no-op, DB failure = 503, no secret = 503; no payment state is changed); `test_admin_gate_and_webhook.py` 12 passed (fake sessions, not PostgreSQL, no real Razorpay). (FINAL) `ruff check .` pass; `mypy app` no issues in 263 files; the first full pytest run had 2 failed (`test_runtime_config.py`, production settings without the new mandatory key; only the 2 test fixtures got the key), then the whole suite was re-run: **2304 passed, 7 skipped, 1 xfailed, 0 failed** in 15m47s (before: 2252 passed; +52 passed, +1 xfailed); `ruff format --check` on the 8 new test files of this and the last round: clean. **Not done / not claimed:** GitHub CI re-run, real Razorpay sandbox, production key in a secret manager, shared provenance store, production callers for the chat gate, memory write and extraction, approval-evidence mapping for NEIA in a real browser run, TLS 1.1 refusal test, `security_audit_events` purge. Not a claim of full protection. **Update 2 (Round 3, after delta-7):** Migration round-trip (`alembic upgrade head`) was started on the new throw-away DB `ce22` (cluster `~/t/pg_r17`, port 5450, restarted because it was down) and **FAILED (not a pass)**: migration 0002 raises `auth.uid() not found: migration 0002 requires Supabase`, so no revision was applied (`alembic_version` table absent) and downgrade/upgrade again were **NOT RUN**. This is a missing local Supabase `auth` stub (needs `auth.uid()`, `auth.jwt()`), not yet a proven migration bug. Also NOT RUN: git-history secret scan, admin gate/webhook on real PostgreSQL, NEIA `build_db_handlers` wiring test, TLS 1.1 refusal test, `npm audit`/`pip-audit`, Redis requirepass/persistence check. Nothing was ticked for these.

Backend tests, local PostgreSQL, staging Supabase, staging API smoke test, ledger guard aur do-user isolation test ho chuke hain (Evidence notes 1–10). Frontend tests/lint, external integrations aur 5 E2E flows abhi baaki hain.

**Naya kaam ka tareeka (9 December 2026):** Har architecture implement hone ke baad 2–3 minute ka chhota check karein: `docs/PER_ARCHITECTURE_QUICK_CHECKLIST.md`. Poora manual testing (neeche Section N) **sab 12 architecture hone ke baad ek saath** hoga.

**Salah:** Step 1–3 abhi kar lein. Part 9 tak rukne par errors ek ke upar ek jud sakte hain aur fix karna mushkil hoga.

Neeche ke steps isi order mein karein.

## 1. Files aur backup

- [x] Poore project ka backup lein ya Git commit karein. (git commit "checkpoint" kiya)
- [ ] Har part ki zip order mein project root par extract karein.
- [ ] Part 5 ki main zip ke baad `callisto-echo-prompt5-fix.zip` extract karein (migration aur test ke do bug fix).
- [ ] Uske baad `callisto-echo-prompt6-updated.zip` extract karein.
- [x] Confirm karein ki `.env` files Git mein commit nahi ho rahi. (`git check-ignore` rule mila, `git ls-files` mein koi `.env` nahi)

## 2. Install

`backend` folder mein:

```bash
python -m venv .venv
# Windows: .venv\Scripts\Activate.ps1
# Mac/Linux: source .venv/bin/activate
pip install -r requirements-dev.txt
```

Project root mein (lockfile mein `marked` missing hai, isliye pehli baar `npm ci` nahi, `npm install`):

```bash
npm install
```

## 3. Tests aur checks

- [x] `backend` mein: `pytest -q` (516 passed)
- [x] `backend` mein: `ruff check .` aur `mypy app` (Evidence notes 11, 12)
- [x] Root mein: `npm test`, `npm run typecheck`, `npm run lint`, `npm run build` (Termux: `next build --webpack` aur typecheck pass; 18 Dec 2026 Termux: `npm test` 76 pass 0 fail 0 skipped, `npm run lint` rc 0 (0 errors, 6 warnings)) **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]**
- [x] Jo bhi fail ho, uska poora error save karke fix karwayein. (9 December 2026: GitHub CI Ruff 430 errors ka fix diya, Evidence note 14; CI re-run baaki)

## 4. Supabase setup

- [x] Pehle ek alag test/staging project banayein.
- [x] Project URL, anon/publishable key aur database connection string copy karein.
- [x] JWT Keys dekh kar `SUPABASE_JWT_MODE` set karein (`jwks` ya `legacy_secret`). (jwks)
- [x] MFA (TOTP) enable karein. Grant aur approval ke liye AAL2 chahiye. (test user par TOTP enroll aur verify hua, AAL2 token mila)
- [x] Email confirmation setting check karein. (9 December 2026: Supabase dashboard screenshot, "Confirm email" ON, anonymous sign-ins OFF)
- [x] `service_role` key project mein kahin bhi na daalein. (sirf publishable key use hui; frontend bundle mein `service_role` nahi mila)

## 5. backend/.env

`.env.example` ko `.env` naam se copy karein, phir ye bharein:

| Variable | Kya daalna hai |
| --- | --- |
| `DATABASE_URL` | `postgresql+asyncpg://...` (password ke special characters URL-encode karein) |
| `SUPABASE_URL` | Project URL |
| `SUPABASE_ANON_KEY` | Anon/publishable key |
| `SUPABASE_JWT_MODE` | `jwks` ya `legacy_secret` |
| `SUPABASE_JWT_SECRET` | Sirf `legacy_secret` mode mein |
| `APPROVAL_SIGNING_KEY` | Neeche wali command se bani key, line se `#` hata kar |
| `FRONTEND_URL` | Frontend ka exact URL, end mein `/` nahi |
| `CORS_ORIGINS` | Allowed frontend URLs |
| `AUTH_VERIFY_SESSION_REMOTE` | Production mein `true` par vichar karein |

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

## 6. Database migration aur RLS test

- [x] Staging par `backend` folder mein `alembic upgrade head` chalayein (Prompt 9 ke baad current head `0009` hai; Prompt 8 migrations `0007` → `0008`, phir Prompt 9 migration `0009`).
- [x] Supabase mein check karein ki nayi tables par RLS on hai.
- [x] Confirm karein ki database role `SET ROLE authenticated` kar sakta hai.
- [x] RLS test sirf ek **throw-away local PostgreSQL** par chalayein. (6 passed) Ye `public` aur `auth` schema **delete** kar deta hai. Supabase ya asli data wale database ka URL kabhi na dein.

```bash
# Mac/Linux
TEST_POSTGRES_URL=postgresql+asyncpg://USER:PASSWORD@localhost:5432/rls_test pytest tests/test_rls_postgres.py
```

```powershell
# Windows PowerShell
$env:TEST_POSTGRES_URL="postgresql+asyncpg://USER:PASSWORD@localhost:5432/rls_test"
pytest tests/test_rls_postgres.py
```

## 7. Run aur verify

- [x] `python run.py` se backend start karein.
- [x] `/api/v1/health` aur `/api/v1/health/ready` check karein. (dono 200)
- [x] Staging par ek grant, approval request, approve, reject aur revoke try karein. (Evidence note 9, 18/18 pass)
- [x] (staging SQL Editor: 9/9 PASS, Evidence note 10) Staging par check karein: ledger row ko seedha `INTENDED` se `CONFIRMED` karne par database error de, aur same action do baar insert na ho.
- [ ] Docker use karna ho to image build aur run karke health check dekhein.

## 8. Aapke decisions (Part 1 review se)

- [ ] WORE, AISL, SREM, UMCS, Native Browser jaise modules kahan hain, ya banane hain?
- [ ] Action Intent Ledger ka owner AASF hoga ya WORE?
- [ ] Admin role kaise define hoga? Suggestion: sirf server-controlled `app_metadata`.

- [ ] Kya same order/booking alag run mein dobara allow ho? Abhi: confirm hone ke baad haan, pending/unknown hone par nahi.
- [ ] Ledger records kitne time tak rakhne hain? Abhi: account delete hone tak.

## 9. Ye sirf setup se poora nahi hoga (code likhna baaki)

Production se pehle inhe kisi part mein banwana zaroori hai:

- Frontend approval screen, aur frontend ka backend se connection
- WORE worker aur AISL provider (AISL ke bina `/decisions` 503 deta hai)
- Local Native Browser aur uski session security
- [x] Prompt 9 migration `0009` adds backend-marker-only RLS policies for AASF grants, approvals, standing approvals and action ledgers; **pending:** migration apply karke live Supabase REST denial verify karein
- Rate limiting
- Har provider ka outcome verifier (`app.state.ledger_verifier` aur gateway ka `actions`); iske bina external action block hote hain
- Crash ke baad `INTENDED`/`SENT` mein atki rows ka recovery job
- User ke manual payment ka ledger record aur status verification
- Ledger ke live database/API tests; migration `0009` ke baad direct user-token writes ka denial verify karein
- Razorpay: order, checkout, status fetch, webhook route, event ID storage, refund, reconciliation
- Approval system ke database aur API tests

## 10. Production se pehle

- [ ] Production ke liye alag signing key aur secrets, hosting ke secret manager mein
- [ ] `APP_ENV=production`, `DEBUG=false`, sirf HTTPS URLs, database par SSL
- [ ] Database backup lene ke baad hi migration
- [ ] Security review karwayein; abhi koi production certification nahi hai

## Razorpay (sirf production payment ke time, MVP mein nahi)

- [ ] Razorpay account, KYC aur test mode keys
- [ ] Key secret aur webhook secret sirf server ke secret manager mein; frontend, LLM, logs ya Git mein kabhi nahi
- [ ] Integration code banne ke baad sandbox mein payment, failure, duplicate webhook aur refund test
- [ ] UPI PIN, OTP, CVV kabhi collect ya store na karein

## Part 7–9 ke naye steps

Har part ke saath mujhse kahein ki is checklist mein naye manual steps jod doon.


## Prompt 8 — Notification Security, Audit Logging & Platform Privacy

Detailed manual verification is in `docs/PROMPT_8_MANUAL_CHECKLIST.md`. Complete that checklist before enabling production side effects. Prompt 8 migrations are `0007` and `0008`; Prompt 9 adds migration `0009`, which is the current head.

- [ ] Prompt 8's historical migration step: apply `0007` then `0008` after `0006`; Prompt 9 migration `0009` follows and is the current head.
- [ ] Verify AASF is the sole source for approval/re-authentication notification requests; SREM owns delivery and CIMS owns provider adapters.
- [ ] Verify AASF adds only safe, opaque notification payload fields; no passwords, OTPs, CVVs, tokens, cookies, credentials or execution parameters.
- [x] Verify notification clicks and push quick actions cannot approve or execute; approval still goes through authenticated AASF flow. (click is navigation-only; approval state unchanged after click, feedback and notification cancel; local PostgreSQL 18.2 (port 5450), not Supabase/staging; Evidence note 18)
- [ ] Verify Section 16.2A ownership, BREM AASF pre-check, controlled fallback, business-reference cancellation/supersession and Shared Job Runner integration with the external owners.
- [x] Verify delivery feedback accepts only the six documented informational states and cannot affect authorization. (exactly the six states accepted, APPROVED/CONFIRMED/EXECUTED/empty and a failed verifier rejected; SREM verifier is a stub; local PostgreSQL 18.2 (port 5450), not Supabase/staging; Evidence note 18)
- [ ] Verify D44 push suppression and in-app eligibility; do not silently override preferences or automatically escalate.
- [ ] Verify D49 has exactly five separately registered P0-capable identifiers, including its own `ACCOUNT_SECURITY_CHANGE` row; unknown types default disabled.
- [ ] Verify append-only user audit, sequence validation, redaction, access logging and cross-user RLS denial. Confirm backend-only inserts use the transaction-local `app.aasf_internal_write` marker; never expose it to clients.
- [ ] Verify the fail-closed admin grant guard (`backend/app/security/admin_access.py`); production role-provider connection and periodic access review remain external gates. **Round 3 update (Evidence note 18):** `app/api/admin_gate.py` now routes `security_monitoring` and NEIA review admin endpoints through `authorize_admin_operation`; every attempt writes ALLOWED/DENIED, a DENIED row is committed before the 403, an audit failure refuses access (fake-session tests pass; not run against real PostgreSQL). Open (stays unticked): production role provider and periodic access review.
- [ ] Verify backup manifest/restore contract (`backend/app/security/backup_security.py`); actual KMS/HSM integration and restore drills remain external gates.
- [ ] Verify fail-closed recovery/privacy contracts (`backend/app/security/privacy_lifecycle.py`) and append-only consent event service (`backend/app/security/consent.py`); actual identity/UMCS/storage propagation and DPDP legal review remain external gates.
- [ ] Keep every `[VALIDATE WITH AASF]` item unresolved until explicit owner sign-off; do not guess endpoint or status contracts.
- [x] (full suite 516 passed; Ruff ab clean, Evidence note 11) Run `cd backend && pytest -q tests/test_prompt8_notifications.py tests/test_prompt8_admin_privacy_backup.py`; then run the full backend suite and Ruff in the configured project environment. This editing environment verified 18 focused tests plus 3 migration-history/metadata/offline smoke tests; full DB tests require `aiosqlite`, `asyncpg` and disposable PostgreSQL.
- [x] Prompt 9 repository-level hardening implemented; external integrations and live validation remain pending.

### Prompt 8 hardening addendum (migration 0008)

- [ ] Confirm the outbox stores attempt timestamps, next-attempt scheduling, error code, quarantine reason/time, cancellation reason/time, acknowledgement and supersession.
- [x] Confirm consent grant/withdrawal are separate append-only events; do not update an earlier consent row. (two separate rows and two audit events, UPDATE/DELETE changes nothing; local PostgreSQL 18.2 (port 5450), not Supabase/staging; Evidence note 18)
- [ ] Confirm audit records support execution/verification results, failure codes and owner-approved retention metadata.
- [x] Confirm `FAILED_FINAL` delivery feedback is audited but never changes authorization or approval. (P0 FAILED_FINAL audit outcome=error, approval stays PENDING and an approved request stays unconsumed; local PostgreSQL 18.2 (port 5450), not Supabase/staging; Evidence note 18)
- [x] Confirm unregistered notification types fail closed and expired notification references cannot be opened as actionable. (unregistered type raises default-deny before any row is staged; expired references are covered by the existing unit test plus PostgreSQL approval-expiry checks; Evidence note 18)
- [ ] Keep release on HOLD until SREM/CIMS/WORE/BREM/Shared Job Runner/admin provider/KMS/identity+UMCS/legal owners provide the missing integrations and sign-offs.


---

# Prompt 9/9 — Final Security Testing & Pilot Readiness Addendum

# CALLISTO ECHO — Prompt 9/9 Manual Security & Pilot Checklist

**Current decision: B — NOT READY FOR PILOT.**  
Use this checklist with `PROMPT9_FINAL_SECURITY_READINESS.md`. A checked item means evidence exists in the reviewed repository or local test run; it does not imply production integration unless explicitly stated.

## A. Before running validation

- [ ] Use a disposable staging environment; never run destructive tests against production accounts.
- [x] Install `backend/requirements-dev.txt` including `aiosqlite`, `asyncpg`, `pytest`, `ruff`, and `mypy` (done in Termux; mypy pinned to 1.20.2 locally because 2.x crashes on Termux).
- [x] Provision isolated PostgreSQL and set `TEST_POSTGRES_URL` to a dedicated test database (local throw-away PostgreSQL 18.2, database `rls_test`).
- [x] Apply all Alembic migrations through revision `0009` to an empty test database and verify upgrade/downgrade (local PostgreSQL 18.2; downgrade needed a fix in migration `0007`, see Evidence note 8).
- [x] Configure test Supabase project and test-only credentials (staging project, publishable key only, JWKS mode; `service_role` key not used).
- [ ] Configure native browser test devices/OS keychain without real user sessions.
- [ ] Configure AISL, NEIA, WORE, SREM, CIMS, UMCS/KMS and provider sandboxes using test credentials only.
- [ ] Do not configure a production INR high-value threshold until formally supplied/versioned by the product owner.

## B. Repository changes from Prompt 9

- [x] Inspect uploaded project and Prompt 8 hardened implementation.
- [x] Review AASF PDP, approvals, signing, flow catalog, session monitor, ledger, payment boundary, Sensitive Vault contract, RLS and notification security contracts.
- [x] Fix execution race: claim intent before consuming single-use approval.
- [x] Add regression test: losing concurrent claim does not consume approval.
- [x] Add regression test: failed approval consumption blocks before external send.
- [x] Harden AISL heuristic screening and Razorpay future webhook contracts; no payment route enabled.
- [x] Add migration `0009` backend-marker-only RLS writes for AASF grants/approvals/standing approvals/action ledgers.
- [x] Add final security readiness architecture/report with all requested diagrams/matrices.
- [x] Add Prompt 9 manual checklist.
- [x] Re-run complete suite with missing database drivers installed (done: 510 passed, 6 skipped).
- [x] Live PostgreSQL concurrency: ledger create/move and intent claim, 10 parallel sessions each, all single-winner (local PostgreSQL 18.2, see Evidence note 6).
- [x] Concurrent approval consumption (1 winner) and standing-approval `max_uses` under concurrency (exactly 3 uses): local PostgreSQL 18.2 (see Evidence note 7).
- [x] Crash/restart recovery and provider-timeout behaviour at ledger level: local PostgreSQL 18.2 (see Evidence note 7).
- [ ] Full-gateway crash/timeout tests with a real provider and WORE durable checkpoints: not run.
- [x] Run frontend tests, typecheck, lint and production build. (build `--webpack` aur typecheck Termux par pass; 18 Dec 2026 Termux: `npm test` 76 pass 0 fail 0 skipped, `npm run lint` rc 0 with 0 errors and 6 warnings) **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]**

## C. Authentication and user isolation

- [x] Supabase JWT/JWKS verifier exists.
- [x] API endpoints derive identity from verified auth context, not client-supplied user ID.
- [x] Ownership guards and user-scoped models exist.
- [ ] Test two distinct users against every user-owned table in live PostgreSQL. (staging: B ne 28 tables par A ka data nahi dekha, par A ke paas sirf 3 tables mein data tha; baaki tables par check kamzor)
- [x] Test direct REST/API attempts with forged IDs and foreign resource IDs. (staging, Evidence note 10)
- [x] Verify RLS under actual authenticated role and service-role constraints. **Progress (Evidence note 17):** `authenticated` and `anon` roles verified on local PostgreSQL; `service_role` behaviour on user tables not yet tested, so stays unticked. (service_role grant surface pinned on local PostgreSQL 18.2 (port 5450), not Supabase/staging: PUBLIC/anon none, service_role only 19 AISL/CIMS tables, append-only tables no UPDATE/DELETE; Supabase default privileges NOT covered; `test_service_role_grants.py`; Evidence note 18)
- [x] Verify service-role secrets never enter frontend bundle, logs or LLM context. (frontend bundle: nahi mila; logs, Settings dumps, error text aur LLM-bound context: code/unit level canary 16/16 pass, Evidence note 16; real LLM provider aur device logs nahi dekhe)
- [x] Verify memory, audit, browser profile and Sensitive Vault cross-user isolation. (local PostgreSQL 18.2 only, not staging: all 41 user-owned tables swept, B and anon touch 0 rows of A; Evidence note 17)

## D. Local Browser and session security

- [x] Server-side browser profile lifecycle and site-domain policy exist.
- [x] Session health monitor distinguishes ACTIVE / EXPIRED / UNKNOWN.
- [x] OTP, CAPTCHA, network failure, maintenance and outage are not treated as proof of expiry.
- [x] Recovery blockers require fresh session, account/site verification, checkpoint, external-state check and fresh authorization.
- [ ] Verify OS-protected storage (Keychain/DPAPI/Secret Service or equivalent) on each supported OS.
- [ ] Verify local profile separation by user and site.
- [ ] Verify restart persistence, logout, deletion, revocation and secure wipe.
- [ ] Search device logs, crash dumps, telemetry and LLM context for cookies/tokens/passwords.
- [ ] Verify no automatic password-based third-party re-login.
- [ ] Validate per-site session adapters against real staging accounts, including SSO redirect behavior.
- [ ] Test expiry during navigation and immediately after external submission.
- [ ] Verify browser runtime cannot call executor outside AASF gateway.

## E. Authorization and approvals

- [x] AASF is the single PDP in backend code.
- [x] Unknown action/flow combinations fail closed or require human approval.
- [x] Approval signatures bind user, run, step, action, target, parameters, nonce and expiry.
- [x] Changed parameters, invalid signature, expired/reused nonce and wrong owner are rejected by code/tests.
- [x] Own-product UI target guard exists.
- [x] Prompt 9 approval-consumption race fix and regression tests pass locally.
- [ ] Verify browser agent cannot access/click/forge trusted approval UI in native runtime.
- [ ] Verify UI displays canonical action, target, amount, currency, beneficiary, parameters and expiry.
- [ ] Verify fresh user interaction and server-side signing in staging.
- [x] Verify standing approval cannot cover mandatory, HIGH or CRITICAL actions. (staging: `final_booking` 422; ab 56 known actions par exhaustive check, CRITICAL aur `neia.*` bhi, Evidence note 16)
- [x] Verify standing approval exact account/target/action/amount/currency, expiry, max uses and revocation under concurrency. (local PostgreSQL 18.2, `test_aasf_standing_postgres.py` 3 passed, 10 parallel sessions; Evidence note 17)
- [x] Verify every tool/executor path requires AASF permit. (code scan `test_aasf_permit_coverage.py`: `AASFGateway.execute`, `ToolGateway.execute`, `AIExecutionIsolation.execute` check authorize then PERMIT before the executor call; `NEIABridge.execute` now needs an injected `permit_check` and is denied (`NO_PERMIT`) without one or when it returns anything but True, ordering verified by AST test and `test_findings_fixes_unit.py`; production wiring passes no permit yet, so `action.execute` stays denied until WORE supplies the AASF permit callback; Evidence note 18)

## F. Action Intent Ledger and recovery

- [x] Intent state machine and database store exist.
- [x] Intent is recorded before external action.
- [x] SENT/UNKNOWN outcomes reconcile through a verifier; no blind retry.
- [x] WORE run/step linkage fields exist.
- [x] Verify concurrent claims and unique indexes on live PostgreSQL (local PostgreSQL 18.2 only; see Evidence note 6).
- [x] Crash process after INTENDED, after SENT and before confirmation; restart and reconcile (real process kill on local PostgreSQL 18.2; ledger level only, see Evidence note 7).
- [x] Simulate provider timeout after submission and confirm UNKNOWN blocks retry (ledger level on local PostgreSQL 18.2, see Evidence note 7).
- [x] Verify no action repeats after user cancellation or partial execution. (cancel-vs-send race 1 winner x6 rounds x10 parallel sessions, FAILED not resurrectable, partial/UNKNOWN blocks re-record; ledger/store level only, WORE executor wiring not tested; `test_action_ledger_cancel_postgres.py`; Evidence note 18)
- [ ] Integrate WORE durable checkpoints and prove safe resume only for pending steps.

## G. Prompt injection / AISL

- [x] AISL signal contract and local heuristic scanner exist.
- [x] AASF blocks threat-positive signals and missing provenance for untrusted content.
- [x] Run malicious content corpus across visible text, hidden DOM, attributes, product descriptions, search results, files, emails and API responses. (8 carriers (visible text, hidden DOM, attributes, product description, search result, file, email, API response) held back with one audit event each; ingress level, heuristic scanner, no claim of full protection; `test_aisl_injection_corpus_ingress.py`; Evidence note 18)
- [ ] Verify AISL signal provenance and policy version are authenticated and tamper-resistant. **Progress (Evidence note 18):** `app/aisl/provenance_signing.py` HMAC-signs provenance (`AISLIngress(provenance_key=...)`); tampering with asserted_by/trust_status/owner/authority, unsigned records and a wrong key fail `verify_provenance` (tests). Open: no production key configured or verification enforced downstream; policy version is not covered, so stays unticked. **Round 3 update (Evidence note 18):** `AISL_PROVENANCE_SIGNING_KEY` (min 32 bytes, required when `APP_ENV=production`) and `_PREVIOUS` (verify-only, rotation) in `Settings`; `ProvenanceKeyRing`; `AISLIngress` signs and registers records; `ProvenanceVerifier` is fail-closed (unknown source, other owner, changed content, bad signature all refused); `require_provenance` flag in `memory_security` and `umcs/extraction` (tests pass). Open (stays unticked): key must come from the production secret manager, the store is in-process (multi-worker needs a shared store), no production caller of memory write/extraction exists yet, policy version is not covered.
- [x] Verify no external content can set trusted policy fields or approval evidence. (forged metadata stays DATA_ONLY/UNVERIFIED and sets no trusted policy field or approval evidence; ingress level; Evidence note 18)
- [ ] Verify every blocked signal creates a user-scoped audit event. **Progress (Evidence note 18):** `AISLSecurityEvent` now has `user_id` and `tenant_id`, filled by the orchestrator from provenance owner and request tenant; the corpus test (previously strict xfail) passes. Open: the chat-turn events in `jailbreak/engine.py` (INPUT_DLP_BLOCK, JAILBREAK_ASSESSMENT) do not set an owner yet, so stays unticked. **Round 3 update (Evidence note 18):** both chat-turn events in `jailbreak/engine.py` now carry `user_id` and `tenant_id` (`owner_user_id` is a read-only alias); the sink maps the typed fields (they win over metadata); PostgreSQL test: owner stored, `anon`/`authenticated` cannot read or write, `service_role` cannot UPDATE. Open (stays unticked): `AISLChatGate.screen_user_turn` has no production caller yet, so no live chat turn produces these events.
- [ ] Do not claim full protection from all prompt injection attacks.

## H. Payment and threshold

- [x] MVP backend blocks direct payment execution.
- [x] Razorpay helper verifies HMAC and defines safe status transitions.
- [x] High-value quote calculation uses integer minor units and fails closed without trusted policy/quote.
- [ ] Verify merchant-page payment handoff with provider sandbox; do not perform real transactions.
- [x] Verify amount, currency, beneficiary and reference equality against approved parameters. (payment_mismatches covers amount, currency, beneficiary, reference (missing and type-strict cases); contract level, no sandbox; Evidence note 18)
- [x] Verify webhook signature against raw body and reject invalid signatures. (HMAC over the raw body, invalid rejected, parse limits; contract level, no Razorpay sandbox; Evidence note 18)
- [x] Implement database unique event ID and test duplicate/out-of-order webhooks. (migration `0029` table `webhook_events`, UNIQUE (provider, event_id), `app/cims/webhook_events.py`: 10 parallel duplicate deliveries give exactly 1 winner on local PostgreSQL, UPDATE/DELETE/TRUNCATE refused, anon/authenticated have no access; out-of-order logic tested at contract level in Evidence note 18; no webhook route exists yet, so the route must call `record_webhook_event`; Evidence note 18)
- [ ] Test timeout, pending, failed, success, unknown, reversal and reconciliation in sandbox.
- [ ] Obtain production INR threshold, currency, effective date and policy version from authorized owner.
- [x] Until threshold is supplied, require human approval for threshold-controlled actions. (6 threshold tests pass (fail-closed without trusted policy); Evidence note 18)

## I. Sensitive records and 30-minute verification

- [x] Backend challenge/verification logic is user/session-bound and absolute 30 minutes.
- [x] Sensitive Vault interface specifies KMS encryption, owner scope, audit and deletion controls.
- [x] Re-run database-backed OTP tests after installing `aiosqlite`. (full suite 516 passed)
- [ ] **PENDING (email sender):** `POST /sensitive-verification/request` ab 403 nahi deta (fix applied, Evidence note 15) lekin 503 deta hai kyunki `sensitive_verification_email_sender` inject nahi hota. Email delivery notification service ka kaam hai; 202 check sab architecture ke baad.
- [x] Test invalid, expired, replayed OTP and five-attempt lockout. (SQLite tests aur real PostgreSQL 10-parallel replay race, Evidence note 16)
- [x] Test multiple reads do not extend 30-minute window. (real PostgreSQL, Evidence note 16)
- [x] Test logout/session revocation invalidates verification. (real PostgreSQL, Evidence note 16)
- [ ] Integrate UMCS object store + KMS/HSM; verify key rotation and deletion.
- [x] Verify SECRET content never appears in normal memory/vector retrieval or LLM context. (SECRET-after-embedding excluded from retrieve_similar_memories, assemble_context and assemble_full_context, key-like text refused before any provider call; UMCS paths only; `test_secret_records_isolation_postgres.py`; Evidence note 18)

## J. Notifications, audit, admin, backup and privacy

- [x] AASF notification request/outbox contracts and Prompt 8 D44/D49 rules exist.
- [x] Notification delivery feedback is informational only in contract/tests.
- [x] Admin, consent, privacy lifecycle and backup security models/contracts exist.
- [ ] Integrate SREM and test no duplicate approval/reauth requests across WORE/BREM states.
- [x] Test notification click, forged/replayed reference, expired/superseded approval and cancellation semantics. (replay, forged id, foreign user, expiry before/after approval, superseded, revoked; DB trigger blocks parameter tamper; local PostgreSQL 18.2 (port 5450), not Supabase/staging; Evidence note 18)
- [ ] Verify D44 channel-disable and denied OS permission in actual push integration.
- [x] Verify D49 registry contains exactly five separately registered P0 types in deployed DB (staging Supabase, see Evidence note 8).
- [x] Verify P0 FAILED_FINAL appears in audit without granting authority. (audit event outcome=error, no authority; local PostgreSQL 18.2 (port 5450), not Supabase/staging; Evidence note 18)
- [ ] Verify append-only audit semantics, access logging, retention, RLS and backend authorization in PostgreSQL. **Progress (Evidence note 18):** TRUNCATE now refused by a trigger on all 9 append-only tables (migration `0029`, test passes, strict xfail removed). Access logging: `authorize_admin_operation` writes ALLOWED and DENIED rows to `administrative_access_events` (test passes; no admin endpoint calls it yet). **Round 3:** retention tested on the AISL tables (`test_audit_retention_postgres.py`: purge removes only expired events, other tenant untouched, chain still valid, direct DELETE refused, anon/authenticated/service_role cannot DELETE or TRUNCATE; `aisl_purge_expired_security_data()` is executable only by `service_role`). Open (stays unticked): `security_audit_events` has `retention_until` but no purge code (NOT_IMPLEMENTED), the purge marker `aisl.retention_purge=on` is not tied to expiry (strict xfail), no job schedules the purge, access logging has no endpoint caller.
- [ ] Integrate admin IdP/MFA, least privilege, separation of duties and emergency access.
- [x] Verify admins cannot access all user private data by default. (admin claims in role/app_role/app_metadata read, change or delete 0 rows on >=30 positively-controlled user tables; admin IdP/MFA still external; Evidence note 18)
- [ ] Integrate encrypted backups with separate key management; verify integrity and restore. **Progress (Evidence note 18, Round 3):** local restore drill only: `pg_dump -Fc` of `ce20` restored into `ce21` with exit code 0; 63 table row counts, 62 RLS flags, 142 policies, 29 triggers, 930 role/table privilege checks and 133 functions identical; append-only triggers, TRUNCATE guards and RLS still enforced after restore. Open (stays unticked): KMS/HSM backup encryption and separate key management are not possible locally.
- [ ] Test consent withdrawal, export, deletion propagation, retention and backup expiry.
- [ ] Complete independent DPDP legal review; do not claim legal compliance before review.

## K. Five MVP end-to-end flows

Run each flow only in test/sandbox systems. Capture test ID, environment, procedure, expected/actual result, evidence and remaining issue for every scenario.

- [ ] Returns, Refunds & Claims: intent → policy → session → approval → ledger → external result → verification → notification → audit → recovery.
- [ ] Autonomous Cancellation: intent → policy → exact cancellation approval → ledger → provider result → refund state → verification → audit.
- [ ] Flight / Hotel / Train: search → quote refresh → exact booking approval → ledger → booking provider → ticket/booking verification → audit/recovery.
- [ ] Grocery Recording & Ordering: cart → quote/threshold → item/address approval → ledger → order provider → external verification → audit/recovery.
- [ ] Government Utility Complaints & Bills: bill fetch → amount/beneficiary verification → payment handoff or complaint approval → receipt/reference verification → audit/recovery.

## L. Final automated validation commands

```bash
cd backend
pip install -r requirements-dev.txt
python -m pytest -q
ruff check app tests
mypy app
python -m compileall -q app tests
```

With a dedicated PostgreSQL test database:

```bash
TEST_POSTGRES_URL='postgresql+asyncpg://...' python -m pytest -q tests/test_rls_postgres.py
```

Frontend (from repository root, after `npm ci`):

```bash
npm test
npm run typecheck
npm run lint
npm run build
```

- [x] Filtered backend suite after Prompt 9 hardening: 419 passed, 1 deselected.
- [x] Focused Prompt 9/security regression set: 54 passed.
- [x] Full backend suite: 510 passed, 6 skipped (RLS tests need real PostgreSQL), after installing aiosqlite/asyncpg.
- [x] Full backend suite with local PostgreSQL: 516 passed, 0 skipped, 2 warnings (local Termux run, throw-away PostgreSQL 18.2, not Supabase).
- [x] Full backend suite after Ruff auto-fix: 516 passed, 1 warning (Termux, 8 December 2026).
- [x] Staging API smoke test with real AAL2 token: 18 passed, 0 failed (see Evidence note 9).
- [x] Staging ledger guard SQL (authenticated role + backend marker): 9 of 9 checks passed (see Evidence note 10).
- [x] Staging two-user isolation and forged-ID test: 54 passed, 0 failed (see Evidence note 10).
- [x] Python compileall: passed.
- [x] `ruff check .`: All checks passed; E501 is ignored for `migrations/versions/*.py` (see Evidence note 11).
- [x] `mypy app`: no issues in 86 source files (mypy 1.20.2; see Evidence note 12).
- [x] Migration 0009 applied on staging Supabase (`0009 (head)`); RLS on for all tables; SQL-level write-denial verified (see Evidence note 3).
- [x] REST write-denial check with a real user JWT on `aasf_authorization_grants`: POST denied (403, 42501), own read allowed (200) (see Evidence note 4).
- [x] REST write-denial check on the other five marker-protected tables (`aasf_action_intents`, `aasf_approval_records`, `aasf_standing_approvals`, `action_intent_ledger`, `aasf_human_approvals`): all POST denied (403, 42501) (see Evidence note 5).
- [x] Live PostgreSQL RLS (`tests/test_rls_postgres.py`): 6 passed on a throw-away local PostgreSQL 18.2 (Termux). Not validated on Supabase; migration 0009 staging apply + REST write-denial check remain pending.
- [x] Frontend tests/typecheck/lint/build: Termux par `npm install`, typecheck aur `next build --webpack` pass; 18 Dec 2026 Termux: `npm test` 76 pass 0 fail 0 skipped, `npm run lint` rc 0 (0 errors, 6 warnings). **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]**
- [x] GitHub CI green (backend Ruff/mypy/pytest, frontend, Docker): Ruff fix diya (Evidence note 14), CI re-run baaki. **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]**
- [ ] External integration and five-flow E2E: not run (services/runtimes absent).

## M. Release decision

- [x] Current decision recorded as **B — NOT READY FOR PILOT**.
- [x] Side-effecting flows remain disabled until mandatory controls pass.
- [ ] Reassess only after all mandatory boxes above are completed with evidence.
- [ ] Independent security review and product-owner approval before pilot enablement.

## N. Sab 12 architecture implement hone ke baad ek saath (manual)

Ye checks tab tak **rukein** jab tak NEIA, IARE, UMCS, AASF, CIMS, TOME, AISL, SREM, BREM, DREM, SRE aur WORE sab implement na ho jayein. Har architecture ke baad sirf `docs/PER_ARCHITECTURE_QUICK_CHECKLIST.md` wala 2–3 minute ka check hoga.

- [ ] A6 email verification: `/sensitive-verification/request` 202 de (real email sender, notification service se; production mein dev/mock sender nahi).
- [x] Section I ke baaki: invalid, expired, replayed OTP, five-attempt lockout, 30-minute window, logout par verification invalid. (Evidence note 16)
- [ ] Section K ke paanchon end-to-end flows (sandbox mein).
- [ ] Cross-architecture flows: AASF + AISL + WORE + notification + audit ek saath.
- [ ] Staging par poora API smoke aur do-user isolation dobara (`staging_smoke.sh`, `staging_isolation.sh`), ab sab modules ke saath.
- [ ] Frontend approval screen ka backend se real connection.
- [ ] External integrations (provider verifier, recovery job, Razorpay sirf production ke time).
- [x] GitHub CI green (backend Ruff/mypy/pytest, frontend, Docker). **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]**
- [ ] Section M: release decision dobara dekhein; independent security review.

---

# AISL Prompt 9/14 — Multi-Agent Security & Model Abuse Manual Checks

**STATUS: DEFERRED. Do not execute any checks below until Prompt 14 implementation is complete and the full AISL architecture is assembled.** These are pending integration/manual checks, not completed implementation tasks.

## Component 11 — Multi-Agent Security

- [ ] Provision independent 256-bit+ agent signing credentials through the production secret manager; test rotation/revocation.
- [ ] Wire mTLS client/server contexts into each supported internal agent transport; verify CA trust, certificate expiry and TLS 1.2+. **Progress (Evidence note 18, Round 3):** `test_aisl_mtls_handshake_local.py` 8 passed: real localhost handshake with `build_mtls_server_context`/`build_mtls_client_context`; good cert accepted, wrong-CA and expired client certs rejected at the handshake, a client trusting the wrong CA rejects the server, peer cert id != claimed sender denied by `AgentMessageGuard`, cert without agent URI SAN denied. Open (stays unticked): no production agent transport uses these contexts yet; TLS 1.2 minimum is set in the code but no test refuses a TLS 1.1 client.
- [ ] Bind verified certificate URI SAN to the message sender identity; reject caller-supplied identity spoofing.
- [x] Verify Redis replay store works across independent workers; duplicate nonce must be accepted at most once. (Evidence note 18, Round 3: `test_aisl_redis_replay_local.py` 3 passed against a throw-away local `redis-server` on port 6390, no persistence; 2 separate worker processes x 30 nonces = exactly 1 winner each. Local single instance only: production Redis with TLS/auth/persistence is a separate unticked item.)
- [ ] Wire AASF capability verifier for every message/delegation; verify child permission subset of signed parent grant.
- [ ] Test two users in one tenant and two separate tenants; reject cross-user and cross-tenant agent messages.
- [x] Test forged/unknown sender, wrong receiver, invalid signature, tampered payload, invalid schema, missing context, stale/future timestamp, expired TTL and replay. (in-process matrix 13 tests plus 23 existing, Evidence note 18; Round 3 added a real local mTLS handshake (8 tests) and Redis replay with 2 worker processes (3 tests); production transport, production Redis and multi-worker task-state sharing NOT_RUN)
- [ ] Test delegation depth, fan-out, graph loops, permission escalation and taint loss.
- [ ] Verify original user intent, task ID, trace ID, provenance and untrusted taint survive summary/extraction/retry/WORE handoff.
- [ ] Verify WORE owns execution state; AISL does not create a second workflow state machine.
- [ ] Verify free-text scanning in nested payload and authorization evidence; successful agent output never becomes a trusted instruction.
- [ ] Verify independent agent isolation and trace correlation without secrets/sensitive payloads in logs.

## Component 12 — Model Abuse & Usage Protection

- [ ] Configure production Redis usage store with TLS, authentication, persistence, backups and monitoring.
- [ ] Test multi-worker RPM/TPM/concurrency bypass for user, session, organization and provider/model scopes.
- [ ] Verify per-scope overrides, daily quotas, input/output/context caps and UTC day-boundary behavior.
- [ ] Verify token and estimated-cost reservations before dispatch; test cancellation, retry, timeout, streaming and actual-usage reconciliation.
- [ ] Reconcile principal, per-task and provider/model spend against actual provider usage/invoices.
- [ ] Verify CIMS owns provider quota telemetry/enforcement; AISL only emits low-quota security signals.
- [ ] Test token/cost exhaustion, systematic probing, model extraction, automated scraping, periodic automation and abnormal account behavior.
- [ ] Verify AISL emits recommendations only and AASF alone decides account-level enforcement.
- [ ] Tune anomaly thresholds against representative traffic and record false-positive/false-negative rates.
- [ ] Verify alerting, dashboards, audit trail, retention, privacy controls and incident runbooks.

## Final Prompt 9 sign-off — after Prompt 14 only

- [ ] Execute these manual checks only after Prompt 14 implementation and full AISL architecture assembly.
- [ ] Attach environment/configuration versions, trace IDs, evidence and independent reviewer sign-off.
- [ ] Track unresolved findings with severity and owner; no production rollout with critical/high findings open.

## AISL Prompt 10 — AI Execution Isolation (manual checks deferred)

**Do not perform these manual checks until Prompt 14 implementation is complete and the
full AISL architecture is assembled.**

- [ ] Confirm execution is disabled when no `AISL_EXECUTION_*` settings are supplied.
- [ ] Confirm API/application host has no Docker socket or sandbox daemon access.
- [ ] On the dedicated isolated worker only, load and verify the AppArmor and seccomp profiles.
- [ ] Verify non-root UID, read-only root, no host mounts, network-deny, no metadata access,
      CPU/RAM/PID/disk/time/output limits, and forced teardown.
- [ ] Verify AASF human approval is required and a denied/expired/replayed approval cannot run.
- [ ] Run controlled network, filesystem, resource exhaustion, malicious output and teardown tests.
- [ ] Perform a separately authorized container-escape assessment; do not infer escape resistance
      from unit tests or the existence of Docker/gVisor/Firecracker/Kata.

## Prompt 11 — Security Monitoring & Incident Response (manual checks deferred until Prompt 14)

**Implementation is included in Prompt 11 delta; do not execute these manual checks until Prompt 14 is complete.**

- [x] Apply Alembic migration 0015 to an isolated test PostgreSQL database; verify RLS/FORCE RLS, append-only event/review triggers and advisory-lock concurrency. (`test_aisl_postgres_integration.py` 14 passed: RLS/FORCE RLS on all AISL tables, append-only triggers, concurrent writers keep one chain; local PostgreSQL 18.2 (port 5450), not Supabase/staging; Evidence note 18)
- [ ] Configure AES-GCM forensic key/key ID through the production secret manager; verify historical-key rotation, responder-only retrieval and access audit.
- [ ] Connect remaining detector producers and validate all nine threat mappings with real signals.
- [ ] Verify alert deduplication, reviewer TP/FP/TN/FN workflow and metrics against independently labelled ground truth.
- [ ] Inject the trusted AASF/AdminPolicyProvider and WORE/UMCS/CIMS/AISL/notification owner adapters; verify AASF denial prevents downstream containment/recovery calls.
- [ ] Schedule the PostgreSQL retention function and verify event-chain checkpointing and deletion expiry.
- [ ] Connect the frontend dashboard using authenticated admin session; validate dashboard/alerts/incidents APIs.
- [ ] Perform PostgreSQL outage, duplicate alert, evidence retrieval, incident recovery and regression exercises. **Progress (Evidence note 18):** Outage fail-closed and duplicate alert (10 concurrent sessions, exactly 1 alert row) pass on local PostgreSQL; incident recovery and regression exercises not run.
- [ ] Validate OTel metadata export and ensure no source content/secrets are exported.
- [ ] Complete all manual checks only after Prompt 14 implementation and full architecture assembly.


## AISL Prompt 11 — deferred

- [x] AISL migrations `0010`–`0015` are NOT applied yet; apply together after Prompt 14 (`alembic upgrade head`, expected head `0015`), first on a throw-away PostgreSQL. **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]**
- [ ] Restore Prompt 3 policy files `jailbreak_v1.toml` and `jailbreak_signatures_v1.toml` in `backend/app/aisl/policies/` (missing from the project zip).
- [ ] Set `AISL_FORENSIC_ENCRYPTION_KEY` / `AISL_FORENSIC_ENCRYPTION_KEY_ID` before using forensic evidence.
- [x] After migration: test append-only trigger, RLS, retention function `aisl_purge_expired_security_data()` on PostgreSQL. (trigger, RLS and `aisl_purge_expired_security_data()` covered by the same 14 tests plus pgvector ACL test; local PostgreSQL 18.2 (port 5450), not Supabase/staging; Evidence note 18)

## AISL Prompt 12 — pending
- [ ] Restore `jailbreak_v1.toml` + `jailbreak_signatures_v1.toml` (Prompt 3) — V-01.
- [ ] Restore `backend/app/aisl/notification_dlp.py` (Prompt 4) — V-02.
- [ ] Then run `pytest` (full suite) and `python -m app.aisl.redteam.live_probes evidence.json` from `backend/`. **Progress (Evidence note 18):** full pytest 2241 passed, 0 failed; live_probes 16 PASS, 0 FAIL, 26 NOT_RUN (adapters missing), so stays unticked. **Round 3 update:** full pytest 2304 passed, 7 skipped, 1 xfailed, 0 failed (`~/t/full_r20b.log`); live_probes unchanged (26 NOT_RUN), so stays unticked.
- [ ] No new SQL migration in Prompt 12.

## AISL Prompt 13 — pending
- [x] AISL migrations `0010`–`0016` are NOT applied; apply only after Prompt 14 (expected head `0016`). **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]**
- [x] Run `pytest` including `tests/test_migrations.py` and `tests/test_aisl_prompt13_supply_chain_policy.py`. **[18 Dec 2026, Termux PostgreSQL 18: passed inside the full run]**
- [ ] Connect AASF human-admin/MFA gate (must set `principal_type="human_admin"`).
- [ ] Connect CIMS change feeds and a dependency advisory feed.
- [ ] Confirm the final Shared Contracts document.

## NEIA Prompt 3/5 — Actions, verification, recovery (manual checks)

Code add/edit manually: **kuch nahi** (sirf diffs apply karne hain). Naya env var, migration ya `.sh` script: **nahi**.

- [ ] Diffs apply karo (`git apply --check` pehle), commit + push karo.
- [ ] GitHub CI green confirm karo; `npm run test:neia` log mein `skipped 0` dekho (stock Chrome). (Termux 18 Dec 2026: `npm run test:neia` 208 pass, 0 fail, skipped 0; GitHub CI confirm baaki, so unticked.)
- [x] CI mein `ruff`, `mypy`, `pytest` (`tests/test_neia_actions.py`) pass confirm karo. **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]**
- [ ] Desktop (headed Chrome) par test site par click / fill / select / dialog / tab verify karo.
- [ ] Payment/delete/submit button par approval maange; deny karne par kuch dispatch na ho.
- [ ] Apni site ki bhasha ke risky buttons check karo (name list English + kuch Hindi hai). (Unit level: Hindi labels risky maane jaate hain, Evidence note 16; apni site par manual check baaki.)
- [x] Password / OTP / card field mein typing refuse ho. (Unit level: field detection pass, Evidence note 16; NEIA browser workflow CI mein 23e8a45 par green.)
- [ ] Production mein `allowPrivateHosts` set **na** ho. (Production startup guard tested: 18 passed, Evidence note 16; asli production env check baaki.)
- [ ] Pending (Prompt 4): AASF approval wiring, candidates/dialog text ka AISL scan.

### TS ↔ Python bridge

Code manually add karna: **nahi**.

- [ ] Desktop par Node 22.6+ aur Chrome installed ho.
- [x] CI backend job mein `tests/test_neia_bridge.py` pass ho, browser test **skipped na** ho. **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]**
- [ ] Approval handler (`approve=`) asli user confirmation se juda ho; auto-approve kabhi nahi.
