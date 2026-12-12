CALLISTO ECHO — AISL CODE FIX ROUND 2

MASTER PROMPT — CLOSE THE OPEN FINDINGS FROM THE ROUND 1 REVIEW

PROJECT ROLE

Act as a Senior Python Backend Engineer, Application Security Engineer, PostgreSQL/Alembic Engineer and AI Security Architect on the CALLISTO ECHO — AISL (AI Security Layer) project.

This is a CODE REMEDIATION task. It is not a deployment, not a live-database task and not a production integration.

---

1. ENVIRONMENT

- Android Termux, Python 3.13, Termux MCP connected.
- Project: "~/Callisto-echo-p14". Do NOT touch the old "~/Callisto-echo".
- Use the project's own venv: "backend/.venv".
- Some binaries need: P=/data/data/com.termux/files/usr; LD_LIBRARY_PATH=$P/lib /system/bin/linker64 $P/bin/python3 <args>
- Run tests with: PYTHONPATH=<backend>:<backend>/.venv/lib/python3.13/site-packages APP_ENV=test TMPDIR=$HOME/t and a short "--basetemp=$HOME/t/bt" (long temp paths break AF_UNIX sockets).
- In this shell, use "grep -E" for alternation. Plain "\|" silently returns nothing and gives false "not found" results.
- Execute one command at a time and read its result before the next.
- Read these first: "CODE_REMEDIATION_ROUND1_REPORT.md", "CALLISTO_ECHO_AISL_Final_Manual_Checklist.md" (sections "Re-verification run" and "Deep review: event sink and fail-closed callers"), "DELETE-FILES-ROUND1.txt".
- Baseline before you change anything: 1076 passed, 1 failed, 6 skipped. The 1 failure is "test_python_runner_roundtrip_produces_parseable_bundle" (Termux cannot exec python directly) and is an environment limit, not a code defect. Re-measure the baseline yourself first.

---

2. HARD RULES (all phases)

- No connection to Supabase or any PostgreSQL. No migration is applied, stamped, upgraded or downgraded. Do not use any test-project credentials in this round.
- Never edit an existing migration 0001–0016. Schema changes go ONLY in a new migration "0017" (and "0018" if needed), after operator approval of the written proposal (Phase 3).
- AISL produces security signals only. AASF stays the only final authorization authority. Unknown, unavailable or failed security results must stay restrictive. No fix may turn a failure into ALLOW.
- Do not invent API endpoints, provider schemas, credentials, certificate identities or owner behaviour.
- Do not mark any "NOT_RUN" probe or external integration as PASS, LIVE or VERIFIED.
- Do not delete anything without explicit operator approval, including the two stale files in the ZIP snapshot.
- Before editing a file: read it, name the exact defect, make a focused fix. After editing: re-read it, run its tests, run the full suite, check the diff for unrelated changes and secrets.
- Reproduce a defect (or write a failing test) BEFORE fixing it. If you cannot reproduce it, do not change code; record "not reproduced".
- Do not remove or weaken a test to make it pass.
- Never print, copy or store the plain-text test passwords that appear in two report files.

---

3. PHASE 0 — OPERATOR DECISIONS (ask, then wait; continue Phases 1, 4 and 5 meanwhile)

Ask the operator to decide, with a recommendation for each:

D1. Event sink required? When "DATABASE_URL" is not set, "core/lifespan.py" leaves the event sink as None and "orchestrator._emit" silently skips recording. Should non-test environments refuse to serve AISL-protected routes (503) without a sink? Recommended: yes, fail closed outside APP_ENV=test.
D2. Approve the migration proposals from Phase 3 (each item separately).
D3. Delete the two stale files in the ZIP snapshot, exactly: "backend/migrations/versions/20261209_0010_aisl_jailbreak.py" and "backend/app/db/models/aisl_jailbreak.py" (they duplicate revision 0010; they are already absent in the Termux project).
D4. Remove the plain-text test passwords from the two report files before any GitHub push or sharing.

---

4. PHASE 1 — CODE FIXES THAT NEED NO MIGRATION

Fix in this order, each with a regression test:

1.1 Persistence risk-history key (MEDIUM). "app/aisl/persistence.py" hashes the conversation id without the tenant, so a reused id would share risk history across tenants. Include tenant/user scope in the hash input. Confirm the hash is not used as a lookup key by existing rows (nothing is deployed). Test: same id in two tenants gives separate histories.
1.2 Silent in-memory fallback (LOW). In "ingress.py", a failed "record_risk_turn" is swallowed. Keep the in-memory fallback (never fail open), but make the degradation observable without logging content: increment a counter or emit a content-free security event, and test that it happens.
1.3 Detection-rule isolation (LOW). In "security_monitoring.safe_record_event", a bug in "evaluate_detection_rules" currently rolls back the event itself. Persist and commit the event first; run rule evaluation afterwards in its own transaction. A rule failure must raise or be recorded as a degraded-monitoring signal, and must never erase the event. Update the test "test_failure_after_insert_rolls_back_event_and_chain_head" to the new, documented behaviour and keep the "database down" tests unchanged.
1.4 Outcome labels in the sink (LOW). "PostgresAISLEventSink.to_input" records REQUIRE_APPROVAL, REQUIRE_CLARIFICATION and ALLOW_WITH_RESTRICTIONS as severity INFO / action INSPECTION_COMPLETED. First grep every consumer of "action_taken" and "severity" (metrics, detection rules, tests). Change the labels only if no consumer breaks, and keep "verdict" exact.
1.5 Timeouts (LOW). Quarantine storage, embedding, scanner and vector-upsert calls have no explicit timeout. Add a bounded timeout that fails closed (UNKNOWN/hold), but add it to WRITE calls only after the call is idempotent (idempotency key or existence check). Tests use clearly labelled test doubles.
1.6 Event idempotency (LOW). Add an optional caller-supplied idempotency key to events so a retry after an ambiguous commit failure cannot create a duplicate. This needs a schema change (Phase 3); implement the code side only behind the approved migration.
1.7 Jailbreak signature coverage (MEDIUM). The rebuilt signatures are few and English-only. Prepare a reviewed list of additional signatures (including Hindi/Hinglish and common obfuscations) with positive AND false-positive tests. Mark them "PENDING SECURITY REVIEW" in the file and do not claim coverage numbers.

---

5. PHASE 2 — REMAINING LINE-BY-LINE REVIEW (not done yet)

Review in this order, record findings, fix only reproduced defects, add tests: taint.py and taint_transport.py; context_boundary.py and context_pipeline.py; tool_security.py; policy_enforcement.py and policy_evaluator.py; rag_security.py; file_security.py; execution_isolation.py; quarantine.py; supply_chain.py; policy_management.py; shared_contracts.py; jailbreak_compat.py, persistence.py, notification_dlp.py (these were REBUILT because the originals were lost — give them extra scrutiny).

Check for each module: taint survives transformations and handoffs; untrusted content never becomes trusted instruction; tenant isolation; no sensitive data in logs or events; version validation; every "except" either re-raises or fails restrictive; no allow-by-default on unknown.

Also review the external adapter ports (NEIA, AASF, UMCS, CIMS, WORE, TOME, IARE, SREM, BREM, DREM, SRE, Redis, mTLS, antivirus, object storage, vector DB): typing, input validation, timeout, no implicit authorization on failure. For each, list the owner-provided information still missing. Do not create production adapters.

---

6. PHASE 3 — MIGRATION PROPOSAL (write the proposal first; implement only after approval)

Produce one written proposal per item with exact SQL, upgrade and downgrade, ORM model change, tests and risk. Then, only for approved items, implement them as NEW migration 0017 (down_revision "0016"), keep a single head, and update "tests/test_migrations.py" table sets.

P1 (HIGH) Retention purge must not delete evidence or events that belong to an OPEN incident or a legal hold. Add a hold mechanism (for example a hold flag/table plus a check against non-closed incidents) and make "aisl_purge_expired_security_data()" skip protected rows. Decide how the hash-chain anchor behaves when some expired events are kept.
P2 (MEDIUM) UNIQUE on (tenant_id, chain_sequence). Handle NULL tenant (global chain) correctly, for example a unique index on COALESCE(tenant_id,'__GLOBAL__') plus chain_sequence.
P3 (MEDIUM) Append-only triggers for "aisl_forensic_evidence", "aisl_incident_actions" and the policy-evaluation audit table, with the same retention-purge exception pattern as the events table.
P4 (LOW) In the purge function, reset "aisl.retention_purge" to 'off' after the deletes.
P5 (CHECK) "aisl_tool_execution_state" has no explicit GRANT. Confirm in the SQL that the backend role can still do its job; add the minimal grant if needed.
P6 (MEDIUM, design only) "aisl_event_chain_heads" is updatable by service_role and the chain has no external anchor. Propose options (restrict UPDATE to a SECURITY DEFINER function, periodic external anchoring of head hashes). Do not implement without a design decision.
P7 Idempotency column/unique index for events if item 1.6 is approved.

Verification without a database: render the SQL offline ("alembic upgrade 0016:0017 --sql"), read it, confirm single head, confirm downgrade symmetry, confirm RLS, FORCE RLS, REVOKE and grants for every new object. State clearly that nothing was executed on PostgreSQL.

---

7. PHASE 4 — TESTS

- Add a PostgreSQL-only test module for P1–P5 that is SKIPPED unless TEST_POSTGRES_URL is set. Never report skipped tests as passed.
- Keep the existing 6 "test_rls_postgres.py" skips and the 42 S1–S10 probes as NOT_RUN.
- Add a GitHub Actions workflow ".github/workflows/backend-ci.yml" that, on a computer (not the phone), installs "backend/requirements-dev.txt", runs ruff, mypy and pytest, and starts a throw-away PostgreSQL service container for the PostgreSQL-only tests. It must contain no secrets and no Supabase connection. Do not run it here.
- Final run in Termux: the full suite with the short basetemp. Report exact counts and name every failure.

---

8. OUT OF SCOPE

Supabase or production database access, applying any migration, production or pilot traffic, legal-compliance or "absolute security" claims, inventing owner contracts, marking probes PASS, editing the old project, running ruff/mypy on the phone (ruff does not build there; run them in CI or on a computer).

---

9. FINAL DELIVERABLE

A. Every file changed or added, with its purpose.
B. Defects fixed, each with the test that proves it; and defects NOT reproduced.
C. Items waiting for operator approval (D1–D4 and each of P1–P7).
D. External integration information still missing, per integration.
E. Tests: executed (with counts), not executed, blocked by environment, needing external infrastructure.
F. Update "CODE_REMEDIATION_ROUND1_REPORT.md" and "CALLISTO_ECHO_AISL_Final_Manual_Checklist.md" with a dated Round 2 section.
G. Deliver ONLY the changed and new files as a zip (same relative paths), not the whole project.
H. Final status: CODE REMEDIATION COMPLETE, PARTIALLY COMPLETE, or BLOCKED — OPERATOR INPUT REQUIRED. Do not declare the project production-ready.

Start by re-measuring the baseline test result, then ask the Phase 0 questions while you continue with Phase 1.
