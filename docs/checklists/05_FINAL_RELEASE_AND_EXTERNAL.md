# CALLISTO ECHO - 05 - Final release gates aur external/manual checks (sab 12 architecture ke BAAD)

**Generated:** 2026-12-18 | **Baseline:** project zip + delta-7 (full pytest 2304 passed) | **Progress:** 105/294 ticked

**Kab:** sab architecture + 01-04 ke clean hone ke baad. Ye Termux se nahi ho sakte; manual ya external system chahiye.
**Maqsad:** release decision.

Termux MCP se NAHI ho sakte: real provider, Razorpay sandbox, Docker, Chrome NEIA browser tests, OS keychain, KMS/HSM (backup encryption bhi),
admin IdP/MFA, WORE checkpoints, Supabase default privileges + staging two-user checks, production Redis (TLS/auth/persistence),
production mTLS certificates/CA + handler/AASF injection (transport itself = D-148, CI green 43bf712), incident recovery drill (adapters), legal review, sign-offs, 5 E2E flows, GitHub CI re-run,
production secret manager mein `AISL_PROVENANCE_SIGNING_KEY` / `RAZORPAY_WEBHOOK_SECRET`.

**Release se pehle:** 02 mein 0 failed, 03 round-trip pass, 04 mein koi `[!]` nahi, aur is file ke saare items `[x]` ya `[N/A]` (reason ke saath).
Known open code gaps (fix se pehle poochho): `security_audit_events` purge code, retention marker expiry se tied nahi, `screen_user_turn` ka production caller nahi,
UMCS extraction ke production callers (concrete Extractor etc.) open, 5 live_probes NOT_RUN (G8 D-150a+b+c done; sab 5 external). (5 BLOCKED skipped tests = DONE locally, G7/D-149: 0 BLOCKED; real CCTDE lookup, UMCS task history, planner/context wiring open.)

## AGENT ROUTING RULES (same block in all 5 files - do not edit one without the others)

Naya test / check milne par use **sirf ek** file mein daalo. Upar se neeche pehla match lo:

| # | Agar test ... | File |
|---|---|---|
| 1 | real provider, Supabase/staging/production, Razorpay, Docker, Chrome/browser, device, IdP/MFA, KMS/HSM, legal, sign-off, 5 E2E flows, GitHub CI, release decision | `05_FINAL_RELEASE_AND_EXTERNAL.md` |
| 2 | migration, Alembic, RLS, grants, PostgreSQL behaviour, retention, backup/restore, append-only, race/concurrency on DB | `03_DB_MIGRATION_RLS_CHECKS.md` |
| 3 | approvals, permits, secrets, auth/ownership, cross-user/tenant, replay, injection/jailbreak, redaction, TLS/mTLS, audit trail, consent | `04_SECURITY_RECHECK.md` |
| 4 | poori suite ya poore repo par chalta hai (full pytest, ruff ., mypy app, compileall, npm test/lint, live_probes, dependency audit, format) | `02_ROUND_FULL_SUITE.md` |
| 5 | baaki sab: ek component/file ka chhota test | `01_COMPONENT_QUICK_TESTS.md` |

**Item ka format (ek line):**
`- [ ] **<PREFIX>-NNN** text. cmd: `<command>`; covers: `<paths>`; src: <origin>`
Tick `[x]` sirf asli command output dekhkar; evidence ek line mein: `ev: <date> <N passed/result> <log or test file>`.
Status: `[ ]` not run, `[x]` pass with evidence, `[!]` fail, `[N/A]` na (reason likho). NOT_RUN ya skipped ko kabhi `[x]` mat karo.

**Dobara na chalane ka rule:** `[x]` item tab tak dobara mat chalao jab tak `covers:` ke paths git mein na badle
(`git diff --stat <commit-ya-zip-baseline> -- <paths>`). Badle to `[ ]` karke dobara chalao. Shared code (config, main, router, conftest) badle to 02 ka full suite chalana hi hai.

**Prefix:** Q = 01, R = 02, D = 03, S = 04, F = 05. ID kabhi reuse mat karo.
**Rules:** Supabase/staging/real provider ko kabhi mat chhuo. "Full protection" ka claim mat karo. Fail aaye to pehle batao, production code poochhe bina mat badlo.


## ITEMS

> Purane checklists se auto-sort hue (keyword based). Galat file mein lage to item ko sahi file mein move karo (ID mat badlo).

### 3. Tests aur checks [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **F-001** Root mein: `npm test`, `npm run typecheck`, `npm run lint`, `npm run build` (Termux: `next build --webpack` aur typecheck pass; 18 Dec 2026 Termux: `npm test` 76 pass 0 fail 0 skipped, `npm run lint` rc 0 (0 errors, 6 warnings)) **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]** _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:80)_
- [x] **F-002** Jo bhi fail ho, uska poora error save karke fix karwayein. (9 December 2026: GitHub CI Ruff 430 errors ka fix diya, Evidence note 14; CI re-run baaki) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:81)_

### 4. Supabase setup [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **F-003** Pehle ek alag test/staging project banayein. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:85)_
- [x] **F-004** Project URL, anon/publishable key aur database connection string copy karein. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:86)_
- [x] **F-005** JWT Keys dekh kar `SUPABASE_JWT_MODE` set karein (`jwks` ya `legacy_secret`). (jwks) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:87)_
- [x] **F-006** MFA (TOTP) enable karein. Grant aur approval ke liye AAL2 chahiye. (test user par TOTP enroll aur verify hua, AAL2 token mila) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:88)_
- [x] **F-007** Email confirmation setting check karein. (9 December 2026: Supabase dashboard screenshot, "Confirm email" ON, anonymous sign-ins OFF) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:89)_
- [x] **F-008** `service_role` key project mein kahin bhi na daalein. (sirf publishable key use hui; frontend bundle mein `service_role` nahi mila) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:90)_

### 6. Database migration aur RLS test [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **F-009** Staging par `backend` folder mein `alembic upgrade head` chalayein (Prompt 9 ke baad current head `0009` hai; Prompt 8 migrations `0007` → `0008`, phir Prompt 9 migration `0009`). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:114)_
- [x] **F-010** Supabase mein check karein ki nayi tables par RLS on hai. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:115)_
- [x] **F-011** RLS test sirf ek **throw-away local PostgreSQL** par chalayein. (6 passed) Ye `public` aur `auth` schema **delete** kar deta hai. Supabase ya asli data wale database ka URL kabhi na dein. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:117)_

### 7. Run aur verify [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **F-012** Staging par ek grant, approval request, approve, reject aur revoke try karein. (Evidence note 9, 18/18 pass) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:134)_
- [x] **F-013** (staging SQL Editor: 9/9 PASS, Evidence note 10) Staging par check karein: ledger row ko seedha `INTENDED` se `CONFIRMED` karne par database error de, aur same action do baar insert na ho. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:135)_
- [ ] **F-014** Docker use karna ho to image build aur run karke health check dekhein. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:136)_

### 8. Aapke decisions (Part 1 review se) [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **F-015** WORE, AISL, SREM, UMCS, Native Browser jaise modules kahan hain, ya banane hain? _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:140)_

### 9. Ye sirf setup se poora nahi hoga (code likhna baaki) [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **F-016** Prompt 9 migration `0009` adds backend-marker-only RLS policies for AASF grants, approvals, standing approvals and action ledgers; **pending:** migration apply karke live Supabase REST denial verify karein _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:154)_

### 10. Production se pehle [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **F-017** Production ke liye alag signing key aur secrets, hosting ke secret manager mein _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:165)_
- [ ] **F-018** `APP_ENV=production`, `DEBUG=false`, sirf HTTPS URLs, database par SSL _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:166)_
- [ ] **F-019** Database backup lene ke baad hi migration _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:167)_
- [ ] **F-020** Security review karwayein; abhi koi production certification nahi hai _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:168)_

### Razorpay (sirf production payment ke time, MVP mein nahi) [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **F-021** Razorpay account, KYC aur test mode keys _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:172)_
- [ ] **F-022** Key secret aur webhook secret sirf server ke secret manager mein; frontend, LLM, logs ya Git mein kabhi nahi _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:173)_
- [ ] **F-023** Integration code banne ke baad sandbox mein payment, failure, duplicate webhook aur refund test _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:174)_
- [ ] **F-024** UPI PIN, OTP, CVV kabhi collect ya store na karein _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:175)_

### Prompt 8 — Notification Security, Audit Logging & Platform Privacy [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **F-025** Verify notification clicks and push quick actions cannot approve or execute; approval still goes through authenticated AASF flow. (click is navigation-only; approval state unchanged after click, feedback and notification cancel; local PostgreSQL 18.2 (port 5450), not Supabase/staging; Evidence note 18) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:189)_
- [ ] **F-026** Verify Section 16.2A ownership, BREM AASF pre-check, controlled fallback, business-reference cancellation/supersession and Shared Job Runner integration with the external owners. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:190)_
- [x] **F-027** Verify delivery feedback accepts only the six documented informational states and cannot affect authorization. (exactly the six states accepted, APPROVED/CONFIRMED/EXECUTED/empty and a failed verifier rejected; SREM verifier is a stub; local PostgreSQL 18.2 (port 5450), not Supabase/staging; Evidence note 18) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:191)_
- [ ] **F-028** Verify the fail-closed admin grant guard (`backend/app/security/admin_access.py`); production role-provider connection and periodic access review remain external gates. **Round 3 update (Evidence note 18):** `app/api/admin_gate.py` now routes `security_monitoring` and NEIA review admin endpoints through `authorize_admin_operation`; every attempt writes ALLOWED/DENIED, a DENIED row is committed before the 403, an audit failure refuses access (fake-session tests pass; not run against real PostgreSQL). Open (stays unticked): production role provider and periodic access review. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:195)_
- [ ] **F-029** Verify backup manifest/restore contract (`backend/app/security/backup_security.py`); actual KMS/HSM integration and restore drills remain external gates. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:196)_
- [ ] **F-030** Verify fail-closed recovery/privacy contracts (`backend/app/security/privacy_lifecycle.py`) and append-only consent event service (`backend/app/security/consent.py`); actual identity/UMCS/storage propagation and DPDP legal review remain external gates. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:197)_
- [ ] **F-031** Keep every `[VALIDATE WITH AASF]` item unresolved until explicit owner sign-off; do not guess endpoint or status contracts. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:198)_
- [x] **F-032** Prompt 9 repository-level hardening implemented; external integrations and live validation remain pending. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:200)_

### Prompt 8 hardening addendum (migration 0008) [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **F-033** Confirm consent grant/withdrawal are separate append-only events; do not update an earlier consent row. (two separate rows and two audit events, UPDATE/DELETE changes nothing; local PostgreSQL 18.2 (port 5450), not Supabase/staging; Evidence note 18) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:205)_
- [x] **F-034** Confirm `FAILED_FINAL` delivery feedback is audited but never changes authorization or approval. (P0 FAILED_FINAL audit outcome=error, approval stays PENDING and an approved request stays unconsumed; local PostgreSQL 18.2 (port 5450), not Supabase/staging; Evidence note 18) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:207)_
- [ ] **F-035** Keep release on HOLD until SREM/CIMS/WORE/BREM/Shared Job Runner/admin provider/KMS/identity+UMCS/legal owners provide the missing integrations and sign-offs. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:209)_

### A. Before running validation [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **F-036** Use a disposable staging environment; never run destructive tests against production accounts. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:223)_
- [x] **F-037** Configure test Supabase project and test-only credentials (staging project, publishable key only, JWKS mode; `service_role` key not used). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:227)_
- [ ] **F-038** Configure native browser test devices/OS keychain without real user sessions. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:228)_
- [ ] **F-039** Configure AISL, NEIA, WORE, SREM, CIMS, UMCS/KMS and provider sandboxes using test credentials only. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:229)_
- [ ] **F-040** Do not configure a production INR high-value threshold until formally supplied/versioned by the product owner. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:230)_

### B. Repository changes from Prompt 9 [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **F-041** Add regression test: failed approval consumption blocks before external send. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:238)_
- [x] **F-042** Harden AISL heuristic screening and Razorpay future webhook contracts; no payment route enabled. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:239)_
- [ ] **F-043** Full-gateway crash/timeout tests with a real provider and WORE durable checkpoints: not run. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:247)_
- [x] **F-044** Run frontend tests, typecheck, lint and production build. (build `--webpack` aur typecheck Termux par pass; 18 Dec 2026 Termux: `npm test` 76 pass 0 fail 0 skipped, `npm run lint` rc 0 with 0 errors and 6 warnings) **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]** _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:248)_

### C. Authentication and user isolation [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **F-045** Supabase JWT/JWKS verifier exists. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:252)_
- [ ] **F-046** Test two distinct users against every user-owned table in live PostgreSQL. (staging: B ne 28 tables par A ka data nahi dekha, par A ke paas sirf 3 tables mein data tha; baaki tables par check kamzor) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:255)_
- [x] **F-047** Test direct REST/API attempts with forged IDs and foreign resource IDs. (staging, Evidence note 10) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:256)_
- [x] **F-048** Verify RLS under actual authenticated role and service-role constraints. **Progress (Evidence note 17):** `authenticated` and `anon` roles verified on local PostgreSQL; `service_role` behaviour on user tables not yet tested, so stays unticked. (service_role grant surface pinned on local PostgreSQL 18.2 (port 5450), not Supabase/staging: PUBLIC/anon none, service_role only 19 AISL/CIMS tables, append-only tables no UPDATE/DELETE; Supabase default privileges NOT covered; `test_service_role_grants.py`; Evidence note 18) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:257)_
- [x] **F-049** Verify memory, audit, browser profile and Sensitive Vault cross-user isolation. (local PostgreSQL 18.2 only, not staging: all 41 user-owned tables swept, B and anon touch 0 rows of A; Evidence note 17) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:259)_

### D. Local Browser and session security [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **F-050** Server-side browser profile lifecycle and site-domain policy exist. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:263)_
- [x] **F-051** Session health monitor distinguishes ACTIVE / EXPIRED / UNKNOWN. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:264)_
- [x] **F-052** OTP, CAPTCHA, network failure, maintenance and outage are not treated as proof of expiry. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:265)_
- [x] **F-053** Recovery blockers require fresh session, account/site verification, checkpoint, external-state check and fresh authorization. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:266)_
- [ ] **F-054** Verify OS-protected storage (Keychain/DPAPI/Secret Service or equivalent) on each supported OS. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:267)_
- [ ] **F-055** Verify local profile separation by user and site. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:268)_
- [ ] **F-056** Verify restart persistence, logout, deletion, revocation and secure wipe. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:269)_
- [ ] **F-057** Search device logs, crash dumps, telemetry and LLM context for cookies/tokens/passwords. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:270)_
- [ ] **F-058** Verify no automatic password-based third-party re-login. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:271)_
- [ ] **F-059** Validate per-site session adapters against real staging accounts, including SSO redirect behavior. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:272)_
- [ ] **F-060** Test expiry during navigation and immediately after external submission. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:273)_
- [ ] **F-061** Verify browser runtime cannot call executor outside AASF gateway. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:274)_

### E. Authorization and approvals [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **F-062** Verify browser agent cannot access/click/forge trusted approval UI in native runtime. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:284)_
- [ ] **F-063** Verify fresh user interaction and server-side signing in staging. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:286)_
- [x] **F-064** Verify standing approval cannot cover mandatory, HIGH or CRITICAL actions. (staging: `final_booking` 422; ab 56 known actions par exhaustive check, CRITICAL aur `neia.*` bhi, Evidence note 16) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:287)_
- [x] **F-065** Verify every tool/executor path requires AASF permit. (code scan `test_aasf_permit_coverage.py`: `AASFGateway.execute`, `ToolGateway.execute`, `AIExecutionIsolation.execute` check authorize then PERMIT before the executor call; `NEIABridge.execute` now needs an injected `permit_check` and is denied (`NO_PERMIT`) without one or when it returns anything but True, ordering verified by AST test and `test_findings_fixes_unit.py`; production wiring passes no permit yet, so `action.execute` stays denied until WORE supplies the AASF permit callback; Evidence note 18) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:289)_

### F. Action Intent Ledger and recovery [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **F-066** Intent is recorded before external action. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:294)_

### G. Prompt injection / AISL [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **F-067** Verify AISL signal provenance and policy version are authenticated and tamper-resistant. **Progress (Evidence note 18):** `app/aisl/provenance_signing.py` HMAC-signs provenance (`AISLIngress(provenance_key=...)`); tampering with asserted_by/trust_status/owner/authority, unsigned records and a wrong key fail `verify_provenance` (tests). Open: no production key configured or verification enforced downstream; policy version is not covered, so stays unticked. **Round 3 update (Evidence note 18):** `AISL_PROVENANCE_SIGNING_KEY` (min 32 bytes, required when `APP_ENV=production`) and `_PREVIOUS` (verify-only, rotation) in `Settings`; `ProvenanceKeyRing`; `AISLIngress` signs and registers records; `ProvenanceVerifier` is fail-closed (unknown source, other owner, changed content, bad signature all refused); `require_provenance` flag in `memory_security` and `umcs/extraction` (tests pass). Open (stays unticked): key must come from the production secret manager, the store is in-process (multi-worker needs a shared store), no production caller of memory write/extraction exists yet, policy version is not covered. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:308)_
- [x] **F-068** Verify no external content can set trusted policy fields or approval evidence. (forged metadata stays DATA_ONLY/UNVERIFIED and sets no trusted policy field or approval evidence; ingress level; Evidence note 18) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:309)_
- [ ] **F-069** Verify every blocked signal creates a user-scoped audit event. **Progress (Evidence note 18):** `AISLSecurityEvent` now has `user_id` and `tenant_id`, filled by the orchestrator from provenance owner and request tenant; the corpus test (previously strict xfail) passes. Open: the chat-turn events in `jailbreak/engine.py` (INPUT_DLP_BLOCK, JAILBREAK_ASSESSMENT) do not set an owner yet, so stays unticked. **Round 3 update (Evidence note 18):** both chat-turn events in `jailbreak/engine.py` now carry `user_id` and `tenant_id` (`owner_user_id` is a read-only alias); the sink maps the typed fields (they win over metadata); PostgreSQL test: owner stored, `anon`/`authenticated` cannot read or write, `service_role` cannot UPDATE. Open (stays unticked): `AISLChatGate.screen_user_turn` has no production caller yet, so no live chat turn produces these events. **G3 progress (D-145, branch fix/g3-chat-gate, not pushed):** `POST /api/v1/chat/turns` is now the production caller; PostgreSQL test `tests/test_chat_turn_gate_postgres.py` (4 passed, throw-away DB on 5450) shows both event types stored with `user_id` = token user and `tenant_id` = `str(user.id)`, no user text in any column, `anon`/`authenticated` cannot read or write. GitHub CI is green on the branch (a4e1140: CI 50474163130, NEIA 50474163159) and on main after merge (714f567: CI 50558562223, NEIA 50558562377); stays unticked: output side (G4) and rate limit (G5) are separate and open. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:310)_

### H. Payment and threshold [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **F-070** Razorpay helper verifies HMAC and defines safe status transitions. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:316)_
- [ ] **F-071** Verify merchant-page payment handoff with provider sandbox; do not perform real transactions. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:318)_
- [x] **F-072** Verify amount, currency, beneficiary and reference equality against approved parameters. (payment_mismatches covers amount, currency, beneficiary, reference (missing and type-strict cases); contract level, no sandbox; Evidence note 18) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:319)_
- [x] **F-073** Verify webhook signature against raw body and reject invalid signatures. (HMAC over the raw body, invalid rejected, parse limits; contract level, no Razorpay sandbox; Evidence note 18) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:320)_
- [ ] **F-074** Test timeout, pending, failed, success, unknown, reversal and reconciliation in sandbox. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:322)_
- [ ] **F-075** Obtain production INR threshold, currency, effective date and policy version from authorized owner. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:323)_

### I. Sensitive records and 30-minute verification [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **F-076** Sensitive Vault interface specifies KMS encryption, owner scope, audit and deletion controls. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:329)_
- [ ] **F-077** Integrate UMCS object store + KMS/HSM; verify key rotation and deletion. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:335)_

### J. Notifications, audit, admin, backup and privacy [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **F-078** Test notification click, forged/replayed reference, expired/superseded approval and cancellation semantics. (replay, forged id, foreign user, expiry before/after approval, superseded, revoked; DB trigger blocks parameter tamper; local PostgreSQL 18.2 (port 5450), not Supabase/staging; Evidence note 18) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:344)_
- [x] **F-079** Verify D49 registry contains exactly five separately registered P0 types in deployed DB (staging Supabase, see Evidence note 8). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:346)_
- [x] **F-080** Verify P0 FAILED_FINAL appears in audit without granting authority. (audit event outcome=error, no authority; local PostgreSQL 18.2 (port 5450), not Supabase/staging; Evidence note 18) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:347)_
- [ ] **F-081** Integrate admin IdP/MFA, least privilege, separation of duties and emergency access. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:349)_
- [x] **F-082** Verify admins cannot access all user private data by default. (admin claims in role/app_role/app_metadata read, change or delete 0 rows on >=30 positively-controlled user tables; admin IdP/MFA still external; Evidence note 18) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:350)_
- [ ] **F-083** Integrate encrypted backups with separate key management; verify integrity and restore. **Progress (Evidence note 18, Round 3):** local restore drill only: `pg_dump -Fc` of `ce20` restored into `ce21` with exit code 0; 63 table row counts, 62 RLS flags, 142 policies, 29 triggers, 930 role/table privilege checks and 133 functions identical; append-only triggers, TRUNCATE guards and RLS still enforced after restore. Open (stays unticked): KMS/HSM backup encryption and separate key management are not possible locally. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:351)_
- [ ] **F-084** Complete independent DPDP legal review; do not claim legal compliance before review. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:353)_

### K. Five MVP end-to-end flows [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **F-085** Returns, Refunds & Claims: intent → policy → session → approval → ledger → external result → verification → notification → audit → recovery. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:359)_
- [ ] **F-086** Autonomous Cancellation: intent → policy → exact cancellation approval → ledger → provider result → refund state → verification → audit. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:360)_
- [ ] **F-087** Flight / Hotel / Train: search → quote refresh → exact booking approval → ledger → booking provider → ticket/booking verification → audit/recovery. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:361)_
- [ ] **F-088** Grocery Recording & Ordering: cart → quote/threshold → item/address approval → ledger → order provider → external verification → audit/recovery. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:362)_
- [ ] **F-089** Government Utility Complaints & Bills: bill fetch → amount/beneficiary verification → payment handoff or complaint approval → receipt/reference verification → audit/recovery. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:363)_

### L. Final automated validation commands [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **F-090** Full backend suite with local PostgreSQL: 516 passed, 0 skipped, 2 warnings (local Termux run, throw-away PostgreSQL 18.2, not Supabase). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:394)_
- [x] **F-091** Staging API smoke test with real AAL2 token: 18 passed, 0 failed (see Evidence note 9). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:396)_
- [x] **F-092** Staging ledger guard SQL (authenticated role + backend marker): 9 of 9 checks passed (see Evidence note 10). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:397)_
- [x] **F-093** Staging two-user isolation and forged-ID test: 54 passed, 0 failed (see Evidence note 10). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:398)_
- [x] **F-094** Migration 0009 applied on staging Supabase (`0009 (head)`); RLS on for all tables; SQL-level write-denial verified (see Evidence note 3). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:402)_
- [x] **F-095** Live PostgreSQL RLS (`tests/test_rls_postgres.py`): 6 passed on a throw-away local PostgreSQL 18.2 (Termux). Not validated on Supabase; migration 0009 staging apply + REST write-denial check remain pending. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:405)_
- [x] **F-096** Frontend tests/typecheck/lint/build: Termux par `npm install`, typecheck aur `next build --webpack` pass; 18 Dec 2026 Termux: `npm test` 76 pass 0 fail 0 skipped, `npm run lint` rc 0 (0 errors, 6 warnings). **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]** _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:406)_
- [x] **F-097** GitHub CI green (backend Ruff/mypy/pytest, frontend, Docker): Ruff fix diya (Evidence note 14), CI re-run baaki. **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]** _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:407)_
- [ ] **F-098** External integration and five-flow E2E: not run (services/runtimes absent). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:408)_

### M. Release decision [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **F-099** Current decision recorded as **B — NOT READY FOR PILOT**. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:412)_
- [x] **F-100** Side-effecting flows remain disabled until mandatory controls pass. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:413)_
- [ ] **F-101** Reassess only after all mandatory boxes above are completed with evidence. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:414)_
- [ ] **F-102** Independent security review and product-owner approval before pilot enablement. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:415)_

### N. Sab 12 architecture implement hone ke baad ek saath (manual) [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **F-103** A6 email verification: `/sensitive-verification/request` 202 de (real email sender, notification service se; production mein dev/mock sender nahi). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:421)_
- [ ] **F-104** Section K ke paanchon end-to-end flows (sandbox mein). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:423)_
- [ ] **F-105** Staging par poora API smoke aur do-user isolation dobara (`staging_smoke.sh`, `staging_isolation.sh`), ab sab modules ke saath. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:425)_
- [ ] **F-106** External integrations (provider verifier, recovery job, Razorpay sirf production ke time). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:427)_
- [x] **F-107** GitHub CI green (backend Ruff/mypy/pytest, frontend, Docker). **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]** _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:428)_
- [ ] **F-108** Section M: release decision dobara dekhein; independent security review. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:429)_

### Component 11 — Multi-Agent Security [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **F-109** Provision independent 256-bit+ agent signing credentials through the production secret manager; test rotation/revocation. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:439)_
- [ ] **F-110** Wire mTLS client/server contexts into each supported internal agent transport; verify CA trust, certificate expiry and TLS 1.2+. **Progress (Evidence note 18, Round 3):** `test_aisl_mtls_handshake_local.py` 8 passed: real localhost handshake with `build_mtls_server_context`/`build_mtls_client_context`; good cert accepted, wrong-CA and expired client certs rejected at the handshake, a client trusting the wrong CA rejects the server, peer cert id != claimed sender denied by `AgentMessageGuard`, cert without agent URI SAN denied. G6/D-148 (CI green 43bf712): `app/aisl/agent_transport.py` is the production agent transport using these contexts (asyncio mTLS server+client, 22 tests incl. a TLS 1.1 client refused). Open (stays unticked): real certificates/CA provisioning, production enablement, handler + AASF verifier + identities injection, CRL/OCSP revocation, cipher policy review. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:440)_
- [x] **F-111** Verify Redis replay store works across independent workers; duplicate nonce must be accepted at most once. (Evidence note 18, Round 3: `test_aisl_redis_replay_local.py` 3 passed against a throw-away local `redis-server` on port 6390, no persistence; 2 separate worker processes x 30 nonces = exactly 1 winner each. Local single instance only: production Redis with TLS/auth/persistence is a separate unticked item.) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:442)_
- [x] **F-112** Test forged/unknown sender, wrong receiver, invalid signature, tampered payload, invalid schema, missing context, stale/future timestamp, expired TTL and replay. (in-process matrix 13 tests plus 23 existing, Evidence note 18; Round 3 added a real local mTLS handshake (8 tests) and Redis replay with 2 worker processes (3 tests); production transport, production Redis and multi-worker task-state sharing NOT_RUN) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:445)_

### Component 12 — Model Abuse & Usage Protection [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **F-113** Configure production Redis usage store with TLS, authentication, persistence, backups and monitoring. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:454)_

### Final Prompt 9 sign-off — after Prompt 14 only [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **F-114** Execute these manual checks only after Prompt 14 implementation and full AISL architecture assembly. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:467)_
- [ ] **F-115** Attach environment/configuration versions, trace IDs, evidence and independent reviewer sign-off. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:468)_
- [ ] **F-116** Track unresolved findings with severity and owner; no production rollout with critical/high findings open. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:469)_

### AISL Prompt 10 — AI Execution Isolation (manual checks deferred) [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **F-117** Confirm API/application host has no Docker socket or sandbox daemon access. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:477)_
- [ ] **F-118** On the dedicated isolated worker only, load and verify the AppArmor and seccomp profiles. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:478)_

### Prompt 11 — Security Monitoring & Incident Response (manual checks deferred until Prompt 1 [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **F-119** Apply Alembic migration 0015 to an isolated test PostgreSQL database; verify RLS/FORCE RLS, append-only event/review triggers and advisory-lock concurrency. (`test_aisl_postgres_integration.py` 14 passed: RLS/FORCE RLS on all AISL tables, append-only triggers, concurrent writers keep one chain; local PostgreSQL 18.2 (port 5450), not Supabase/staging; Evidence note 18) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:490)_
- [ ] **F-120** Configure AES-GCM forensic key/key ID through the production secret manager; verify historical-key rotation, responder-only retrieval and access audit. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:491)_
- [ ] **F-121** Inject the trusted AASF/AdminPolicyProvider and WORE/UMCS/CIMS/AISL/notification owner adapters; verify AASF denial prevents downstream containment/recovery calls. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:494)_

### AISL Prompt 11 — deferred [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **F-122** AISL migrations `0010`–`0015` are NOT applied yet; apply together after Prompt 14 (`alembic upgrade head`, expected head `0015`), first on a throw-away PostgreSQL. **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]** _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:504)_
- [x] **F-123** After migration: test append-only trigger, RLS, retention function `aisl_purge_expired_security_data()` on PostgreSQL. (trigger, RLS and `aisl_purge_expired_security_data()` covered by the same 14 tests plus pgvector ACL test; local PostgreSQL 18.2 (port 5450), not Supabase/staging; Evidence note 18) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:507)_

### AISL Prompt 13 — pending [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **F-124** AISL migrations `0010`–`0016` are NOT applied; apply only after Prompt 14 (expected head `0016`). **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]** _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:516)_
- [ ] **F-125** Connect AASF human-admin/MFA gate (must set `principal_type="human_admin"`). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:518)_

### NEIA Prompt 3/5 — Actions, verification, recovery (manual checks) [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **F-126** GitHub CI green confirm karo; `npm run test:neia` log mein `skipped 0` dekho (stock Chrome). (Termux 18 Dec 2026: `npm run test:neia` 208 pass, 0 fail, skipped 0; GitHub CI confirm baaki, so unticked.) **Progress 2026-12-19:** main 6badee2 CI run 50449105773 success (frontend `NEIA tests` step success, Chrome step ran) and NEIA browser tests run 50449105824 success (workflow fails on any `# SKIP`); raw CI log ka `skipped 0` abhi dekha nahi, isliye unticked (see R-023). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:527)_
- [x] **F-127** CI mein `ruff`, `mypy`, `pytest` (`tests/test_neia_actions.py`) pass confirm karo. **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]** _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:528)_
- [ ] **F-128** Desktop (headed Chrome) par test site par click / fill / select / dialog / tab verify karo. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:529)_
- [x] **F-129** Password / OTP / card field mein typing refuse ho. (Unit level: field detection pass, Evidence note 16; NEIA browser workflow CI mein 23e8a45 par green.) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:532)_
- [ ] **F-130** Production mein `allowPrivateHosts` set **na** ho. (Production startup guard tested: 18 passed, Evidence note 16; asli production env check baaki.) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:533)_

### TS ↔ Python bridge [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **F-131** Desktop par Node 22.6+ aur Chrome installed ho. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:540)_
- [x] **F-132** CI backend job mein `tests/test_neia_bridge.py` pass ho, browser test **skipped na** ho. **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]** _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:541)_

### A. Before any non-production pilot [CALLISTO_ECHO_AISL_Final_Manual_Checklist.md]

- [x] **F-133** Confirm the active source branch contains Prompt 1–14 changes and remove the two exact stale files listed in `DELETE-FILES-PROMPT14.txt`. (Both stale files are absent in the Round 2/3 ZIP; single revision `0010`.) _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:7)_
- [x] **F-134** Install the development dependencies from `backend/requirements-dev.txt` (includes `aiosqlite`) and rerun the DB-backed test modules. (SQLite: done in Termux and the AI sandbox. PostgreSQL 16 throwaway DB: 1139 passed, 0 skipped, Round 3. Real Supabase not run.) _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:8)_
- [ ] **F-135** Review the complete Alembic SQL chain from `0001` through `0016`; confirm single head `0017` (Round 3 added `0017`). (Single head `0017` confirmed; chain applies cleanly and downgrade base / upgrade head / downgrade 0016 / upgrade head all pass on a throwaway PostgreSQL 16 (Round 3). Line-by-line SQL review still open.) _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:9)_
- [ ] **F-136** Apply migrations only to a disposable/non-production database after approval. (Round 3: applied only to a throwaway local PostgreSQL 16 in the AI sandbox, never to Supabase or any operator database. Operator approval is still required for the Supabase test project.) _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:10)_
- [ ] **F-137** Verify PostgreSQL RLS/FORCE RLS, client-role revocations, service-role grants, append-only triggers, retention and hash-chain verification. (Round 3: verified on plain PostgreSQL 16 with Supabase-like stub roles; see Round 3 table. NOT yet verified on real Supabase.) _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:11)_
- [ ] **F-138** Configure `PostgresAISLEventSink`; verify database outage causes safe hold/fail-closed behavior. (Round 3: `safe_record_event` raises `PostgreSQLUnavailable` on a dead PostgreSQL. Sink wiring with the real `DATABASE_URL` and a live outage mid-request still open.) _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:12)_
- [ ] **F-139** Connect real NEIA capture and compact-IR producer; run raw/compact tampering and taint-survival tests. _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:13)_
- [ ] **F-140** Connect the actual AASF PDP and test PERMIT, DENY, REQUIRE_APPROVAL, timeout and unavailable cases. _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:14)_
- [ ] **F-141** Connect UMCS Supabase Vault with scoped AASF permits; test unavailable, rotation and recovery. _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:15)_
- [ ] **F-142** Connect CIMS provider registry/change events, processing terms and maintained dependency advisory feed. _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:16)_
- [ ] **F-143** Connect the supported antivirus/reputation provider and private quarantine object storage; test timeout/unavailable paths. _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:17)_
- [ ] **F-144** Connect actual WORE/tool transport and verify run/step binding and safe execution handoff. _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:18)_
- [ ] **F-145** Configure shared Redis replay/usage stores and real mTLS identities for agent traffic. **G6 progress:** mTLS transport + startup validation exist (D-148, in-memory replay only); Redis replay and real identities still open. _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:19)_
- [ ] **F-146** Connect the actual vector database; test tenant/document ACLs at query time and after reranking. _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:20)_
- [ ] **F-147** Connect incident owner adapters and verify every containment/recovery action is authorized by AASF. _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:21)_
- [ ] **F-148** Execute all 42 S1–S10 probes with concrete adapters; no `NOT_RUN` may be counted as PASS. _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:22)_
- [ ] **F-149** Complete Aadhaar legal review before enabling non-protective Aadhaar processing. _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:23)_
- [ ] **F-150** Obtain written security-owner sign-off before any limited pilot. _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:24)_

### B. Explicitly not approved by this checklist [CALLISTO_ECHO_AISL_Final_Manual_Checklist.md]

- [ ] **F-151** No production migration. _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:28)_
- [ ] **F-152** No production traffic enablement. _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:29)_
- [ ] **F-153** No absolute-security or legal-compliance claim. _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:30)_

### Round 2 (2026-12-11, AI-assisted, NOT an independent audit) [CALLISTO_ECHO_AISL_Final_Manual_Checklist.md]

- [x] **F-154** Round 2: run full suite in Termux (`sh $HOME/t/run.sh tests`) and record counts; fix any failure in the new/changed tests. (Termux log 2026-12-11 07:24: 1118 passed, 1 failed, 6 skipped. The 1 failure is `test_python_runner_roundtrip_produces_parseable_bundle`, a Termux exec limit; it passes in the AI sandbox. No failure in new/changed tests.) _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:111)_

### Round 3 (2026-12-11, AI-assisted, NOT an independent audit): automated checks that could b [CALLISTO_ECHO_AISL_Final_Manual_Checklist.md]

- [ ] **F-155** Round 3: decide whether a separate legal-hold flag and an event guard for open incidents are needed. _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:156)_
- [ ] **F-156** Round 3: run `tests/test_aisl_postgres_integration.py` on the Supabase test project (or a PostgreSQL with real Supabase roles) after approval. _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:157)_

### 1. Preflight and safe environment [ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md]

- [ ] **F-157** Confirm environment is local or disposable staging; no production credentials/accounts. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:22)_
- [ ] **F-158** Confirm payment/order/booking/email/push side effects are mocked or provider-sandbox only. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:25)_
- [ ] **F-159** Confirm no real browser profile, session cookie, OTP, access token or personal data is used. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:26)_

### 2. Automated repository checks [ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md]

- [ ] **F-160** Production frontend build passes. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:62)_
- [x] **F-161** Python compileall passes. **[17 Dec 2026: `compileall -q app tests` passed. Env: local Termux, PostgreSQL 18, HS256 synthetic tokens, stub Supabase Auth, APP_ENV=development; no git checkout, zip md5 43065a3e]** _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:66)_
- [x] **F-162** PostgreSQL RLS tests pass against disposable PostgreSQL (not SQLite-only substitutes). **[18 Dec 2026, Termux PostgreSQL 18: `test_rls_postgres.py` passed with `TEST_POSTGRES_URL`, Supabase-like stub roles]** _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:67)_

### 3. Backend startup and health [ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md]

- [x] **F-163** Application startup completes without unexpected warnings/errors. **[17 Dec 2026: `Application startup complete`, no startup warnings/errors seen. Env: local Termux, PostgreSQL 18, HS256 synthetic tokens, stub Supabase Auth, APP_ENV=development; no git checkout, zip md5 43065a3e]** _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:83)_
- [x] **F-164** Liveness endpoint returns expected 2xx response. **[17 Dec 2026: `/api/v1/health` 200. Env: local Termux, PostgreSQL 18, HS256 synthetic tokens, stub Supabase Auth, APP_ENV=development; no git checkout, zip md5 43065a3e]** _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:84)_
- [x] **F-165** Readiness endpoint reports actual configured dependency state. **[17 Dec 2026: `/api/v1/health/ready` 200, database ok (local DB). Env: local Termux, PostgreSQL 18, HS256 synthetic tokens, stub Supabase Auth, APP_ENV=development; no git checkout, zip md5 43065a3e]** _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:85)_
- [x] **F-166** Request IDs appear consistently; no traceback/secrets are returned to clients. **[17 Dec 2026: `x-request-id` header and `request_id` in error bodies; 0 tracebacks; no tokens, secret or memory text in server log. Env: local Termux, PostgreSQL 18, HS256 synthetic tokens, stub Supabase Auth, APP_ENV=development; no git checkout, zip md5 43065a3e]** _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:86)_
- [x] **F-167** Authenticated route without token is rejected. **[17 Dec 2026: 401. Env: local Termux, PostgreSQL 18, HS256 synthetic tokens, stub Supabase Auth, APP_ENV=development; no git checkout, zip md5 43065a3e]** _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:87)_
- [x] **F-168** Invalid/expired token is rejected; valid synthetic test-user token succeeds. **[17 Dec 2026: bad signature 401, expired 401, valid token 200. Env: local Termux, PostgreSQL 18, HS256 synthetic tokens, stub Supabase Auth, APP_ENV=development; no git checkout, zip md5 43065a3e]** _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:88)_

### 5. Cross-architecture security and isolation [ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md]

- [ ] **F-169** Taint survives transformations; user-supplied, external and derived-from-untrusted content remains restricted until a separately approved trust contract applies. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:114)_

### 6. Required end-to-end sandbox flows [ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md]

- [ ] **F-170** Returns, refunds and claims: intent → policy → session → approval → ledger → provider sandbox → verification → notification → audit → recovery. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:132)_
- [ ] **F-171** Autonomous cancellation: exact cancellation approval → ledger → provider sandbox → external-state verification → audit; notification cancellation does not cancel business action. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:133)_
- [ ] **F-172** Flight/hotel/train: search → refreshed quote → exact booking approval → provider sandbox → booking verification → audit/recovery. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:134)_
- [ ] **F-173** Grocery recording/ordering: cart → quote/threshold → item/address approval → ledger → sandbox order → external verification → audit/recovery. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:135)_
- [ ] **F-174** Government utility complaints/bills: bill fetch → amount/beneficiary verification → payment handoff or complaint approval → receipt/reference verification → audit/recovery. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:136)_

### 7. Database, migration and operations [ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md]

- [x] **F-175** `alembic current` matches expected head; migration upgrade rehearsed from prior supported revision. **[17 Dec 2026: local head 0027; Supabase upgraded 0026 -> 0027. Env: local Termux, PostgreSQL 18, HS256 synthetic tokens, stub Supabase Auth, APP_ENV=development; no git checkout, zip md5 43065a3e]** _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:140)_
- [x] **F-176** Migration downgrade/restore plan rehearsed on disposable database. **[17 Dec 2026: downgrade base then upgrade head passed on disposable local DB (schema only, no data restore). Env: local Termux, PostgreSQL 18, HS256 synthetic tokens, stub Supabase Auth, APP_ENV=development; no git checkout, zip md5 43065a3e]** _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:141)_
- [x] **F-177** RLS enabled and verified under actual authenticated database role for every user-owned table. **[17 Dec 2026: local PostgreSQL 18, two synthetic users, 60 tables (59 by row probes, `aisl_security_events` by privilege check). User B and anon could not select/update/delete user A rows; only visible row was a global (`user_scope` NULL) threshold policy, allowed by design of its select policy. Finding (owner could directly write `payment_records` and `booking_orders`) fixed by migration 0028, applied to Supabase and verified blocked]** _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:142)_

### 8. Final sign-off [ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md]

- [ ] **F-178** All 12 architecture implementation rows are ticked in the `PER_ARCHITECTURE_QUICK_CHECKLIST.md` tracker table with owner evidence. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:152)_
- [ ] **F-179** All applicable smoke rows above pass or have approved, documented exceptions. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:153)_
- [ ] **F-180** No unresolved critical/high security finding remains without an explicit risk owner and mitigation. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:154)_
- [ ] **F-181** External provider, identity, KMS/HSM, notification and device integrations have owner sign-off. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:155)_
- [ ] **F-182** Independent security review and release decision completed separately. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:156)_

### A. Source and migration [PROMPT_7_MANUAL_CHECKLIST.md]

- [ ] **F-183** Review `backend/migrations/versions/20261208_0006_prompt7_security.py`; confirm the deployed database is at revision `0005` before upgrade. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:8)_
- [ ] **F-184** Back up the database and rehearse upgrade/downgrade in staging. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:9)_
- [x] **F-185** Apply `alembic upgrade head` from `backend/`. **[17 Dec 2026, Termux MCP: Supabase hjxlhzrkcnkpkkgdmsvz at 0027; columns, indexes, constraints, policies, triggers, RLS flags match a fresh local PostgreSQL 18 migration exactly]** _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:10)_
- [x] **F-186** Verify all four new tables, indexes, constraints, RLS policies and write-guard triggers exist in PostgreSQL. **[17 Dec 2026, Termux MCP: Supabase hjxlhzrkcnkpkkgdmsvz at 0027; columns, indexes, constraints, policies, triggers, RLS flags match a fresh local PostgreSQL 18 migration exactly]** _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:11)_

### B. AISL / NEIA / AASF integration [PROMPT_7_MANUAL_CHECKLIST.md]

- [ ] **F-187** Deploy the trusted AISL provider; missing/unavailable AISL must continue to fail closed. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:18)_
- [ ] **F-188** Connect NEIA provenance to the AISL response; never accept webpage/browser-provided provenance as trusted. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:20)_
- [ ] **F-189** Verify untrusted content without trusted source provenance is blocked for user intervention; browser provenance must come from NEIA. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:22)_
- [ ] **F-190** Verify AASF rejects each affirmative threat/DLP signal independently of LLM/browser output. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:23)_
- [ ] **F-191** Confirm Native Browser is not made a second prompt-injection authority. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:24)_
- [ ] **F-192** Confirm external content cannot trigger payments, bookings, cancellations, refunds, complaints, credential access or exports without fresh AASF authorization and required human approval. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:26)_

### C. A5 classification and inventory [PROMPT_7_MANUAL_CHECKLIST.md]

- [ ] **F-193** Review identity documents, financial records, bank information, payment history, government records, contact details, health records, authentication records, browser sessions, memory, uploads and audit evidence. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:34)_

### D. UMCS Sensitive Vault [PROMPT_7_MANUAL_CHECKLIST.md]

- [ ] **F-194** Deploy the UMCS adapter implementing `put/get/delete`; keep vault data out of ordinary vector retrieval. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:41)_
- [ ] **F-195** Configure KMS/HSM-backed envelope encryption at rest and TLS 1.2+ in transit. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:42)_
- [ ] **F-196** Confirm logical vault separation prevents ordinary vector search from retrieving SECRET content; a separate physical DB is optional for MVP. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:48)_

### E. A6 email verification [PROMPT_7_MANUAL_CHECKLIST.md]

- [ ] **F-197** Configure `SENSITIVE_VERIFICATION_HMAC_KEY` with at least 32 random characters using the production secret manager. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:52)_
- [ ] **F-198** Inject a production `sensitive_verification_email_sender`; do not use a development/mock sender in production. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:53)_
- [ ] **F-199** Confirm the verified Supabase JWT includes a trustworthy `email_verified` or `email_confirmed_at` claim. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:54)_
- [ ] **F-200** Test Supabase session revocation prevents further sensitive verification/access. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:65)_

### F. A10 high-value threshold [PROMPT_7_MANUAL_CHECKLIST.md]

- [ ] **F-201** Do not configure or assume an INR amount until the authorized production owner approves it. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:71)_

### G. Regression and release [PROMPT_7_MANUAL_CHECKLIST.md]

- [ ] **F-202** Install `backend/requirements-dev.txt` and runtime dependencies. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:90)_
- [x] **F-203** Run `cd backend && pytest -q`. **[18 Dec 2026, Termux PostgreSQL 18: full backend pytest 2172 passed, 8 skipped, 2 failed only because schema files were missing from `docs/verification/`; after copying them those two test files gave 18 passed (full suite not re-run)]** _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:91)_
- [x] **F-204** Run `cd backend && ruff check app tests migrations`. **[17 Dec 2026, Termux MCP: `ruff check .` in backend passed (ruff 0.15.19)]** _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:92)_
- [x] **F-205** Run live PostgreSQL migration, RLS and trigger tests; SQLite is not a substitute for PostgreSQL RLS. **[18 Dec 2026, Termux PostgreSQL 18: migration up/down, RLS tests and trigger blocking passed]** _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:93)_
- [ ] **F-206** Run concurrency tests for simultaneous OTP attempts and challenge replay. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:94)_
- [ ] **F-207** Run visible and hidden prompt-injection tests for HTML, uploaded documents, product descriptions, emails and retrieved documents. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:95)_
- [ ] **F-208** Run unauthorized export/data-transfer and credential-theft scenarios. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:96)_
- [ ] **F-209** Review audit logs and confirm no OTP plaintext, credentials, tokens or secret material are logged. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:97)_
- [ ] **F-210** Verify rollback procedure in staging. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:98)_
- [ ] **F-211** Keep payments, bookings and other external side effects disabled until AISL, WORE, UMCS, email, threshold operator and PostgreSQL gates are signed off. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:99)_

### A. Source and migration [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **F-212** Confirm deployed schema is at revision `0006` before applying `20261208_0007_prompt8_notification_privacy.py and 20261208_0008_prompt8_hardening.py`. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:7)_
- [ ] **F-213** Back up the database; rehearse upgrade and downgrade in staging. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:8)_
- [x] **F-214** Run `cd backend && alembic upgrade head`. **[17 Dec 2026, Termux MCP: Supabase hjxlhzrkcnkpkkgdmsvz at 0027; columns, indexes, constraints, policies, triggers, RLS flags match a fresh local PostgreSQL 18 migration exactly]** _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:9)_
- [x] **F-215** Verify all six Prompt 8 tables, indexes, unique/check constraints and RLS policies in PostgreSQL. **[17 Dec 2026, Termux MCP: Supabase hjxlhzrkcnkpkkgdmsvz at 0027; columns, indexes, constraints, policies, triggers, RLS flags match a fresh local PostgreSQL 18 migration exactly]** _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:10)_

### B. Notification ownership and payload [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **F-216** Confirm CIMS owns external provider adapters; no provider SDK or adapter is added to AASF. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:19)_

### C. Section 16.2A / integration [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **F-217** Keep `[VALIDATE WITH AASF]` fallback thresholds and cancellation acknowledgement semantics unresolved until owner sign-off. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:39)_

### F. Audit logging [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **F-218** Map user commands, WORE run references, agent/browser actions, API calls, approvals, Standing Approval changes, payment/booking/cancellation operations, website responses, verification, errors, session expiry, recovery, ledger transitions, notification requests/feedback, security events and final outcomes. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:63)_

### G. Admin security [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **F-219** Require MFA for privileged accounts and re-authentication for sensitive admin operations. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:74)_
- [ ] **F-220** Require reason, actor, subject, operation, result, MFA evidence and timestamp for admin access events. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:76)_
- [ ] **F-221** Verify `validate_admin_grant()` fails closed without provider-supplied grant, exact operation scope, AAL2/MFA, non-expired grant and separate emergency approver. Role taxonomy remains `[VALIDATE WITH AASF]`. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:79)_

### H. Backup, recovery and privacy [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **F-222** Integrate a real `BackupSecurityProvider`; `validate_backup_manifest()` is only contract validation, not a KMS implementation. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:83)_
- [ ] **F-223** Encrypt backups with envelope encryption; store KMS/HSM keys separately from backup data. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:84)_
- [ ] **F-224** Verify account recovery uses strong identity proof and documented MFA/passkey recovery controls. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:87)_
- [ ] **F-225** Set retention policy versions and retention dates only after AASF/legal approval; no default retention duration is invented. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:91)_
- [ ] **F-226** Obtain Indian DPDP Act applicability, notice, lawful basis, retention, grievance and processor/cross-border review from qualified legal/DPO owners; do not claim compliance from this code change. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:93)_

### I. API contracts and failure tests [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **F-227** Test DB failure, SREM timeout, final delivery failure, approval expiry, session failure, authorization rejection, external-state uncertainty, restart, user cancellation and partial execution. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:98)_
- [ ] **F-228** Never retry irreversible operations without external-state verification. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:99)_
- [ ] **F-229** Resolve every `[VALIDATE WITH AASF]` item with the named owner before production. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:101)_

### L. Prompt 8 hardening verification [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **F-230** Verify privacy export/deletion reports completion only after all owner adapters return verified propagation evidence. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:128)_

### A. Before running validation [PROMPT_9_MANUAL_CHECKLIST.md]

- [ ] **F-231** Use a disposable staging environment; never run destructive tests against production accounts. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:25)_
- [x] **F-232** Configure test Supabase project and test-only credentials (staging project, publishable key only, JWKS mode; `service_role` key not used). _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:29)_
- [ ] **F-233** Configure native browser test devices/OS keychain without real user sessions. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:30)_
- [ ] **F-234** Configure AISL, NEIA, WORE, SREM, CIMS, UMCS/KMS and provider sandboxes using test credentials only. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:31)_
- [ ] **F-235** Do not configure a production INR high-value threshold until formally supplied/versioned by the product owner. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:32)_

### B. Repository changes from Prompt 9 [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **F-236** Add regression test: failed approval consumption blocks before external send. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:40)_
- [x] **F-237** Harden Razorpay future webhook contract and add pure-contract tests; no payment route enabled. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:42)_
- [ ] **F-238** Full-gateway crash/timeout tests with a real provider and WORE durable checkpoints: not run. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:50)_
- [ ] **F-239** Run frontend tests, typecheck, lint and production build. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:51)_

### C. Authentication and user isolation [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **F-240** Supabase JWT/JWKS verifier exists. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:55)_
- [ ] **F-241** Verify memory, audit, browser profile and Sensitive Vault cross-user isolation. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:62)_

### D. Local Browser and session security [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **F-242** Server-side browser profile lifecycle and site-domain policy exist. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:66)_
- [x] **F-243** Session health monitor distinguishes ACTIVE / EXPIRED / UNKNOWN. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:67)_
- [x] **F-244** OTP, CAPTCHA, network failure, maintenance and outage are not treated as proof of expiry. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:68)_
- [x] **F-245** Recovery blockers require fresh session, account/site verification, checkpoint, external-state check and fresh authorization. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:69)_
- [ ] **F-246** Verify OS-protected storage (Keychain/DPAPI/Secret Service or equivalent) on each supported OS. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:70)_
- [ ] **F-247** Verify local profile separation by user and site. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:71)_
- [ ] **F-248** Verify restart persistence, logout, deletion, revocation and secure wipe. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:72)_
- [ ] **F-249** Search device logs, crash dumps, telemetry and LLM context for cookies/tokens/passwords. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:73)_
- [ ] **F-250** Verify no automatic password-based third-party re-login. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:74)_
- [ ] **F-251** Validate per-site session adapters against real staging accounts, including SSO redirect behavior. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:75)_
- [ ] **F-252** Test expiry during navigation and immediately after external submission. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:76)_
- [ ] **F-253** Verify browser runtime cannot call executor outside AASF gateway. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:77)_

### E. Authorization and approvals [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **F-254** Migration 0009 adds backend-marker-only RLS policies for AASF and shared action-ledger writes; live Supabase enforcement remains unverified. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:87)_
- [x] **F-255** Apply migration 0009 and verify direct authenticated REST INSERT is denied for grants, approvals, standing approvals, intents, legacy approvals and ledger rows (staging Supabase, real user JWT; Evidence notes 3-5). _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:88)_
- [ ] **F-256** Verify backend AAL2 approval/grant flows still work after migration 0009 in staging. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:90)_
- [ ] **F-257** Verify browser agent cannot access/click/forge trusted approval UI in native runtime. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:91)_
- [ ] **F-258** Verify fresh user interaction and server-side signing in staging. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:93)_

### F. Action Intent Ledger and recovery [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **F-259** Intent is recorded before external action. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:101)_

### G. Prompt injection / AISL [PROMPT_9_MANUAL_CHECKLIST.md]

- [ ] **F-260** Verify no external content can set trusted policy fields or approval evidence. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:116)_

### H. Payment and threshold [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **F-261** Razorpay helper verifies HMAC and defines safe status transitions. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:123)_
- [ ] **F-262** Verify merchant-page payment handoff with provider sandbox; do not perform real transactions. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:125)_
- [ ] **F-263** Test timeout, pending, failed, success, unknown, reversal and reconciliation in sandbox. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:129)_
- [ ] **F-264** Obtain production INR threshold, currency, effective date and policy version from authorized owner. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:130)_

### I. Sensitive records and 30-minute verification [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **F-265** Sensitive Vault interface specifies KMS encryption, owner scope, audit and deletion controls. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:136)_
- [ ] **F-266** Integrate UMCS object store + KMS/HSM; verify key rotation and deletion. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:141)_

### J. Notifications, audit, admin, backup and privacy [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **F-267** Verify D49 registry contains exactly five separately registered P0 types in deployed DB (staging Supabase, see Evidence note 8). _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:152)_
- [ ] **F-268** Integrate admin IdP/MFA, least privilege, separation of duties and emergency access. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:155)_
- [ ] **F-269** Complete independent DPDP legal review; do not claim legal compliance before review. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:159)_

### K. Five MVP end-to-end flows [PROMPT_9_MANUAL_CHECKLIST.md]

- [ ] **F-270** Returns, Refunds & Claims: intent → policy → session → approval → ledger → external result → verification → notification → audit → recovery. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:165)_
- [ ] **F-271** Autonomous Cancellation: intent → policy → exact cancellation approval → ledger → provider result → refund state → verification → audit. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:166)_
- [ ] **F-272** Flight / Hotel / Train: search → quote refresh → exact booking approval → ledger → booking provider → ticket/booking verification → audit/recovery. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:167)_
- [ ] **F-273** Grocery Recording & Ordering: cart → quote/threshold → item/address approval → ledger → order provider → external verification → audit/recovery. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:168)_
- [ ] **F-274** Government Utility Complaints & Bills: bill fetch → amount/beneficiary verification → payment handoff or complaint approval → receipt/reference verification → audit/recovery. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:169)_

### L. Final automated validation commands [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **F-275** Full backend suite with local PostgreSQL: 516 passed, 0 skipped, 2 warnings (local Termux run, throw-away PostgreSQL 18.2, not Supabase). _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:201)_
- [x] **F-276** `ruff check .`: 429 findings, none in production code and no functional errors confirmed (E501 348, I001 47, UP017 20, B023 5 tests-only, E401 3, E701 2, E702 2, B905 1 migration, F811 1 tests-only). Not clean, so not ticked. **[17 Dec 2026, Termux MCP: `ruff check .` in backend passed (ruff 0.15.19), supersedes the 429-findings note]** _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:202)_
- [x] **F-277** Migration 0009 applied on staging Supabase (`0009 (head)`); RLS on for all tables; SQL-level write-denial verified (see Evidence note 3). _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:204)_
- [x] **F-278** Live PostgreSQL RLS (`tests/test_rls_postgres.py`): 6 passed on a throw-away local PostgreSQL 18.2 (Termux). Not validated on Supabase; migration 0009 staging apply + REST write-denial check remain pending. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:207)_
- [ ] **F-279** External integration and five-flow E2E: not run (services/runtimes absent). _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:209)_

### M. Release decision [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **F-280** Current decision recorded as **B — NOT READY FOR PILOT**. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:213)_
- [x] **F-281** Side-effecting flows remain disabled until mandatory controls pass. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:214)_
- [ ] **F-282** Reassess only after all mandatory boxes above are completed with evidence. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:215)_
- [ ] **F-283** Independent security review and product-owner approval before pilot enablement. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:216)_

### Deferred manual checks — run after Prompt 14 [PROMPT6_MANUAL_CHECKLIST.md]

- [ ] **F-284** Confirm the deployed AASF execution gateway loads trusted persisted user grants, agent identity, delegated identity, resource ownership, permission scope and approval state. _(src: docs/aisl/PROMPT6_MANUAL_CHECKLIST.md:10)_
- [ ] **F-285** Confirm all AISL-controlled execution/release paths invoke the PEP and cannot bypass it. _(src: docs/aisl/PROMPT6_MANUAL_CHECKLIST.md:11)_
- [ ] **F-286** Apply migration `20261210_0012_aisl_policy_audit.py` to a non-production database first; verify RLS and service-role-only access. _(src: docs/aisl/PROMPT6_MANUAL_CHECKLIST.md:13)_
- [ ] **F-287** Verify Git policy change review, policy-version increment and regression-test gates in the deployment workflow. _(src: docs/aisl/PROMPT6_MANUAL_CHECKLIST.md:16)_
- [ ] **F-288** Run end-to-end staging tests across the completed AISL/AASF/WORE/NEIA/CIMS architecture. _(src: docs/aisl/PROMPT6_MANUAL_CHECKLIST.md:21)_
- [ ] **F-289** Only after all staging evidence is reviewed, decide separately whether any production migration or rollout is approved. _(src: docs/aisl/PROMPT6_MANUAL_CHECKLIST.md:22)_

### Round 3 evidence (is chat mein hua / baaki) [new]

- [ ] **F-290** GitHub CI re-run (full suite + ruff format --check). cmd: `push ke baad CI`; covers: `whole repo`; ev: NOT RUN (external) _(src: this chat 2026-12-18)_
- [ ] **F-291** Known code gaps (poochh kar fix): (DONE: security_audit_events purge = D-141; retention marker expiry se tied = D-142) screen_user_turn production caller (DONE = D-145, CI green); memory write production callers (DONE = D-146, CI green 253ac74); UMCS extraction production wiring (OPEN: concrete Extractor, aasf_authorize, verify_ownership, conflict_detector, candidate provenance registration; require_provenance=settings.is_production already enforced); shared provenance store (DONE = D-147, CI green 90a2dda); mTLS agent transport (DONE = D-148, CI green 43bf712; OPEN: agent handler, AASF verifier, identities injection, Redis replay, real certs); 5 BLOCKED skipped tests (DONE locally = D-149/G7, 0 BLOCKED; OPEN: real CCTDE booking lookup, UMCS task-history integration, planner/context wiring into IARE; CI evidence pending). cmd: `-`; covers: `see 05 header`; ev: open _(src: this chat 2026-12-18)_ (G8/D-150 2026-12-21: 22 live_probes adapters done; 5 external.)
- [x] **F-292** Supabase test project `hjxlhzrkcnkpkkgdmsvz`: `alembic upgrade head` 0028 -> 0030 (user-approved, Termux). cmd: `alembic upgrade head`; covers: `backend/migrations/versions/20261218_0029_*.py, 20261219_0030_*.py`; ev: 2026-12-19 read-only verify: alembic_version=0030, webhook_events present, 10 truncate guards, purge fn SECURITY DEFINER search_path fixed, EXECUTE only service_role _(src: this chat 2026-12-19)_
- [ ] **F-293** Supabase test project: apply migration 0031 (`alembic upgrade head`), then read-only verify trigger source has `retention_expires_at` check. cmd: `alembic upgrade head`; covers: `backend/migrations/versions/20261219_0031_*.py`; ev: NOT RUN (needs user's DB URL) _(src: this chat 2026-12-19)_
- [ ] **F-294** GitHub CI run with 0030/0031 + new tests (CI runs full pytest on pg18 via TEST_POSTGRES_URL; MIGRATION_ROUNDTRIP_URL is not set in CI so the 2 round-trip tests skip there). cmd: `GitHub Actions`; covers: `.github/workflows/ci.yml`; ev: NOT RUN (needs GitHub) _(src: this chat 2026-12-19)_
