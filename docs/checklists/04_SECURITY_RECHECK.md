# CALLISTO ECHO - 04 - Security recheck (HAR round mein dobara, sirf ek baar nahi)

**Generated:** 2026-12-18 | **Baseline:** project zip + delta-7 (full pytest 2304 passed) | **Progress:** 42/171 ticked

**Kab:** har round ke baad, aur jab bhi approvals, auth, secrets, AISL, notification, admin, webhook, mTLS ya Redis code badle.
**Maqsad:** security cheezein chupke se regress na hon.

```bash
cd ~/Callisto-echo-latest2
# working-tree secret scan (values print mat karo, sirf file:line)
git grep -nIE 'sb_secret_[A-Za-z0-9_-]{8,}|BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY|rzp_live_[A-Za-z0-9]+' | cut -d: -f1,2
# git history scan (values nahi, sirf commit + file)
git log -p --all | grep -nE 'sb_secret_|BEGIN (RSA |EC )?PRIVATE KEY|rzp_live_' | cut -c1-60
find . -path ./node_modules -prune -o -type f \( -name '*.pem' -o -name '*.key' -o -name '*.crt' \) -print
cd backend && export APP_ENV=test TEST_POSTGRES_URL=postgresql+asyncpg://u0_a615@127.0.0.1:5450/ce20 UMCS_TEST_DATABASE_URL=postgresql+asyncpg://u0_a615@127.0.0.1:5450/ce20
python -m pytest -q tests/test_neia_permit.py tests/test_admin_gate_and_webhook.py tests/test_aisl_provenance_keyring.py \
  tests/test_aisl_mtls_handshake_local.py tests/test_aisl_redis_replay_local.py tests/test_aisl_chat_event_owner.py
```

**Certs/keys** sirf `tmp_path` ya `/tmp` mein, repo mein kabhi nahi.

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

### 8. Aapke decisions (Part 1 review se) [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **S-001** Admin role kaise define hoga? Suggestion: sirf server-controlled `app_metadata`. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:142)_

### Prompt 8 — Notification Security, Audit Logging & Platform Privacy [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **S-002** Verify AASF is the sole source for approval/re-authentication notification requests; SREM owns delivery and CIMS owns provider adapters. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:187)_
- [ ] **S-003** Verify AASF adds only safe, opaque notification payload fields; no passwords, OTPs, CVVs, tokens, cookies, credentials or execution parameters. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:188)_
- [ ] **S-004** Verify D44 push suppression and in-app eligibility; do not silently override preferences or automatically escalate. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:192)_
- [ ] **S-005** Verify D49 has exactly five separately registered P0-capable identifiers, including its own `ACCOUNT_SECURITY_CHANGE` row; unknown types default disabled. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:193)_

### B. Repository changes from Prompt 9 [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **S-006** Fix execution race: claim intent before consuming single-use approval. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:236)_
- [x] **S-007** Add regression test: losing concurrent claim does not consume approval. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:237)_

### C. Authentication and user isolation [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **S-008** API endpoints derive identity from verified auth context, not client-supplied user ID. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:253)_
- [x] **S-009** Ownership guards and user-scoped models exist. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:254)_
- [x] **S-010** Verify service-role secrets never enter frontend bundle, logs or LLM context. (frontend bundle: nahi mila; logs, Settings dumps, error text aur LLM-bound context: code/unit level canary 16/16 pass, Evidence note 16; real LLM provider aur device logs nahi dekhe) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:258)_

### E. Authorization and approvals [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **S-011** AASF is the single PDP in backend code. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:278)_
- [x] **S-012** Unknown action/flow combinations fail closed or require human approval. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:279)_
- [x] **S-013** Approval signatures bind user, run, step, action, target, parameters, nonce and expiry. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:280)_
- [x] **S-014** Changed parameters, invalid signature, expired/reused nonce and wrong owner are rejected by code/tests. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:281)_
- [x] **S-015** Own-product UI target guard exists. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:282)_
- [x] **S-016** Prompt 9 approval-consumption race fix and regression tests pass locally. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:283)_
- [ ] **S-017** Verify UI displays canonical action, target, amount, currency, beneficiary, parameters and expiry. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:285)_

### G. Prompt injection / AISL [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **S-018** AISL signal contract and local heuristic scanner exist. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:305)_
- [x] **S-019** AASF blocks threat-positive signals and missing provenance for untrusted content. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:306)_
- [x] **S-020** Run malicious content corpus across visible text, hidden DOM, attributes, product descriptions, search results, files, emails and API responses. (8 carriers (visible text, hidden DOM, attributes, product description, search result, file, email, API response) held back with one audit event each; ingress level, heuristic scanner, no claim of full protection; `test_aisl_injection_corpus_ingress.py`; Evidence note 18) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:307)_
- [ ] **S-021** Do not claim full protection from all prompt injection attacks. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:311)_

### H. Payment and threshold [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **S-022** Until threshold is supplied, require human approval for threshold-controlled actions. (6 threshold tests pass (fail-closed without trusted policy); Evidence note 18) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:324)_

### I. Sensitive records and 30-minute verification [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **S-023** Backend challenge/verification logic is user/session-bound and absolute 30 minutes. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:328)_
- [ ] **S-024** **PENDING (email sender):** `POST /sensitive-verification/request` ab 403 nahi deta (fix applied, Evidence note 15) lekin 503 deta hai kyunki `sensitive_verification_email_sender` inject nahi hota. Email delivery notification service ka kaam hai; 202 check sab architecture ke baad. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:331)_

### N. Sab 12 architecture implement hone ke baad ek saath (manual) [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **S-025** Section I ke baaki: invalid, expired, replayed OTP, five-attempt lockout, 30-minute window, logout par verification invalid. (Evidence note 16) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:422)_
- [ ] **S-026** Cross-architecture flows: AASF + AISL + WORE + notification + audit ek saath. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:424)_
- [ ] **S-027** Frontend approval screen ka backend se real connection. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:426)_

### Component 11 — Multi-Agent Security [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **S-028** Test two users in one tenant and two separate tenants; reject cross-user and cross-tenant agent messages. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:444)_
- [ ] **S-029** Test delegation depth, fan-out, graph loops, permission escalation and taint loss. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:446)_
- [ ] **S-030** Verify original user intent, task ID, trace ID, provenance and untrusted taint survive summary/extraction/retry/WORE handoff. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:447)_
- [ ] **S-031** Verify free-text scanning in nested payload and authorization evidence; successful agent output never becomes a trusted instruction. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:449)_
- [ ] **S-032** Verify independent agent isolation and trace correlation without secrets/sensitive payloads in logs. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:450)_

### Component 12 — Model Abuse & Usage Protection [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **S-033** Test multi-worker RPM/TPM/concurrency bypass for user, session, organization and provider/model scopes. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:455)_
- [ ] **S-034** Verify token and estimated-cost reservations before dispatch; test cancellation, retry, timeout, streaming and actual-usage reconciliation. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:457)_
- [ ] **S-035** Test token/cost exhaustion, systematic probing, model extraction, automated scraping, periodic automation and abnormal account behavior. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:460)_

### AISL Prompt 10 — AI Execution Isolation (manual checks deferred) [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **S-036** Confirm execution is disabled when no `AISL_EXECUTION_*` settings are supplied. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:476)_
- [ ] **S-037** Verify non-root UID, read-only root, no host mounts, network-deny, no metadata access, _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:479)_
- [ ] **S-038** Verify AASF human approval is required and a denied/expired/replayed approval cannot run. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:481)_
- [ ] **S-039** Run controlled network, filesystem, resource exhaustion, malicious output and teardown tests. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:482)_
- [ ] **S-040** Perform a separately authorized container-escape assessment; do not infer escape resistance _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:483)_

### Prompt 11 — Security Monitoring & Incident Response (manual checks deferred until Prompt 1 [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **S-041** Connect the frontend dashboard using authenticated admin session; validate dashboard/alerts/incidents APIs. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:496)_
- [ ] **S-042** Validate OTel metadata export and ensure no source content/secrets are exported. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:498)_

### AISL Prompt 11 — deferred [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **S-043** Set `AISL_FORENSIC_ENCRYPTION_KEY` / `AISL_FORENSIC_ENCRYPTION_KEY_ID` before using forensic evidence. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:506)_

### NEIA Prompt 3/5 — Actions, verification, recovery (manual checks) [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **S-044** Payment/delete/submit button par approval maange; deny karne par kuch dispatch na ho. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:530)_
- [ ] **S-045** Pending (Prompt 4): AASF approval wiring, candidates/dialog text ka AISL scan. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:534)_

### TS ↔ Python bridge [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **S-046** Approval handler (`approve=`) asli user confirmation se juda ho; auto-approve kabhi nahi. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:542)_

### Round 2 (2026-12-11, AI-assisted, NOT an independent audit) [CALLISTO_ECHO_AISL_Final_Manual_Checklist.md]

- [ ] **S-047** Round 2: security owner reviews JB-HIN-*/JB-OBF-* signatures; approve or reject D2 proposals (P1-P7, 1.6). _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:112)_
- [ ] **S-048** Round 2: owner confirms vector-store upsert idempotency and revision 0014. _(src: CALLISTO_ECHO_AISL_Final_Manual_Checklist.md:113)_

### 1. Preflight and safe environment [ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md]

- [ ] **S-049** Confirm all provider credentials are test credentials and stored outside source control. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:24)_

### 5. Cross-architecture security and isolation [ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md]

- [ ] **S-050** AISL threat-positive signal reaches AASF as untrusted security evidence; it never becomes a permit. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:111)_
- [ ] **S-051** AISL UNKNOWN from a missing, disabled or failing trusted detector blocks unsafe progression (fail closed). _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:112)_
- [ ] **S-052** AISL QUARANTINE remains a containment signal only and is never treated as an AASF authorization permit. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:113)_
- [ ] **S-053** NEIA provenance is verified at the trust boundary; webpage/document cannot assert trusted provenance. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:115)_
- [ ] **S-054** UMCS memory/RAG content is taint-tracked and screened before model/tool use. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:116)_
- [ ] **S-055** AASF remains the only authorization/approval decision point. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:117)_
- [ ] **S-056** CIMS provider credentials never enter frontend, logs, prompts, memory or event payloads. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:118)_
- [ ] **S-057** WORE cannot execute around the AASF gateway; restart does not repeat completed/uncertain side effects. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:119)_
- [ ] **S-058** SREM notification click/feedback cannot approve, authorize or execute an action. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:120)_
- [ ] **S-059** DREM device permission denial is not bypassed by another architecture. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:122)_
- [ ] **S-060** SRE suggestions cannot directly invoke tools or create actions without user intent and AASF authorization. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:123)_
- [ ] **S-061** Two-user isolation tested across every user-owned table and service boundary. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:124)_
- [ ] **S-062** Forged IDs, cross-user references, replay, duplicate events and stale approvals are rejected. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:125)_

### B. AISL / NEIA / AASF integration [PROMPT_7_MANUAL_CHECKLIST.md]

- [ ] **S-063** Connect AISL prompt injection detection, threat classification, taint tracking and DLP/sensitivity classification. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:19)_
- [ ] **S-064** Verify all signal fields are mapped: instruction override, prompt extraction, credential theft, unauthorized tool execution, approval bypass, unauthorized data transfer, hidden HTML, malicious redirect and unexpected download. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:21)_

### C. A5 classification and inventory [PROMPT_7_MANUAL_CHECKLIST.md]

- [ ] **S-065** Adopt only `PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `SECRET` as canonical persisted levels. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:31)_
- [ ] **S-066** Map `EXTRA-SENSITIVE` / `EXTRA_SENSITIVE` to `SECRET`. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:32)_
- [ ] **S-067** Inventory legacy `SENSITIVE` rows and have AISL classify by actual meaning; do not bulk-map without review. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:33)_
- [ ] **S-068** Confirm UMCS stores/enforces the AISL-supplied classification; AASF alone authorizes access. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:36)_
- [ ] **S-069** Verify unknown/unclassified sensitive-record reads fail closed until AISL supplies a canonical classification. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:37)_

### D. UMCS Sensitive Vault [PROMPT_7_MANUAL_CHECKLIST.md]

- [ ] **S-070** Configure key rotation, least privilege, service identity separation and no key material in logs/source. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:43)_
- [ ] **S-071** Ensure vault `get` validates an AASF permit reference before decrypting/retrieving content. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:44)_
- [ ] **S-072** Verify no third-party passwords, UPI PINs, card CVVs or payment secrets are stored. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:47)_

### E. A6 email verification [PROMPT_7_MANUAL_CHECKLIST.md]

- [ ] **S-073** Confirm email address is token-derived and session ID is present; never accept either from request body. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:55)_
- [ ] **S-074** Confirm OTP is six digits, stored only as an HMAC digest, and expires after five minutes. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:56)_
- [ ] **S-075** Test challenge binding to both user and session; another user/session must not validate it. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:58)_
- [ ] **S-076** Access multiple eligible SECRET records; confirm each access uses the same expiry and never extends it. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:60)_
- [ ] **S-077** Test access at 29:59 succeeds when otherwise authorized and at 30:00 fails. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:62)_
- [ ] **S-078** Test expired, reused, malformed and unauthorized OTPs. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:63)_
- [ ] **S-079** Test logout invalidates the current session verification record; global logout invalidates all user windows. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:64)_
- [ ] **S-080** Confirm email verification never replaces AASF authorization or human approval. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:66)_
- [ ] **S-081** Test high-risk actions still require additional authentication/approval when applicable. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:67)_

### F. A10 high-value threshold [PROMPT_7_MANUAL_CHECKLIST.md]

- [ ] **S-082** Inject the trusted `threshold_policy_authorizer`; without it, policy changes must be denied. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:72)_
- [ ] **S-083** Inject `aasf_order_quote_provider` for authoritative merchant/cart amount components; missing quote must require user intervention. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:73)_
- [ ] **S-084** Verify the approval and decision endpoints refresh the quote. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:75)_
- [ ] **S-085** Verify the AASF execution gateway re-fetches the quote immediately before execution and pins quote reference/total into the approval fingerprint. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:76)_
- [ ] **S-086** Create a policy with currency, integer minor-unit threshold, optional user scope, action category, effective date, version and authorized operator identity. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:77)_
- [ ] **S-087** Confirm policy changes create new versioned rows and audit events; no silent overwrite. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:79)_
- [ ] **S-088** Test valid quote but no configured threshold policy; require explicit human approval. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:82)_
- [ ] **S-089** Test changed order amount/quote reference causes fresh authorization and approval. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:84)_
- [ ] **S-090** Test Standing Approval cannot bypass above-threshold explicit human approval. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:85)_
- [ ] **S-091** Test unauthorized threshold policy modification is rejected and audited. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:86)_

### B. Notification ownership and payload [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **S-092** Confirm AASF is the only confirmed approval/re-authentication notification request source. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:17)_
- [ ] **S-093** Confirm SREM owns delivery, channel selection, notification storage, delivery retries, quiet-hour handling and preferences. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:18)_
- [ ] **S-094** Attempt payloads containing password, OTP, CVV, tokens, cookies, authentication secrets, full sensitive identifiers and execution parameters; ensure rejection/redaction. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:21)_
- [ ] **S-095** Verify sensitive details can be opened only in authenticated application context after fresh AASF authorization. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:22)_
- [ ] **S-096** Verify notification open/click and push quick action cannot approve, authorize or execute. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:23)_
- [ ] **S-097** Verify expired, rejected, superseded and resolved approvals remain non-actionable. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:24)_
- [ ] **S-098** Verify notification cancellation does not cancel the underlying action. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:25)_

### C. Section 16.2A / integration [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **S-099** Confirm WORE does not create duplicate approval/re-authentication notices on WAITING_APPROVAL or WAITING_USER. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:30)_
- [ ] **S-100** Confirm BREM performs the AASF session-status pre-check before creating any session-related notification. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:31)_
- [ ] **S-101** Verify business_reference-based cancellation and supersession in `app/aasf/notification_outbox.py`; confirm only notification intents change and no business action is cancelled. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:33)_
- [ ] **S-102** Verify the outbox state machine records attempts, last/next attempt, UNCERTAIN, quarantine reason/time, acknowledgement, cancellation and supersession. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:34)_
- [ ] **S-103** Verify all outbox transitions stage a structured user audit event in the same transaction. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:35)_
- [ ] **S-104** On timeout, mark outcome UNCERTAIN and re-dispatch with the same logical idempotency key and a fresh authenticated envelope. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:37)_

### D. Delivery feedback [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **S-105** Verify feedback is informational only and cannot approve, reject, authorize or complete an action. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:43)_
- [ ] **S-106** Verify P0 `FAILED_FINAL` is visible in audit/operations monitoring. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:44)_
- [ ] **S-107** Verify forged, cross-user, replayed and unauthenticated SREM feedback is rejected. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:45)_
- [ ] **S-108** Verify P0 `FAILED_FINAL` produces an error audit event and includes priority/type when the outbox intent is present. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:47)_

### E. D44 / D49 [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **S-109** With push disabled explicitly, verify `p0_push_suppressed` audit evidence and informational SUPPRESSED feedback where applicable. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:51)_
- [ ] **S-110** Verify protected action remains paused until normal AASF approval/authentication completes. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:55)_
- [ ] **S-111** Verify quiet-hours bypass requires both an audited-bypass decision and the approved non-empty policy reference; it only applies when push is otherwise allowed. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:56)_
- [ ] **S-112** Confirm exactly five separate P0 registry rows: `APPROVAL_REQUIRED`, `STANDING_APPROVAL_REQUIRED`, `REAUTH_REQUIRED`, `SECURITY_CRITICAL`, `ACCOUNT_SECURITY_CHANGE`. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:57)_

### F. Audit logging [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **S-113** Verify structured event fields: event ID, user ID, architecture/source, run/step/action IDs, target, timestamp, parameters, approval reference, policy version, execution/verification result and failure information where applicable. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:64)_
- [ ] **S-114** Verify per-user event sequence uniqueness under concurrent writes; collisions must fail/retry rather than overwrite. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:65)_
- [ ] **S-115** Attempt cross-user reads and writes; verify denial. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:67)_
- [ ] **S-116** Confirm passwords, cookies, OTPs, CVVs and full payment credentials never appear in audit rows, application logs or traces. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:68)_
- [ ] **S-117** Confirm P0 `FAILED_FINAL`, cancellation, supersession, suppression and recovery events are auditable. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:69)_

### G. Admin security [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **S-118** Integrate a trusted admin identity/role provider; do not treat ordinary admin status as unrestricted access to all user data. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:72)_
- [ ] **S-119** Enforce role-based least privilege and separation of duties. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:73)_
- [ ] **S-120** Restrict user-information access to approved support/security purposes and minimum necessary fields. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:75)_
- [ ] **S-121** Gate emergency access with explicit authorization, time limit, alerting and post-event review. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:77)_
- [ ] **S-122** Perform and record periodic access reviews. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:78)_
- [ ] **S-123** Confirm admin access event table has no broad authenticated read policy. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:80)_

### B. Repository changes from Prompt 9 [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **S-124** Fix execution race: claim intent before consuming single-use approval. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:38)_
- [x] **S-125** Add regression test: losing concurrent claim does not consume approval. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:39)_
- [x] **S-126** Harden deterministic AISL content screening and add injection corpus tests. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:41)_

### C. Authentication and user isolation [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **S-127** API endpoints derive identity from verified auth context, not client-supplied user ID. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:56)_
- [x] **S-128** Ownership guards and user-scoped models exist. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:57)_
- [ ] **S-129** Test direct REST/API attempts with forged IDs and foreign resource IDs. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:59)_
- [ ] **S-130** Verify service-role secrets never enter frontend bundle, logs or LLM context. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:61)_

### E. Authorization and approvals [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **S-131** AASF is the single PDP in backend code. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:81)_
- [x] **S-132** Unknown action/flow combinations fail closed or require human approval. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:82)_
- [x] **S-133** Approval signatures bind user, run, step, action, target, parameters, nonce and expiry. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:83)_
- [x] **S-134** Changed parameters, invalid signature, expired/reused nonce and wrong owner are rejected by code/tests. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:84)_
- [x] **S-135** Own-product UI target guard exists. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:85)_
- [x] **S-136** Prompt 9 approval-consumption race fix and regression tests pass locally. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:86)_
- [ ] **S-137** Verify direct authenticated REST UPDATE is denied on those tables (needs backend-created rows; not yet run). _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:89)_
- [ ] **S-138** Verify UI displays canonical action, target, amount, currency, beneficiary, parameters and expiry. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:92)_
- [ ] **S-139** Verify standing approval cannot cover mandatory, HIGH or CRITICAL actions. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:94)_
- [ ] **S-140** Verify standing approval exact account/target/action/amount/currency, expiry, max uses and revocation under concurrency. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:95)_
- [ ] **S-141** Verify every tool/executor path requires AASF permit. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:96)_

### G. Prompt injection / AISL [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **S-142** AISL signal contract and local heuristic scanner exist. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:112)_
- [x] **S-143** AASF blocks threat-positive signals and missing provenance for untrusted content. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:113)_
- [ ] **S-144** Run malicious content corpus across visible text, hidden DOM, attributes, product descriptions, search results, files, emails and API responses. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:114)_
- [ ] **S-145** Verify AISL signal provenance and policy version are authenticated and tamper-resistant. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:115)_
- [ ] **S-146** Verify every blocked signal creates a user-scoped audit event. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:117)_
- [ ] **S-147** Do not claim full protection from all prompt injection attacks. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:118)_

### H. Payment and threshold [PROMPT_9_MANUAL_CHECKLIST.md]

- [ ] **S-148** Until threshold is supplied, require human approval for threshold-controlled actions. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:131)_

### I. Sensitive records and 30-minute verification [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **S-149** Backend challenge/verification logic is user/session-bound and absolute 30 minutes. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:135)_
- [ ] **S-150** Test invalid, expired, replayed OTP and five-attempt lockout. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:138)_
- [ ] **S-151** Test multiple reads do not extend 30-minute window. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:139)_
- [ ] **S-152** Test logout/session revocation invalidates verification. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:140)_
- [ ] **S-153** Verify SECRET content never appears in normal memory/vector retrieval or LLM context. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:142)_

### Deferred manual checks — run after Prompt 14 [PROMPT6_MANUAL_CHECKLIST.md]

- [ ] **S-154** Review the final Shared Contracts and reconcile the AISL security-signal envelope with the authoritative field names/version. Do not add speculative fields before that review. _(src: docs/aisl/PROMPT6_MANUAL_CHECKLIST.md:9)_
- [ ] **S-155** Configure a dedicated 32-byte-or-longer context-hash HMAC key in the approved secret manager (never in Git or client config). _(src: docs/aisl/PROMPT6_MANUAL_CHECKLIST.md:14)_
- [ ] **S-156** Verify audit rows contain keyed context hashes/IDs/policy metadata only and never raw prompts, raw tool arguments, credentials or sensitive values. _(src: docs/aisl/PROMPT6_MANUAL_CHECKLIST.md:15)_
- [ ] **S-157** Verify AASF denial, approval-required, clarification-required, unknown outcome and unavailable response all fail closed. _(src: docs/aisl/PROMPT6_MANUAL_CHECKLIST.md:17)_
- [ ] **S-158** Verify AISL block/quarantine/unknown and restrictive taint cannot be overridden by AASF PERMIT. _(src: docs/aisl/PROMPT6_MANUAL_CHECKLIST.md:18)_
- [ ] **S-159** Verify sensitive execution revalidates user, agent/delegated identity, resource and action immediately before execution. _(src: docs/aisl/PROMPT6_MANUAL_CHECKLIST.md:19)_
- [ ] **S-160** Verify AISL cache expiry and context-key separation; verify AASF authorization decisions are never cached. _(src: docs/aisl/PROMPT6_MANUAL_CHECKLIST.md:20)_

### Round 3 evidence (is chat mein hua / baaki) [new]

- [x] **S-161** G: working-tree secret/log scan (sb_secret_, JWT, PRIVATE KEY, rzp_live_, password=). Hits sirf tests/red-team corpus/CI throw-away password; `app/` mein koi nahi; koi .pem/.key/.crt nahi; workflows mein `secrets.*` use hi nahi. cmd: `git grep -nIE '<patterns>' | cut -d: -f1,2`; covers: `whole repo working tree`; ev: 2026-12-18 read-only scan, classified by path _(src: this chat 2026-12-18)_
- [x] **S-162** Open item 1: NEIA permit adapter - True sirf PDP PERMIT par; malformed/scope/session/error False; HIGH-risk approval evidence ke bina deny. cmd: `python -m pytest -q tests/test_neia_permit.py`; covers: `backend/app/neia/permit.py, backend/app/neia/wiring.py`; ev: 2026-12-18 8 passed _(src: this chat 2026-12-18)_
- [x] **S-163** Open item 2: jailbreak chat-turn events (INPUT_DLP_BLOCK, JAILBREAK_ASSESSMENT) mein user_id/tenant_id; sink typed fields map karta hai; anon/authenticated ko access nahi. cmd: `python -m pytest -q tests/test_aisl_chat_event_owner.py tests/test_aisl_postgres_integration.py -k owner`; covers: `backend/app/aisl/jailbreak/engine.py, backend/app/aisl/security_monitoring.py, backend/app/aisl/types.py`; ev: 2026-12-18 5 passed + 1 PG passed _(src: this chat 2026-12-18)_
- [x] **S-164** Open item 3: AISL_PROVENANCE_SIGNING_KEY (min 32 bytes, production required) + previous key rotation + fail-closed verifier + require_provenance. cmd: `python -m pytest -q tests/test_aisl_provenance_keyring.py`; covers: `backend/app/aisl/provenance_*.py, backend/app/core/config.py, backend/app/main.py`; ev: 2026-12-18 11 passed _(src: this chat 2026-12-18)_
- [x] **S-165** Open item 4a: admin routes `authorize_admin_operation` se; ALLOWED/DENIED audit, DENIED commit 403 se pehle, audit fail = refuse (fake session). cmd: `python -m pytest -q tests/test_admin_gate_and_webhook.py`; covers: `backend/app/api/admin_gate.py, backend/app/api/v1/endpoints/security_monitoring.py, neia.py`; ev: 2026-12-18 12 passed (fake sessions) _(src: this chat 2026-12-18)_
- [x] **S-166** Open item 4b: POST /api/v1/webhooks/razorpay (signature, 256 KB, event id, duplicate no-op, 503 on failure/no secret) - fake session tests. cmd: `python -m pytest -q tests/test_admin_gate_and_webhook.py -k webhook`; covers: `backend/app/api/v1/endpoints/webhooks.py`; ev: 2026-12-18 passed (fake sessions, no real Razorpay) _(src: this chat 2026-12-18)_
- [x] **S-167** B: real mTLS handshake (local certs in tmp). cmd: `python -m pytest -q tests/test_aisl_mtls_handshake_local.py`; covers: `backend/app/aisl/ mTLS code`; ev: Round 3 8 passed _(src: this chat 2026-12-18)_
- [x] **S-168** C: Redis replay protection (local redis-server). cmd: `python -m pytest -q tests/test_aisl_redis_replay_local.py`; covers: `backend/app/aisl/ replay store`; ev: Round 3 3 passed _(src: this chat 2026-12-18)_
- [x] **S-169** Git history secret scan (`git log -p --all`). cmd: `see 04 header`; covers: `git history`; ev: 2026-12-19 3 commits; hits only in tests, red-team corpus, evidence JSON, 1 code comment (neia/src/security.ts:290); no key/cert/.env ever added; classified by path _(src: this chat 2026-12-18)_
- [x] **S-170** TLS 1.1 client refusal test (mTLS fixture). Termux OpenSSL TLS 1.1 na de to NOT_RUN likho. cmd: `python -m pytest -q tests/test_aisl_mtls_handshake_local.py`; covers: `mTLS context`; ev: 2026-12-19 tests/test_aisl_mtls_handshake_local.py 9 passed (handshake_failed, no skip) _(src: this chat 2026-12-18)_
- [x] **S-171** Local Redis requirepass + appendonly ke saath replay test (production Redis ka substitute nahi). cmd: `redis-server --requirepass ... --appendonly yes`; covers: `replay store`; ev: 2026-12-19 tests/test_aisl_redis_config_local.py 1 passed: no-auth/wrong password refused, AOF on, nonce rejected after restart; NOT production Redis _(src: this chat 2026-12-18)_
