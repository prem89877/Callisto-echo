# CALLISTO ECHO - 01 - Component quick tests (har architecture ke BAAD, agle par jaane se pehle)

**Generated:** 2026-12-18 | **Baseline:** project zip + delta-7 (full pytest 2304 passed) | **Progress:** 18/81 ticked

**Kab:** ek architecture/component implement hone ke turant baad. ~2-5 minute.
**Maqsad:** bug jaldi pakadna, jab sirf ek cheez badli ho. Fail ho to wahin ruko; agle component par mat jao.

```bash
cd ~/Callisto-echo-latest2 && pwd && cd backend
export APP_ENV=test TEST_POSTGRES_URL=postgresql+asyncpg://u0_a615@127.0.0.1:5450/ce20 UMCS_TEST_DATABASE_URL=postgresql+asyncpg://u0_a615@127.0.0.1:5450/ce20
ruff check app/<component> tests/test_<component>*.py
ruff format --check <naye test files>        # sirf apni nayi files
python -m pytest -q tests/test_<component>*.py
PYTHONPATH=$HOME/Callisto-echo-p14/backend/.venv/lib/python3.13/site-packages python -m mypy app --cache-dir=$HOME/t/mypycache
git status --short                            # commit/push mat karo
```

**Har component ke baad ye 6 cheezein:** (1) uske apne tests pass, (2) `ruff check` clean, (3) `mypy app` clean,
(4) naya migration hai to 03 ka round-trip, (5) security wali cheez badli ho to 04 ke related items dobara,
(6) 2-3 components ke baad 02 ka full suite.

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

### 7. Run aur verify [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **Q-001** `python run.py` se backend start karein. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:132)_
- [x] **Q-002** `/api/v1/health` aur `/api/v1/health/ready` check karein. (dono 200) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:133)_

### 8. Aapke decisions (Part 1 review se) [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **Q-003** Kya same order/booking alag run mein dobara allow ho? Abhi: confirm hone ke baad haan, pending/unknown hone par nahi. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:144)_

### B. Repository changes from Prompt 9 [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **Q-004** Inspect uploaded project and Prompt 8 hardened implementation. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:234)_
- [x] **Q-005** Add final security readiness architecture/report with all requested diagrams/matrices. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:241)_
- [x] **Q-006** Add Prompt 9 manual checklist. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:242)_

### H. Payment and threshold [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **Q-007** MVP backend blocks direct payment execution. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:315)_
- [x] **Q-008** High-value quote calculation uses integer minor units and fails closed without trusted policy/quote. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:317)_

### L. Final automated validation commands [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **Q-009** Filtered backend suite after Prompt 9 hardening: 419 passed, 1 deselected. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:391)_

### Component 11 — Multi-Agent Security [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **Q-010** Bind verified certificate URI SAN to the message sender identity; reject caller-supplied identity spoofing. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:441)_
- [ ] **Q-011** Verify WORE owns execution state; AISL does not create a second workflow state machine. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:448)_

### Component 12 — Model Abuse & Usage Protection [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **Q-012** Verify per-scope overrides, daily quotas, input/output/context caps and UTC day-boundary behavior. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:456)_
- [ ] **Q-013** Reconcile principal, per-task and provider/model spend against actual provider usage/invoices. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:458)_
- [ ] **Q-014** Verify CIMS owns provider quota telemetry/enforcement; AISL only emits low-quota security signals. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:459)_
- [ ] **Q-015** Verify AISL emits recommendations only and AASF alone decides account-level enforcement. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:461)_
- [ ] **Q-016** Tune anomaly thresholds against representative traffic and record false-positive/false-negative rates. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:462)_

### Prompt 11 — Security Monitoring & Incident Response (manual checks deferred until Prompt 1 [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **Q-017** Connect remaining detector producers and validate all nine threat mappings with real signals. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:492)_
- [ ] **Q-018** Verify alert deduplication, reviewer TP/FP/TN/FN workflow and metrics against independently labelled ground truth. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:493)_
- [ ] **Q-019** Complete all manual checks only after Prompt 14 implementation and full architecture assembly. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:499)_

### AISL Prompt 13 — pending [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **Q-020** Confirm the final Shared Contracts document. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:520)_

### NEIA Prompt 3/5 — Actions, verification, recovery (manual checks) [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **Q-021** Diffs apply karo (`git apply --check` pehle), commit + push karo. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:526)_
- [ ] **Q-022** Apni site ki bhasha ke risky buttons check karo (name list English + kuch Hindi hai). (Unit level: Hindi labels risky maane jaate hain, Evidence note 16; apni site par manual check baaki.) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:531)_

### 1. Preflight and safe environment [ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md]

- [ ] **Q-023** Confirm all architecture adapters and required feature flags are explicitly configured. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:27)_
- [ ] **Q-024** Confirm unavailable trusted dependencies fail closed and are visible in health/operations telemetry. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:28)_

### 2. Automated repository checks [ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md]

- [ ] **Q-025** Frontend tests pass; capture count. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:59)_
- [ ] **Q-026** TypeScript typecheck passes. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:60)_

### B. AISL / NEIA / AASF integration [PROMPT_7_MANUAL_CHECKLIST.md]

- [ ] **Q-027** Confirm webpages, HTML/DOM, search results, documents, emails, API responses, product descriptions and notifications remain untrusted data. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:25)_
- [ ] **Q-028** Verify all WORE side effects call the AASF gateway immediately before execution; disable every bypass path. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:27)_

### C. A5 classification and inventory [PROMPT_7_MANUAL_CHECKLIST.md]

- [ ] **Q-029** Record classification reason and any elevation rule for each data kind. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:35)_

### E. A6 email verification [PROMPT_7_MANUAL_CHECKLIST.md]

- [ ] **Q-030** Test single-use behavior, wrong-code attempt counter, five-attempt lockout, one-request-per-minute and five-per-hour limits. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:57)_
- [ ] **Q-031** Test successful verification starts `expires_at = verified_at + 30 minutes` exactly. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:59)_
- [ ] **Q-032** Request another verification code while the 30-minute window is active; confirm the existing expiry is returned and the timer is not reset. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:61)_

### F. A10 high-value threshold [PROMPT_7_MANUAL_CHECKLIST.md]

- [ ] **Q-033** Confirm INR is the MVP currency and currency metadata supports future minor-unit exponents. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:78)_
- [ ] **Q-034** Test total payable calculation: subtotal + taxes + delivery + service charges - discounts. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:80)_
- [ ] **Q-035** Test below threshold, exactly equal to threshold and above threshold. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:81)_
- [ ] **Q-036** Test missing/invalid amount components or quote; both must fail closed. _(src: docs/PROMPT_7_MANUAL_CHECKLIST.md:83)_

### C. Section 16.2A / integration [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **Q-037** Preserve existing AASF producer-owned outbox; do not create a second notification worker engine. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:28)_
- [ ] **Q-038** Wire dispatch through the existing Shared Job Runner mechanics only. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:29)_
- [ ] **Q-039** Verify the controlled fallback for AASF unavailable/timeout with the AASF owner. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:32)_
- [ ] **Q-040** Reconcile pending/uncertain rows after process restart without duplicate logical requests. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:38)_

### D. Delivery feedback [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **Q-041** Accept only `ACCEPTED`, `PROVIDER_ACCEPTED`, `FAILED_FINAL`, `SUPPRESSED`, `EXPIRED`, `CANCELLED`. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:42)_
- [ ] **Q-042** Verify AASF feedback ingestion uses the injected `SREMFeedbackVerifier`; never accept a client-supplied boolean as proof of SREM authenticity. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:46)_
- [ ] **Q-043** Keep SREM delivery tests with SREM and provider-adapter tests with CIMS. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:48)_

### E. D44 / D49 [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **Q-044** With OS push permission denied, verify push remains suppressed. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:52)_
- [ ] **Q-045** Verify in-app notification remains eligible when independently enabled. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:53)_
- [ ] **Q-046** Verify no silent preference override and no automatic channel escalation. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:54)_
- [ ] **Q-047** Confirm `ACCOUNT_SECURITY_CHANGE` has its own row; all five have maximum priority P0. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:58)_
- [ ] **Q-048** Confirm unregistered types default to DISABLED and producers cannot assign P0 arbitrarily. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:59)_
- [ ] **Q-049** Confirm AASF remains the sole PDP. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:60)_

### I. API contracts and failure tests [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **Q-050** Review versioned contracts in the Prompt 8 report; do not expose unresolved guessed endpoints or statuses. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:96)_
- [ ] **Q-051** Confirm owner, caller, inputs, outputs, failure states, security boundaries and versioning for each contract. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:97)_
- [ ] **Q-052** Never report success without verified evidence. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:100)_

### J. Automated verification [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **Q-053** Install `backend/requirements-dev.txt`. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:104)_
- [ ] **Q-054** Run integration tests against SREM and Shared Job Runner; these are not included in this repository. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:110)_
- [ ] **Q-055** Run CIMS provider tests in the CIMS repository. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:111)_
- [ ] **Q-056** Review modified-file list and Prompt 8 implementation report. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:112)_

### L. Prompt 8 hardening verification [PROMPT_8_MANUAL_CHECKLIST.md]

- [ ] **Q-057** Verify notification clicks require authenticated PENDING/APPROVED state and a future expiry; they never approve or execute. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:124)_
- [ ] **Q-058** Verify all unregistered notification identifiers are rejected by the default-deny validator. _(src: docs/PROMPT_8_MANUAL_CHECKLIST.md:125)_

### B. Repository changes from Prompt 9 [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **Q-059** Inspect uploaded project and Prompt 8 hardened implementation. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:36)_
- [x] **Q-060** Add final security readiness architecture/report with all requested diagrams/matrices. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:44)_
- [x] **Q-061** Add Prompt 9 manual checklist. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:45)_

### H. Payment and threshold [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **Q-062** MVP backend blocks direct payment execution. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:122)_
- [x] **Q-063** High-value quote calculation uses integer minor units and fails closed without trusted policy/quote. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:124)_
- [ ] **Q-064** Verify amount, currency, beneficiary and reference equality against approved parameters. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:126)_
- [ ] **Q-065** Verify webhook signature against raw body and reject invalid signatures. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:127)_

### L. Final automated validation commands [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **Q-066** Filtered backend suite after Prompt 9 hardening: 419 passed, 1 deselected. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:197)_

### Per-architecture tracker [PER_ARCHITECTURE_QUICK_CHECKLIST.md]

- [ ] **Q-067** NEIA: component pytest + ruff + mypy + smoke (har architecture ke baad) _(src: docs/PER_ARCHITECTURE_QUICK_CHECKLIST.md tracker row 1)_
- [ ] **Q-068** IARE: component pytest + ruff + mypy + smoke (har architecture ke baad) _(src: docs/PER_ARCHITECTURE_QUICK_CHECKLIST.md tracker row 2)_
- [ ] **Q-069** UMCS: component pytest + ruff + mypy + smoke (har architecture ke baad) _(src: docs/PER_ARCHITECTURE_QUICK_CHECKLIST.md tracker row 3)_
- [x] **Q-070** AASF: component pytest + ruff + mypy + smoke (har architecture ke baad) _(src: docs/PER_ARCHITECTURE_QUICK_CHECKLIST.md tracker row 4)_
- [ ] **Q-071** CIMS: component pytest + ruff + mypy + smoke (har architecture ke baad) _(src: docs/PER_ARCHITECTURE_QUICK_CHECKLIST.md tracker row 5)_
- [ ] **Q-072** TOME: component pytest + ruff + mypy + smoke (har architecture ke baad) _(src: docs/PER_ARCHITECTURE_QUICK_CHECKLIST.md tracker row 6)_
- [ ] **Q-073** AISL: component pytest + ruff + mypy + smoke (har architecture ke baad) _(src: docs/PER_ARCHITECTURE_QUICK_CHECKLIST.md tracker row 7)_
- [ ] **Q-074** SREM: component pytest + ruff + mypy + smoke (har architecture ke baad) _(src: docs/PER_ARCHITECTURE_QUICK_CHECKLIST.md tracker row 8)_
- [ ] **Q-075** BREM: component pytest + ruff + mypy + smoke (har architecture ke baad) _(src: docs/PER_ARCHITECTURE_QUICK_CHECKLIST.md tracker row 9)_
- [ ] **Q-076** DREM: component pytest + ruff + mypy + smoke (har architecture ke baad) _(src: docs/PER_ARCHITECTURE_QUICK_CHECKLIST.md tracker row 10)_
- [ ] **Q-077** SRE: component pytest + ruff + mypy + smoke (har architecture ke baad) _(src: docs/PER_ARCHITECTURE_QUICK_CHECKLIST.md tracker row 11)_
- [ ] **Q-078** WORE: component pytest + ruff + mypy + smoke (har architecture ke baad) _(src: docs/PER_ARCHITECTURE_QUICK_CHECKLIST.md tracker row 12)_

### Round 3 evidence (is chat mein hua / baaki) [new]

- [x] **Q-079** NEIA `build_db_handlers` wiring test: user_instruction se permit set, bina uske None; approval row ke saath HIGH-risk permit. cmd: `python -m pytest -q tests/test_neia_permit.py (naya wiring test)`; covers: `backend/app/neia/wiring.py`; ev: 2026-12-19 tests/test_neia_permit_wiring.py 4 passed _(src: this chat 2026-12-18)_

## CIMS test run (22 December 2026)

Env: Termux `~/cims-test-run` (project zip), local throw-away PostgreSQL port 55432, test run mein Supabase use nahi hua.

- [x] **CIMS-01** CIMS + migration + service-role grant tests (SQLite): 247 passed, 4 skipped (PostgreSQL-only). ev: `cims.log`
- [x] **CIMS-02** `test_cims_contracts_security.py`, `test_cims_contracts_failure_injection.py`, `test_cims_final_audit.py` (CIMS-01 run ke andar) pass.
