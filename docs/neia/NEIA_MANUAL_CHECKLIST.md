# NEIA manual checklist (Prompt 4/5)

## Is round mein kya hua
- [x] Task 1: bridge ke through CIMS / AASF / audit (code + fake tests)
- [x] Task 2: provenance NEIA → Python → AISL (code + fake tests)

## Part 1: offline automated tests (DONE)
- [x] Real pytest: `python -m pytest -q backend/tests/test_neia_*.py`
      (15 Dec 2026, Termux: 112 passed, 1 skipped, 12 subtests passed; skip = browser test, Node 22.6+ aur Chrome chahiye)
- [x] AISL regression: `python -m pytest -q backend/tests/test_aisl_prompt2_integration.py backend/tests/test_aisl_prompt5_tool_security.py backend/tests/test_aisl_prompt14_resilience_conformance.py`
      (15 Dec 2026, Termux: 73 passed)
- [x] Node tests bina browser wale (`neia/tests/*.test.ts`, `*.browser.test.ts` aur `browser.test.ts` chhod kar):
      15 Dec 2026, Termux, Node 24.17.0: 186 passed, 0 failed, 0 skipped

## Part 2: backend suite aur code checks (DONE)
Full backend suite ke liye sirf throw-away local PostgreSQL use karein.
- [x] Poora backend test suite, throw-away local PostgreSQL (`TEST_POSTGRES_URL`) ke saath
      (15 Dec 2026, Termux, Python 3.13): 1644 passed, 2 skipped, 0 failed (13m14s).
      Skips: `tests/test_neia_bridge.py` (Node 22.6+ aur Chrome chahiye) aur UMCS concurrency test (`UMCS_TEST_DATABASE_URL` set nahi). Test DB baad mein drop kar di.
- [x] Backend typecheck: `python -m mypy app` mein 2 errors the, dono fix kiye; ab `Success: no issues found in 182 source files`
  - `backend/app/neia/context_ir.py:51`: `_load` ka `no-any-return`; ab `return cast(dict[str, Any], data)` (import mein `cast` joda)
  - `backend/app/neia/bridge.py:176`: `__aexit__(self, *_)` ke `_` se type takra raha tha; local variable `_` ko `_done` rename kiya
  - Fix ke baad `tests/test_neia_*.py`: 112 passed, 1 skipped, 12 subtests passed
- [x] Backend lint: `ruff check .` mein 20 errors the (E501 x16, I001 x2, UP017 x2), sab fix kiye; ab `All checks passed!`
  - I001 aur UP017: `ruff --fix` (imports sort, `datetime.UTC`)
  - E501: lambi lines wrap ki (sirf formatting, logic wahi): `app/neia/security.py`, `tests/test_neia_security.py`, `tests/test_neia_bridge.py`, `tests/test_neia_bridge_ports.py`, `tests/test_neia_provenance.py`
  - Fix ke baad: mypy clean, `tests/test_neia_*.py` 112 passed, 1 skipped
- [x] Frontend (15 Dec 2026, Termux, Node 24.17.0): `npx tsc --noEmit` clean (0 errors); `npx eslint .` 0 errors, 6 warnings (unused vars: `components/layout/sidebar.tsx` `FOCUS_INPUT_KEYS`, `neia/src/context/extract.ts` `_s`/`_e`, `neia/src/frames/manager.ts` `_loader`/`_predates`/`_hook`). Warnings abhi chhodi hain.
- [x] Final Termux run (15 Dec 2026, saare fixes lagne ke baad, Python 3.13, Node 24.17.0; Termux aur zip ki 7 changed files ke checksums same)
  - Full backend suite (throw-away PostgreSQL, baad mein drop): 1644 passed, 2 skipped, 0 failed (10m13s)
  - `mypy app`: no issues found in 182 source files
  - `ruff check .`: All checks passed
  - `tsc --noEmit`: 0 errors; `eslint .`: 0 errors, 6 warnings
  - Real AISL ingress + orchestrator `neia_provenance` check dobara chalaya: pass (metadata accept, injection par QUARANTINE)
- [x] `package-lock.json` sync (15 Dec 2026, Termux MCP, Node 24.17.0, npm 11.17.0): `npm install --package-lock-only --ignore-scripts` se lock file badli. Diff sirf 2 jagah: root `dependencies` mein `marked: 18.0.10` aur `node_modules/marked` block (baaki lock same).
      - Pehle: `npm ci --dry-run` exit 1 (`Missing: marked@18.0.10 from lock file`). Ab: `npm ci --dry-run` exit 0 (360 packages add honge).
      - Naya `package-lock.json` is zip mein hai. Sirf dry-run hua: asli `npm ci` aur GitHub CI par `npm ci` abhi nahi chala. Commit + push karna baaki.
- [x] Real AISL ingress + orchestrator `neia_provenance` metadata accept karta hai (15 Dec 2026, real `AISLIngress` + `AISLContextBoundary`, fakes nahi)
  - `neia_provenance`, `neia_taint`, `neia_origins` request metadata par bina badle rahe; raw aur compact IR dono scan hue, context segment bana
  - Hidden injection text par QUARANTINE aaya, segment `None`
  - Orchestrator `request.metadata` ko read, store ya log nahi karta (sirf dict hone ki check hoti hai), aur result mein bhi nahi aata. Isliye NEIA taint se AISL ka decision abhi nahi badalta; detection sirf content par hai.

## Part 3: Supabase staging check (DONE)
NEIA ka apna koi migration ya test-user test is checklist mein nahi hai.
- [x] `alembic current` = `0024 (head)` (15 Dec 2026, read-only check, koi migration nahi chalayi)
- [x] Part 3 dobara verify (15 Dec 2026, Termux, read-only): local `alembic heads` = `0024 (head)`, Supabase staging `alembic current` = `0024 (head)`; koi migration nahi chalayi. Part 3 mein aur koi test nahi hai.
- [x] 16 Dec 2026 (owner ne bataya): Supabase par migrations `0025` (`cims_capability_reviews`) aur `0026` (audit outcome `pending`) chalayi. `alembic current` ka output is checklist ke liye verify nahi hua.

## Part 4: Chromium aur real Chrome tests (DONE, GitHub CI par)
Termux (Android) par Chromium crash karta hai (`SIGTRAP`), isliye ye tests GitHub Actions `NEIA browser tests`
(`.github/workflows/neia-browser.yml`, ubuntu-latest, stock Google Chrome) mein chalte hain. Workflow `# SKIP` ya
`SKIPPED` aane par fail hota hai, isliye green ka matlab tests sach mein chale (15 Dec 2026).
- [x] Chromium suites: `node --experimental-strip-types --test neia/tests/*.browser.test.ts neia/tests/browser.test.ts` (CI job `chromium-suites`, green, 0 skip)
- [x] `test_python_drives_the_real_browser` (CI job `python-real-browser`, green, 0 skip)
- [x] Same-origin iframe, cross-origin iframe (OOPIF) aur closed shadow ke text par sahi `frameId` + `origin` (`neia/tests/provenance.browser.test.ts`)
- [x] `<iframe sandbox>`, `data:` iframe -> `origin: "null"` + `opaque-origin` taint (`provenance.browser.test.ts`)
- [x] `about:blank` / `srcdoc` iframe -> parent ka inherited origin (`provenance.browser.test.ts`)
- [x] `Page.createIsolatedWorld` har frame par chalta hai (`provenance.browser.test.ts`: calls >= frames, har frame ka provenance record)
- [x] Hidden prompt-injection text (`display:none`, `opacity:0`) `raw_content` mein aata hai aur real AISL use QUARANTINE karta hai (`provenance.browser.test.ts` + `backend/tests/test_neia_real_browser_aisl.py`)
- [x] Capture latency: har frame par 2 extra CDP calls (isolated world + origin read) gine gaye; exact count CI log mein `# frames=... createIsolatedWorld=... originReads=... lastCaptureMs=...` line mein dikhta hai. Test sirf `>= frames` aur capture < 15 s check karta hai, koi tight latency budget nahi.

## Integration (abhi baaki)
Note (16 Dec 2026): neeche jahan migrations `0025`/`0026`, review store, grants ya postgres tests ke liye "Abhi nahi chala" likha hai, woh ab Termux MCP par chal chuke hain aur CI green hai (commit `52f4710`). Admin endpoints ka automated test abhi bhi nahi hai. Supabase migrations `0025`/`0026` chal chuki hain (Part 3); production registration baaki hai. Neeche "staging par `0025`/`0026` baaki" wali lines is note se purani hain.
Design: `docs/neia/INTEGRATION_DESIGN.md` (owner ke 9 final decisions laagu, 16 Dec 2026; code status neeche "Owner decisions 1-9" mein).
- [ ] Real CIMS `capability_handler` register karo (provider review records ke saath)
      - Code maujood: `backend/app/neia/capabilities.py` (`ReviewedCapabilityHandler`), tests `backend/tests/test_neia_capabilities.py`
      - 15 Dec 2026, Claude sandbox, Python 3.12 (`python -m unittest tests.test_neia_capabilities`): 15 passed, 0 failed.
      - 16 Dec 2026 (decisions 2, 3): migration `0025` `cims_capability_reviews`, `review_store.py` (`DatabaseCapabilityReviewStore`), admin endpoints (`/neia/capability-reviews`), 90-din freshness handler mein, expiry job `python -m app.neia.review_expiry` likhe gaye. Sandbox `unittest tests.test_neia_capabilities`: 21 passed.
      - **Abhi nahi chala:** migration `0025`, `review_store`, admin endpoints (sandbox mein sqlalchemy/alembic nahi). Pehle throw-away PostgreSQL/CI par `pytest`, phir staging (owner authorization), phir handler register.
      - Baaki: staging par `0025`, real review records admin se banana/approve karna, production registration.
- [ ] Real AASF `aasf_handler` register karo (`request_approval`, `verify_receipt`)
      - Code maujood: `backend/app/neia/approvals.py` (`NEIAApprovalHandler`), `backend/app/neia/approvals_db.py` (`DatabaseApprovalBackend`), tests `backend/tests/test_neia_approvals.py`
      - 15 Dec 2026, Claude sandbox, Python 3.12 (`python -m unittest tests.test_neia_approvals`): 26 passed, 0 failed, in-memory backend ke saath.
      - 15 Dec 2026, Termux MCP, Python 3.13, throw-away PostgreSQL (RLS on, real migrations, `SET ROLE authenticated`): `backend/tests/test_neia_postgres.py` ke 3 approval tests PASS (naya test file).
        Kya check hua: pending -> approve -> receipt verify True -> dobara verify False (CONSUMED); dusra user na dekh sakta na consume kar sakta, A ka approval APPROVED hi raha; REJECTED deny; request id same, content alag -> `AASF_RECEIPT_MISMATCH`; galat key / key nahi -> verify False aur consume nahi hua.
      - **Abhi nahi chala**: approve `approval_store.transition` se hua (web endpoint `POST /aasf/approvals/{id}/approve` jo yahi call karta hai), asli HTTP + AAL2 login se web app mein approve karna nahi hua; `NEIABridge` ke through test nahi hua.
      - 16 Dec 2026 (decisions 6, 7, 8): just-in-time grant `app/neia/grants.py` (approvals_db mein), `neia.*` actions `ACTION_CATALOG` mein (kabhi standing nahi), run id `neia:<uuid>` likhe gaye. Sandbox: `tests.test_neia_approvals` 27 passed, `tests.test_neia_action_catalog` 6 passed.
      - **Abhi nahi chala:** `grants.py` aur `approvals_db` ka naya raasta (SQLAlchemy chahiye), `test_neia_postgres.py` naye run id ke saath.
      - Baaki: `approval_signing_key` production mein set karna (secure env se, value kabhi print nahi), asli web app se ek approval.
- [ ] Real `audit_sink` register karo
      - Code maujood: `backend/app/neia/audit_sink.py` (`NEIAAuditSink`), tests `backend/tests/test_neia_audit_sink.py`
      - 15 Dec 2026, Claude sandbox, Python 3.12 (`python -m unittest tests.test_neia_audit_sink`): 17 passed, 0 failed, fake writer ke saath. Stored fields real `strip_forbidden_keys` + `redact_value` se bina badle nikle.
      - 15 Dec 2026, Termux MCP, Python 3.13, throw-away PostgreSQL: `backend/tests/test_neia_postgres.py::test_audit_sink_writes_a_real_row_without_secrets` PASS. Real `record_access` se `audit_logs` mein row bani (`neia.approval`, outcome `denied`), event ke andar ka `userId` (dusra user) padha nahi gaya, OTP/typed text kisi column mein nahi aaya, galat event `neia.invalid_event` / `error` bana, aur dusra user RLS se 0 rows dekhta hai.
      - 16 Dec 2026 (decision 9): `pending` ab asli outcome hai (migration `0026`, `Outcome` literal, model constraint, sink mapping `pending -> pending`, `details.run_id`). Sandbox `tests.test_neia_audit_sink`: 20 passed.
      - **Abhi nahi chala:** migration `0026` (SQLite/PostgreSQL), `test_migrations.py` ke naye tests.
      - Baaki: `0026` staging par, phir `audit_sink` production registration.
- [ ] App mein `NEIABridge` ko handlers ke saath construct karo (abhi koi production caller nahi hai)
- [ ] Production env mein dev flags set nahi hain (4 flags: `NEIA_REQUIRE_CAPABILITIES`, `NEIA_ALLOW_LEGACY_APPROVALS`, `NEIA_NO_SANDBOX`, `NEIA_ALLOW_PRIVATE_HOSTS`)
      - 16 Dec 2026, Vercel dashboard (Project aur Shared tab, All Environments, screenshots): koi environment variable nahi, `NEIA_` nahi mila.
      - **Production backend abhi kahin deploy nahi hua** (`backend/DEPLOYMENT.md`: koi deployment nahi hui), isliye backend env par check lagu nahi. Jab backend deploy ho, tab dobara check karna hai. Startup par `assert_safe_neia_flags` (`APP_ENV=production`) unsafe flag par app start hi nahi hone deta.
- Combined, 15 Dec 2026, sandbox: `python -m unittest tests.test_neia_audit_sink tests.test_neia_approvals tests.test_neia_capabilities` = 58 passed. `ruff`, `mypy app`, poora `pytest`, CI abhi nahi chale.
- Combined, 15 Dec 2026, Termux MCP, Python 3.13, throw-away PostgreSQL (baad mein drop): `tests/test_neia_postgres.py` + `test_neia_approvals.py` + `test_neia_audit_sink.py` + `test_neia_capabilities.py` = 62 passed, 0 failed. `ruff check` naye test file par: All checks passed. `mypy app` aur poora `pytest` is round mein nahi chala.

## Owner decisions 1-9: code status (16 Dec 2026)
Delta: `callisto-neia-decisions.zip` (nayi files poori, purani files `.patch`). Design: `docs/neia/INTEGRATION_DESIGN.md` "Final owner decisions".
Sandbox `unittest` (Claude sandbox, Python 3.12) mein CHALE: capabilities 21, audit_sink 20, approvals 27, human_step_handoff 7, action_catalog 6, bridge CapabilityRequests + handoff 8; wiring mein 69 tests ek saath (`app.aisl` ka sandbox-only stub).
**NAHI chale** (sqlalchemy/alembic/pytest nahi): migrations `0025`/`0026`, `tests/test_migrations.py`, `review_store`, `grants`, `approvals_db`, endpoints `app/api/v1/endpoints/neia.py`, `tests/test_neia_review_store.py`, `tests/test_neia_postgres.py`. `ruff`, `mypy app`, poora `pytest`, CI bhi nahi chale.
- [x] Decision 1 (topology): design doc mein; code change nahi.
- [ ] Decisions 2, 3 (reviews, 90 din): migration `0025`, review store aur capability tests pass (16 Dec 2026, Termux MCP, fix ke baad). Admin endpoints (`/neia/capability-reviews`) ka koi automated test nahi hai, isliye item khula hai. Production registration bhi baaki.
- [ ] Decision 4 (handoff): backend `GET /neia/handoff-status` likha; web app UI component baaki
- [ ] Decision 5 (agent auth): cloud endpoints, HTTPS client handlers, device logout/revocation, server-issued run id registry baaki
- [x] Decision 6 (JIT grant): `grants.py` real PostgreSQL par chala: `approvals_db` ke raaste `test_neia_postgres.py` ke approval tests pass (16 Dec 2026, Termux MCP). Grant row par alag direct assert nahi hai.
- [x] Decision 7 (action catalog): 6 tests pass (sandbox)
- [x] Decision 8 (`neia:<uuid>` run id): approvals, audit sink, wiring aur postgres tests pass (16 Dec 2026, Termux MCP)
- [x] Decision 9 (`pending`): sink tests aur migration `0026` test pass (16 Dec 2026, Termux MCP). Supabase par `0026` lag chuki hai (Part 3).
- [x] CIMS human-handoff gap: validator opt-in (sirf captcha/otp/authentication), 7 + 8 tests pass (sandbox). Rokna/resume TypeScript gate karta hai.
- [x] ZIP lagane ke baad Termux par `TEST_POSTGRES_URL=<throw-away db> python -m pytest -q tests/test_neia_*.py tests/test_migrations.py`, `ruff check .`, `mypy app`
      - 16 Dec 2026, Termux MCP, Python 3.13, naya throw-away PostgreSQL (roles `anon`, `service_role` banaye), zip ka code bina badlav:
        - pytest: **2 failed, 253 passed, 2 skipped**, 20 subtests passed. Skips: browser tests (Node 22.6+ aur Chrome).
          Fail: `test_neia_review_store.py::test_edit_voids_review_and_unknown_fields_are_refused` (path wala origin accept ho jata hai) aur `::test_second_reviewed_record_for_an_origin_conflicts` (conflict par `MissingGreenlet`).
        - `ruff check .`: 3 errors (E501 x2, F401 x1)
        - `mypy app`: 1 error (`app/api/v1/endpoints/neia.py:250` unused `type: ignore`), 194 files
      - Alag test copy mein `neia-fixes.patch` ke saath: 255 passed/skipped me se 253 passed, 2 skipped, 0 failed; ruff aur mypy clean. Us waqt patch laga nahi tha.
      - 16 Dec 2026, Termux MCP, fix ke baad (`callisto-echo.zip` + `callisto-neia-fixes-delta.zip`, naya throw-away PostgreSQL): pytest **253 passed, 2 skipped, 0 failed**, 20 subtests passed; `ruff check .` All checks passed; `mypy app` no issues (194 files). Skips browser tests hain.
- [x] Changes push karke GitHub CI green dekhna **[18 Dec 2026: GitHub CI and NEIA browser workflows green on commit 23e8a45]**

## Baad mein karna hai (ab Termux MCP se python/node tests chal rahe hain; baaki items [ ] hi rahenge)
15 Dec 2026 ko Termux MCP se jo ho sakta tha woh chal chuka (upar likha hai). Neeche ke kaam baad mein karne hain:
- CIMS `capability_handler`: review record ka data model/migration design doc mein approve karna, real store banana, production registration (aapka decision chahiye)
- AASF `aasf_handler`: design doc ke sawal 6-8 (grant, action catalog, run_id) ke jawab; `approval_signing_key` production mein set karna; asli web app se (HTTP + AAL2 login) approve karke ek poora test; `NEIABridge` ke through test
- `audit_sink`: design doc ka sawal 9 (`pending` -> `denied` mapping) tay karna, phir production registration
- `NEIABridge` app mein construct karna: upar ke teeno handlers register hone ke baad hi
- Production env mein dono dev flags set nahi hain: hosting/production env dashboard mein dekhna padega
- Prompt 5/5: upar ke gates aur yeh sab band hone ke baad hi
- [x] Normal Termux terminal mein chalana (Termux MCP se `Permission denied`, `node`/`python3` subprocess spawn nahi hota, isliye 22 tests is round mein nahi chal sake; code ki failure nahi): `tests/test_neia_bridge.py`, `test_neia_bridge_ports.py`, `test_neia_bridge_handoff.py`, `test_neia_wiring.py`, `test_neia_flags.py`, `test_neia_real_browser_aisl.py`. Command: `TEST_POSTGRES_URL=<throw-away db> python -m pytest -q tests/test_neia_*.py`
      - 16 Dec 2026, Termux MCP (ab python/node subprocess chal raha hai), Python 3.13, Callisto-echo `.venv`, copy `~/work-neia/ce`: `tests/test_neia_flags.py test_neia_wiring.py test_neia_bridge_ports.py test_neia_bridge_handoff.py test_neia_bridge.py test_neia_real_browser_aisl.py` = **41 passed, 2 skipped, 8 subtests passed**. Skips: `test_neia_bridge.py:110`, `test_neia_real_browser_aisl.py:70` (Node 22.6+ aur Chrome chahiye; Termux par Chromium crash, CI mein chalte hain).
      - Yeh run owner-decisions ke code changes se PEHLE ki copy par hua. Changes lagne ke baad dobara chalana hai (neeche).
- [x] `package-lock.json` commit + push karke GitHub CI par `npm ci` green dekhna
      - 16 Dec 2026, GitHub API (Termux MCP se, read-only): `origin/main` commit `018ce6b` ke `package-lock.json` mein `marked` hai.
      - Run 49694117666 `CI`: success (`backend`, `docker`, `frontend`, `shell-syntax` sab success). Run 49694117662 `NEIA browser tests`: success (`python-real-browser`, `chromium-suites`). Created 16 Dec 2026 01:35 UTC.
      - Yeh runs owner-decisions ke changes se pehle ke commit par hain. Changes push hone par CI dobara green dekhna hai (neeche).

## Prompt 4 tasks 3-6 (code maujood hai; 15 Dec 2026 dobara chalaya)
Purani "Pending code" list stale thi: code `neia/src/infra/*`, `neia/tests/*` mein pehle se hai (`docs/neia/PROMPT4_REPORT.md`).
Termux par non-browser tests: 145 passed, 0 failed, 0 skipped (`handoff`, `handoff.wiring`, `humanstep`, `blocking`, `redaction`, `evidence`, `security`, `bridge`).
Browser tests GitHub CI par green (`blocking`, `evidence`, `session-audit`, `enforcement`, `actions`, `context`, `browser`).
- [x] Task 3: human handoff (state machine, gate, auto-start, CIMS-driven start) - unit/wiring/humanstep tests pass
- [x] Task 4: CAPTCHA detection, download blocking (`blocking.browser.test.ts`, CI green); CSP/probe failure sirf fake CDP se test hua
- [x] Task 5: redaction (`redaction.test.ts`) aur session audit (`session-audit.browser.test.ts`, CI green)
- [x] Task 6: test evidence schema, Chromium runner aur fixtures (`evidence.browser.test.ts` matrix harness, CI green)
- [x] Real handoff end-to-end (block -> user acts -> complete -> resume) kisi local CAPTCHA/OTP-style page par
      CI green (15 Dec 2026): run 49469538161, commit c90114b, stock Google Chrome, `pipefail` ke saath. Isse pehle ke green runs bharosemand nahi the: `| tee` test failure chhupa deta tha.
      Naya test: `neia/tests/handoff.e2e.browser.test.ts` (fixture: `neia/tests/fixtures/otp-handoff.html`, CI job `chromium-suites` ke glob mein apne aap aata hai)
      - `blocks, hands off, lets the user enter the OTP, resumes on a fresh inspection`
      - `denies and never resumes when the user does not finish before the timeout`
      - `denies and never resumes when the handoff is cancelled`
      - `the typed code is in no audit event, notice, action result or capture`
      (Pehle sandbox Chromium par pre-check hua tha)
      - [x] Pre-check (15 Dec 2026): Claude sandbox Chromium (Playwright build 1243, stock Chrome nahi), Node 22: saare browser tests 45/45 pass, 0 skip.
- [x] Matrix ki baaki rows: hook-too-late, scale factor, stale screenshot, DOM/accessibility mismatch, partial inspection failure, OOPIF adversarial
      CI green (15 Dec 2026): run 49469538161, commit c90114b, stock Google Chrome, `pipefail` ke saath. Isse pehle ke green runs bharosemand nahi the: `| tee` test failure chhupa deta tha.
      Browser test: `neia/tests/matrix.remaining.browser.test.ts` (scenarios H1-H7 in `neia/tests/harness/run.ts`; H1 tampered hook, H7 page already loaded at attach, H2 scale/zoom, H3 stale screenshot, H4 DOM/AX mismatch, H5 partial inspection, H6 OOPIF provenance)
      Unit test (fake CDP, local pass): `neia/tests/gates.unit.test.ts`
      Fixtures: `hook-tampered.html`, `hook-too-late.html`, `scale-factor.html`, `stale-screenshot.html`, `dom-ax-mismatch.html`, `partial-inspection.html`, `partial-inspection-child.html`, `oopif-adversarial.html`, `oopif-adversarial-child.html`
      Product gates added: `dom_ax_mismatch`, `injection_failed` for tampered/after_load frames, `visualEvidence` freshness (`stale_reference`) in `neia/src/actions/engine.ts`
      - [x] Unit gates (15 Dec 2026, Termux, Node 24.17.0): `gates.unit.test.ts` 11/11 pass
      - [x] Pre-check (15 Dec 2026, sandbox Chromium): H1-H7 sab PASS.
- [x] Aisa real page jo probe ko fail kare
      CI green (15 Dec 2026): run 49469538161, commit c90114b, stock Google Chrome, `pipefail` ke saath. Isse pehle ke green runs bharosemand nahi the: `| tee` test failure chhupa deta tha.
      Test: `neia/tests/probe-failure.browser.test.ts` (fixtures `probe-broken.html`, `probe-spoofed.html`)
      - [x] Bug mila aur fix kiya (15 Dec 2026): jhooth bolne wala page OTP field probe se chhupa sakta tha. `challenge.ts.patch` apply kiya (probe ab isolated world mein bhi chalta hai).
      - [x] Pre-check (sandbox Chromium): fix se pehle spoofed-page test FAIL, fix ke baad dono pass.
- [ ] Prompt 5/5 shuru nahi karna jab tak upar ke gates aur Integration ke gates band na hon
- [x] Saare non-browser NEIA tests, fix ke saath (15 Dec 2026, Termux, Node 24.17.0): 197 passed, 0 failed, 0 skipped; `tsc --noEmit` clean

## Known limitations
- `visible_text` DOM text node hai; hidden text bhi shamil ho sakta hai.
- Selected (query) capture mein element context JSON poora `visible_text` label hota hai.
- `source_id` ke bina / provenance ke bina purane non-browser `NEIAPageSnapshot` producers abhi accept hote hain; NEIA bridge path strict hai.
- Screenshots AISL text scan se cover nahi hote (sirf taint lagta hai).
- Python handlers par alag timeout nahi; Node side timeout karke deny karta hai.
