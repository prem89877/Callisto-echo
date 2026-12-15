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

## Part 2: backend suite aur code checks (DONE; sirf `package-lock.json` sync baaki)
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
- [ ] `package-lock.json` sync nahi hai: `npm ci` fail hota hai (`Missing: marked@18.0.10 from lock file`; `package.json` mein `marked` hai, lock mein nahi). Frontend checks `npm install --no-package-lock` se chalaye. CI mein `npm ci` chalane se pehle `npm install` karke lock file commit karo.
- [x] Real AISL ingress + orchestrator `neia_provenance` metadata accept karta hai (15 Dec 2026, real `AISLIngress` + `AISLContextBoundary`, fakes nahi)
  - `neia_provenance`, `neia_taint`, `neia_origins` request metadata par bina badle rahe; raw aur compact IR dono scan hue, context segment bana
  - Hidden injection text par QUARANTINE aaya, segment `None`
  - Orchestrator `request.metadata` ko read, store ya log nahi karta (sirf dict hone ki check hoti hai), aur result mein bhi nahi aata. Isliye NEIA taint se AISL ka decision abhi nahi badalta; detection sirf content par hai.

## Part 3: Supabase staging check (DONE)
NEIA ka apna koi migration ya test-user test is checklist mein nahi hai.
- [x] `alembic current` = `0024 (head)` (15 Dec 2026, read-only check, koi migration nahi chalayi)
- [x] Part 3 dobara verify (15 Dec 2026, Termux, read-only): local `alembic heads` = `0024 (head)`, Supabase staging `alembic current` = `0024 (head)`; koi migration nahi chalayi. Part 3 mein aur koi test nahi hai.

## Part 4: Chromium aur real Chrome tests (baaki)
Termux mein abhi Chromium nahi mila.
- [ ] Chromium suites: `node --experimental-strip-types --test neia/tests/*.browser.test.ts neia/tests/browser.test.ts`
- [ ] `test_python_drives_the_real_browser` (Chrome chahiye; handlers ke saath update hua hai, chala nahi)
- [ ] Same-origin iframe, cross-origin iframe (OOPIF) aur closed shadow ke text par sahi `frameId` + `origin`
- [ ] `<iframe sandbox>`, `data:` iframe → `origin: "null"` + `opaque-origin` taint
- [ ] `about:blank` / `srcdoc` iframe → parent ka inherited origin
- [ ] `Page.createIsolatedWorld` har frame par chalta hai (fail hua to sab opaque dikhega)
- [ ] Hidden prompt-injection text `raw_content` mein aata hai aur AISL use scan karta hai
- [ ] Capture latency: har frame par 2 extra CDP calls

## Integration (abhi baaki)
- [ ] Real CIMS `capability_handler` register karo (provider review records ke saath)
- [ ] Real AASF `aasf_handler` register karo (`request_approval`, `verify_receipt`)
- [ ] Real `audit_sink` register karo
- [ ] App mein `NEIABridge` ko handlers ke saath construct karo (abhi koi production caller nahi hai)
- [ ] Production env mein dono dev flags set nahi hain

## Pending code (is round mein shuru nahi kiya)
- [ ] Task 3: human handoff ka real implementation
- [ ] Task 4: CAPTCHA detection, download blocking, CSP reporting
- [ ] Task 5: redaction coverage (jsDialog, network evidence, bridge logs), audit, failure-class mapping
- [ ] Task 6: test evidence schema, Chromium runner, fixtures
- [ ] Prompt 5/5 shuru nahi karna jab tak upar ke gates band na hon

## Known limitations
- `visible_text` DOM text node hai; hidden text bhi shamil ho sakta hai.
- Selected (query) capture mein element context JSON poora `visible_text` label hota hai.
- `source_id` ke bina / provenance ke bina purane non-browser `NEIAPageSnapshot` producers abhi accept hote hain; NEIA bridge path strict hai.
- Screenshots AISL text scan se cover nahi hote (sirf taint lagta hai).
- Python handlers par alag timeout nahi; Node side timeout karke deny karta hai.
