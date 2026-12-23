# CALLISTO ECHO - 02 - Round full suite (har 2-3 components ke baad + final release se pehle)

**Generated:** 2026-12-18 | **Baseline:** project zip + delta-7 (full pytest 2304 passed) | **Progress:** 20/29 ticked

**Kab:** har 2-3 components ke baad, har zip/delta se pehle, aur sab 12 ke baad final. Poora suite ~16 min, isliye background mein.
**Maqsad:** components ke beech ke bug (jaise config change se doosre tests ka tootna).

```bash
cd ~/Callisto-echo-latest2/backend
export APP_ENV=test TEST_POSTGRES_URL=postgresql+asyncpg://u0_a615@127.0.0.1:5450/ce20 UMCS_TEST_DATABASE_URL=postgresql+asyncpg://u0_a615@127.0.0.1:5450/ce20
ruff check . && PYTHONPATH=$HOME/Callisto-echo-p14/backend/.venv/lib/python3.13/site-packages python -m mypy app --cache-dir=$HOME/t/mypycache && python -m compileall -q app tests
nohup python -m pytest -q -p no:cacheprovider > ~/t/full_<round>.log 2>&1 &
sleep 100; tail -c 200 ~/t/full_<round>.log          # poll; pkill -f mat use karo
cd .. && npm test && npm run lint && npm run test:neia
cd backend && python -m app.aisl.redteam.live_probes evidence.json
```

**Last full pytest:** 2327 passed, 7 skipped, 0 xfailed, 0 failed (`~/t/full_r25.log`, cryptography 50.0.2 + pip 26.3.1 venv). Count kam hona = regression: pehle batao.
**Termux notes:** `run_command` max 120 s; mypy 1.20.x use karo; skipped/xfail ko pass mat likho.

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

- [x] **R-001** `backend` mein: `pytest -q` (516 passed) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:78)_
- [x] **R-002** `backend` mein: `ruff check .` aur `mypy app` (Evidence notes 11, 12) _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:79)_

### A. Before running validation [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **R-003** Install `backend/requirements-dev.txt` including `aiosqlite`, `asyncpg`, `pytest`, `ruff`, and `mypy` (done in Termux; mypy pinned to 1.20.2 locally because 2.x crashes on Termux). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:224)_

### L. Final automated validation commands [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [x] **R-004** Focused Prompt 9/security regression set: 54 passed. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:392)_
- [x] **R-005** Full backend suite after Ruff auto-fix: 516 passed, 1 warning (Termux, 8 December 2026). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:395)_
- [x] **R-006** Python compileall: passed. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:399)_
- [x] **R-007** `mypy app`: no issues in 86 source files (mypy 1.20.2; see Evidence note 12). _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:401)_

### AISL Prompt 12 — pending [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **R-008** Then run `pytest` (full suite) and `python -m app.aisl.redteam.live_probes evidence.json` from `backend/`. **Progress (Evidence note 18):** full pytest 2241 passed, 0 failed; live_probes 16 PASS, 0 FAIL, 26 NOT_RUN (adapters missing), so stays unticked. **Round 3 update:** full pytest 2304 passed, 7 skipped, 1 xfailed, 0 failed (`~/t/full_r20b.log`); live_probes unchanged (26 NOT_RUN), so stays unticked. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:512)_

### AISL Prompt 13 — pending [CALLISTO_ECHO_Manual_Steps_Checklist.md]

- [ ] **R-009** Connect CIMS change feeds and a dependency advisory feed. _(src: CALLISTO_ECHO_Manual_Steps_Checklist.md:519)_

### 2. Automated repository checks [ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md]

- [ ] **R-010** Frontend lint passes. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:61)_
- [ ] **R-011** Mypy passes; do not waive errors without a tracked exception. _(src: docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md:65)_

### A. Before running validation [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **R-012** Install `backend/requirements-dev.txt` including `aiosqlite`, `asyncpg`, `pytest`, `ruff`, and `mypy` (done in Termux; mypy pinned to 1.20.2 locally because 2.x crashes on Termux). _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:26)_

### L. Final automated validation commands [PROMPT_9_MANUAL_CHECKLIST.md]

- [x] **R-013** Focused Prompt 9/security regression set: 53 passed. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:198)_
- [x] **R-014** Python compileall: passed. _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:199)_
- [ ] **R-015** `mypy app`: pending. mypy 1.20.2 shows 63 type errors in 13 files (typing-only, no functional errors confirmed; mypy 2.x crashes on Termux). _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:203)_
- [ ] **R-016** Frontend tests/typecheck/lint/build: not run (`node_modules` absent). _(src: docs/PROMPT_9_MANUAL_CHECKLIST.md:208)_

### Round 3 evidence (is chat mein hua / baaki) [new]

- [x] **R-017** F: frontend `npm test` 76 pass 0 skipped; `npm run lint` rc 0 (0 errors, 6 warnings); `npm run test:neia` 208 pass 0 skipped. cmd: `npm test && npm run lint && npm run test:neia`; covers: `frontend/`; ev: Round 3 _(src: this chat 2026-12-18)_
- [x] **R-018** H: `ruff format` run on the 78 old unformatted files (user approved). cmd: `ruff format .`; covers: `backend/`; ev: 2026-12-18 78 files _(src: this chat 2026-12-18)_
- [x] **R-019** FINAL: ruff check . pass; mypy app 263 files no issues; full pytest 2304 passed, 7 skipped, 1 xfailed, 0 failed. cmd: `see header commands`; covers: `backend/`; ev: 2026-12-18 ~/t/full_r20b.log _(src: this chat 2026-12-18)_
- [x] **R-020** Earlier rounds: RLS sweep, standing approval, permit scan, service_role grants, ledger cancel, injection corpus, payment/webhook contract, append-only audit, admin default access, SECRET isolation, notifications/approvals/consent, multi-agent matrix, AISL PG drills, fixes 1-6 (all inside full pytest; do not re-run separately). cmd: `full pytest`; covers: `see 02 header`; ev: full pytest 2304 passed _(src: this chat 2026-12-18)_
- [ ] **R-021** live_probes: s1_s10 37 PASS, 0 FAIL, 5 NOT_RUN; attack 15 PASS, 0 NOT_RUN (G8/D-150a+b+c, 2026-12-21; runner `python -m app.redteam_probes`); 5 deferred (S2-003 real LLM, S3-003 classifier model+licence, S5-003 git-policy audit drill, S6-006 URL reputation + PG alerts, S8-004 real vault rotation). NOT_RUN pass nahi hai. cmd: `python -m app.redteam_probes evidence.json`; covers: `backend/app/aisl/redteam/`, `backend/app/redteam_probes/`; ev: partial _(src: this chat 2026-12-18)_
- [x] **R-022** Dependency audit: `npm audit --omit=dev`, `pip-audit` (install se pehle poochho). Sirf report. cmd: `npm audit --omit=dev; pip-audit`; covers: `frontend/, backend/requirements`;  ev: 2026-12-19 RAN: npm audit root 0 vulnerabilities; neia/ 0 (new lockfile, 0 deps); pip-audit (Termux env) 9 findings: cryptography 46.0.7 (fix 48.0.1-50.0.0, 7 advisories), pip 26.1.2 (fix 26.2). NO upgrade done; decision needed. _(src: this chat 2026-12-18)_ UPDATE 2026-12-19: cryptography>=50.0.2,<51 (branch deps/cryptography-50-pip-26), Termux source-built 50.0.2 (OpenSSL 3.6.3); pip-audit: 4 cryptography advisories gone; pip PYSEC-2026-3721 fixed in venv `~/t/venv_pip26` (pip 26.3.1) -> `No known vulnerabilities found` (`~/t/pip_audit_r26_pip26.log`); Termux system pip still 26.1.2 (termux blocks pip self-upgrade; pkg has only 26.1.2). pip>=26.2,<27 pinned in ci.yml, neia-browser.yml, backend/Dockerfile. Full pytest 2327/7/0 (`~/t/full_r25.log`). GitHub CI #33 + NEIA #23 green on 4d153ae (user screenshot). Termux system pip stays 26.1.2 (accepted: termux guard; venv pip 26.3.1 clean). Production deploy NOT approved. RE-VERIFY 2026-12-21 (main 7d69944, report `~/t/deps_reverify.md`): pins consistent (requirements.txt cryptography>=50.0.2,<51; pip>=26.2,<27 in Dockerfile/ci.yml/neia-browser.yml). pip-audit venv `~/t/venv_pip26` (pip 26.3.1, cryptography 50.0.2): No known vulnerabilities found (`~/t/deps_pipaudit_venv.log`); Termux system env (pip 26.1.2) alag: only pip PYSEC-2026-3721 (fix 26.2), cryptography clean (`~/t/deps_pipaudit_sys.log`). npm audit --omit=dev: root 0, neia 0. pip check: both envs clean. Latest PyPI: cryptography 51.0.1 (2026-12-04), pip 26.3.1 (2026-12-10); no new cryptography/pip advisory after 19 Dec (OSV + pyca; 50.0.2 and 51.0.1 = 0 vulns). Decision: no upgrade, 51.0.1 deferred (non-security major, Termux source build). No dependency/code change. CI main green per ce_progress (not independently re-queried).
- [x] **R-023** CI frontend `npm run test:neia` fix: main run 50441656044 (commit 1b6eeca) failed at `neia/tests/actions.browser.test.ts:46` "action engine (browser)", LAUNCH_FAILED `Browser.getVersion timed out`. Changes (branch fix/neia-ci-flaky, commits c9f7c22 + 6badee2): `neia/src/infra/launcher.ts` `cdpTimeoutMs()` (env NEIA_CDP_TIMEOUT_MS, 1s-300s, default 15s unchanged), new `neia/tests/launcher.timeout.test.ts`, `.github/workflows/ci.yml` (sysctl apparmor, Chrome version, Warm up Chrome, NEIA_CDP_TIMEOUT_MS=60000 only for NEIA step, `| tee neia.log` + upload-artifact on failure). First CI run on c9f7c22 failed because the new test read the CI env as default (60000 !== 15000); fixed in 6badee2 (function takes explicit input). Root cause = ASSUMPTION (cold start / runner), not proven; original failure was flaky. cmd: `ruff check . ; mypy app ; npm run lint ; npm test ; npm run test:neia ; full pytest`; covers: `neia/src/infra/launcher.ts, neia/tests/launcher.timeout.test.ts, .github/workflows/ci.yml`; ev: 2026-12-19 ruff ok; mypy 263 files ok; lint 0 errors/6 warnings (not in touched files); npm test ok; test:neia 210 pass 0 fail (9 browser suites skipped locally: no Chrome on Termux); full pytest 2327 passed, 7 skipped, 0 failed (`~/t/full_r26.log`). DONE: GITHUB: 2026-12-19 main 6badee2 CI run 50449105773 success + NEIA browser tests run 50449105824 success (API job/step conclusions; raw logs not viewed). Production deploy NOT approved _(src: this chat 2026-12-19)_
- [ ] **R-024** package-lock.json: git mein TRACKED hai (1b6eeca), `.gitignore` mein nahi; `ci.yml` abhi bhi `npm install` + stale comment ("npm ci cannot be used"). Recommendation: `npm ci` + comment hatao (pehle lock sync check). cmd: `npm ci --dry-run`; covers: `.github/workflows/ci.yml, package-lock.json`; ev: open, recommendation only (no change) _(src: this chat 2026-12-19)_

## CIMS test run (22 December 2026)

Env: Termux `~/cims-test-run` (project zip), local throw-away PostgreSQL port 55432, test run mein Supabase use nahi hua.

- [x] **CIMS-03** Full backend pytest: 2754 passed, 5 skipped, 0 failed (skips: 3 round-trip, alag se CIMS-08 mein pass; 2 NEIA browser, CIMS-07). ev: 2026-12-23 `full.log` (pehla run: 2752 passed, 1 failed).
- [x] **CIMS-04** `test_aisl_redis_config_local.py::test_auth_required_aof_on_and_nonce_survives_restart`: ev: 2026-12-23 load ke saath 30/30 pass (`verify.log`), `test_aisl_redis_*.py` 5 passed (`redis.log`), full suite 0 failed (`full.log`). Sirf test harness fix (free port, pid/dir verify). Mumkin wajah: fixed port 6391 par doosra Redis (experiment mein `DID NOT RAISE` reproduce hua); original fail ki root cause SAABIT NAHI.
- [x] **CIMS-05** `ruff check .` pass. ev: 2026-12-23 `ruff.log`
- [x] **CIMS-06** `mypy app`: no issues in 339 source files. ev: 2026-12-23 `mypy.log`
- [x] **CIMS-07** 2 NEIA browser tests (`test_neia_bridge.py`, `test_neia_real_browser_aisl.py`): local par NOT RUN (Chrome aur node_modules nahi mile), CI mein pass. ev: 2026-12-23 GitHub Actions `NEIA browser tests` run 51247692193 (commit `599eeaf`): `python-real-browser` (SKIPPED hone par job fail hoti hai) aur `chromium-suites` success; `CI` run 51247692187 success.
