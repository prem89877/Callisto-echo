# CALLISTO ECHO — Har Architecture ke baad Quick Check (2–3 minute)

Termux (Android) ke liye. **Har architecture implement hone ke baad, agle par jaane se pehle** ye karein.
Poora manual testing sab 12 architecture ke baad ek saath hoga: `CALLISTO_ECHO_Manual_Steps_Checklist.md` Section N.

**Rule:** koi step fail ho to wahin ruko aur fix karo. Agle architecture par mat jao.

## Steps

### 1. Venv aur folder (venv `backend/` ke andar hai)

```bash
cd ~/Callisto-echo/backend && source .venv/bin/activate
```

Expected: prompt ke aage `(.venv)`.

### 2. Automated checks (~1–2 min)

```bash
python -m pytest -q
ruff check .
mypy app
python -m compileall -q app tests
```

Expected:
- pytest: `N passed` (0 failed). Pehle 516 passed tha; naye tests se number badhega.
- ruff: `All checks passed!`
- mypy: `Success: no issues found`. Termux par mypy 1.20.2 use karein (2.x crash karta hai).
- compileall: koi output nahi.

### 3. Backend start

```bash
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Expected: `Application startup complete.` Ye terminal chalne do.

### 4. Smoke check (naye Termux session mein)

```bash
curl -s http://127.0.0.1:8000/api/v1/health; echo; curl -s http://127.0.0.1:8000/api/v1/health/ready; echo
```

Expected: dono 200 (ready mein database ok). Phir is architecture ke 1–2 main endpoints ek real token se call karein (neeche table dekhein).

### 5. Frontend (sirf agar architecture ne frontend chhua ho), project root mein

```bash
npx tsc --noEmit
```

Expected: koi error nahi. (`next build` Termux par `npx next build --webpack` se; `npm test` aur `npm run lint` CI mein.)

### 6. Commit

```bash
git add -A && git commit -m "checkpoint: <architecture> done"
```

## Tracker (12 architecture)

| # | Architecture | pytest | ruff | mypy | smoke | Note |
|---|---|---|---|---|---|---|
| 1 | NEIA | [ ] | [ ] | [ ] | [ ] | |
| 2 | IARE | [ ] | [ ] | [ ] | [ ] | |
| 3 | UMCS | [ ] | [ ] | [ ] | [ ] | |
| 4 | AASF | [x] | [x] | [x] | [x] | A6 `/sensitive-verification/request` 202 pending (email sender, notification service); 403 fix done |
| 5 | CIMS | [x] | [x] | [x] | [ ] | 22 Dec 2026: CIMS tests 247 passed, 4 skipped; ruff, mypy pass; smoke NOT RUN |
| 6 | TOME | [ ] | [ ] | [ ] | [ ] | |
| 7 | AISL | [ ] | [ ] | [ ] | [ ] | Prompt 1 sirf foundation (`backend/app/aisl/`); poora AISL baaki — `docs/PROMPT_1_AISL_FOUNDATION_REPORT.md` |
| 8 | SREM | [ ] | [ ] | [ ] | [ ] | |
| 9 | BREM | [ ] | [ ] | [ ] | [ ] | |
| 10 | DREM | [ ] | [ ] | [ ] | [ ] | |
| 11 | SRE | [ ] | [ ] | [ ] | [ ] | |
| 12 | WORE | [ ] | [ ] | [ ] | [ ] | |

## Prompt 1 (AISL foundation) ke baad

Prompt 1 sirf AISL ki foundation hai (types, orchestrator, config, tests). Isse AISL ya 12 mein se koi architecture "done" mark nahi hota — AISL ki row `[ ]` hi rahegi jab tak detectors, integrations aur tests poore na ho. AASF hi sole PDP rehta hai; AISL sirf security signal deta hai. Detail: `docs/PROMPT_1_AISL_FOUNDATION_REPORT.md`. Poore ecosystem ke smoke checks: `docs/ALL_ARCHITECTURES_SMOKE_TEST_CHECKLIST.md`.

## Har architecture ka smoke endpoint (implement hone par bharein)

| Architecture | 1–2 endpoints / checks | Expected |
|---|---|---|
| AASF | `GET /api/v1/health`; approval request with AAL2 token | 200; 201 PENDING |
| AISL | Abhi koi public endpoint nahi (internal foundation); `pytest tests/test_aisl_foundation.py` | `20 passed` |
| (baaki) | implement hone par yahan jodein | |

## Sab 12 ke baad hi

Email OTP (202), five E2E flows, cross-architecture flows, staging smoke aur isolation dobara, CI green: `CALLISTO_ECHO_Manual_Steps_Checklist.md` Section N.
