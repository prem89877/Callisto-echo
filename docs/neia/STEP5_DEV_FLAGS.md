# NEIA Integration Step 5: dev flags production mein band

Code: `backend/app/neia/flags.py`, wiring: `backend/app/neia/wiring.py`, startup guard: `patches/lifespan.py.diff`
Tests: `backend/tests/test_neia_flags.py` (10, Node/DB ke bina), `backend/tests/test_neia_lifespan_flags.py` (8, pytest + FastAPI chahiye).
Koi migration nahi, Supabase par kuch nahi chala.

## Kya hota hai
| Flag | Production mein |
|---|---|
| `NEIA_REQUIRE_CAPABILITIES=0` | startup/bridge build **fail** |
| `NEIA_ALLOW_LEGACY_APPROVALS=1` | fail |
| `NEIA_NO_SANDBOX=1` | fail |
| `NEIA_ALLOW_PRIVATE_HOSTS=1` | fail |

- Dono jagah check hota hai: `os.environ` aur `NEIABridge(env=...)` (child ko `{**os.environ, **env}` milta hai). Kisi ek mein bhi unsafe value ho to reject. `env={"X": "0"}` se `os.environ` ka `1` chhupaya nahi ja sakta.
- Error mein sirf flag ka **naam** hota hai, value nahi (`NEIA_UNSAFE_DEV_FLAG: NEIA_NO_SANDBOX`).
- Child sirf exact `"0"`/`"1"` padhta hai, par guard `true/yes/on/false/no/off` aur spaces/uppercase bhi unsafe maanta hai (conservative).
- Production nahi hai (`APP_ENV=development/test`): flags allowed, sirf warning log.
- Do jagah lagta hai: (1) cloud app startup (`lifespan.py` diff, `settings.is_production`), (2) `construct_bridge(..., production=...)`. `production` ab **required** parameter hai, to caller bhool nahi sakta. Example: `settings.is_production` pass karo.

Example: production mein `NEIA_NO_SANDBOX=1` set ho to app start hote hi `NEIAUnsafeFlagsError("NEIA_UNSAFE_DEV_FLAG: NEIA_NO_SANDBOX")` se band ho jaata hai.

## Production "verified" nahi likha hai (mujhe asli environment dikhta nahi)
Aapko ye karna hai (phone se bhi ho sakta hai, dashboard se):
1. Backend hosting dashboard > Environment Variables: `NEIA_REQUIRE_CAPABILITIES`, `NEIA_ALLOW_LEGACY_APPROVALS`, `NEIA_NO_SANDBOX`, `NEIA_ALLOW_PRIVATE_HOSTS` **nahi hone chahiye** (ya `NEIA_REQUIRE_CAPABILITIES=1`, baaki `0`). `APP_ENV=production` set hona chahiye.
2. Wahi check local agent wali machine par (jahan bridge chalta hai): environment variables, shell profile, `.env`, `.env.production`, service/launcher config. Windows: `Get-ChildItem Env:NEIA_*`, Linux/Mac: `env | grep '^NEIA_'`.
3. CI/deploy secrets aur docker-compose/Dockerfile mein bhi in 4 naamon ka search.
4. Staging par negative test: `APP_ENV=production` ke saath `NEIA_NO_SANDBOX=1` set karke deploy karo, app **start nahi honi chahiye** (log mein `NEIA_UNSAFE_DEV_FLAG`). Phir flag hata do, app start honi chahiye.
5. Tabhi checklist `[x]` karo, date aur CI run link ke saath.

## Checklist mein sirf yeh item badlo (`docs/neia/NEIA_MANUAL_CHECKLIST.md`, "Integration" section)
Purani line:
```
- [ ] Production env mein dono dev flags set nahi hain
```
Nayi (abhi bhi `[ ]`):
```
- [ ] Production env mein dev flags set nahi hain (4 flags)
      - Code maujood: `backend/app/neia/flags.py`, `backend/app/core/lifespan.py` (startup guard), `backend/app/neia/wiring.py`; tests `backend/tests/test_neia_flags.py`, `backend/tests/test_neia_lifespan_flags.py`
      - 15 Dec 2026, Claude sandbox, Python 3.12: `test_neia_flags` 10 passed, `test_neia_wiring` 14 passed (stubbed `app.aisl`). `test_neia_lifespan_flags` **nahi chala** (FastAPI sandbox mein nahi).
      - **Abhi nahi chala**: ruff, mypy, poora pytest, CI, asli production environment ka check (upar ke steps).
```
