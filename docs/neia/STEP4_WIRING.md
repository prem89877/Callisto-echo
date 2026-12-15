# NEIA Integration Step 4: `NEIABridge` wiring

Code: `backend/app/neia/wiring.py`, tests: `backend/tests/test_neia_wiring.py`.
Koi existing file badli nahi, koi migration nahi, Supabase par kuch nahi chala.

## Kya hai
| Cheez | Kaam |
|---|---|
| `NEIAHandlers` | `capability`, `aasf`, `audit` (+ optional `handoff`). Teeno ke bina bridge nahi banta (`HANDLER_MISSING`). |
| `construct_bridge(handlers)` | Production mein `NEIABridge(...)` ka **ek hi** call. `approve=` parameter hai hi nahi. |
| `neia_user_session(user_id, profile_id, handlers)` | Ek user, ek browser profile. Block ke baad `session.stop` (browser band), phir child process band. Block mein error aaye tab bhi. |
| `NEIASessionRegistry` | Ek user = ek live session (`SESSION_EXISTS`). `aclose()` sab band karta hai, ek fail ho to baaki bhi. |
| `build_db_handlers(...)` | Existing `ReviewedCapabilityHandler`, `NEIAApprovalHandler` + `DatabaseApprovalBackend`, `NEIAAuditSink` ko ek hi `user_id` se bandhta hai. Har session ke liye naya `neia-<uuid>` run id. |

Example:
```python
handlers = build_db_handlers(
    session_factory=session_factory,
    user_id=verified_user_id,          # token se aaya hua, request body se nahi
    review_store=review_store,
    signing_key=settings.approval_signing_key.get_secret_value(),
)
async with NEIASessionRegistry() as registry:
    bridge = await registry.open(
        user_id=verified_user_id, profile_id="main", handlers=handlers,
        production=settings.is_production,   # Step 5: production mein dev flags par fail
    )
    ...
# yahan sab browsers band ho chuke hain
```

## Per-user profile kaise alag rehta hai
`ProfileManager` profile directory `<NEIA_PROFILE_ROOT>/<userId>/<profileId>` banata hai (owner-only, lock ke saath). Wiring `user_id` ko canonical UUID aur `profile_id` ko `[A-Za-z0-9][A-Za-z0-9_-]{0,63}` hone par hi aage jaane deta hai, isliye `../` jaisa path ya doosre user ka id nahi chalta.

## Jo maine maan liya (design doc ke sawal abhi unanswered hain)
- Topology: local companion agent (design doc ka proposal). Cloud FastAPI lifespan mein bridge nahi chalta.
- `build_db_handlers` sirf us process ke liye hai jiske paas DB access ho. Local agent ke paas DB credential nahi hona chahiye, to wahan HTTPS-client handlers banane honge (`NEIAHandlers` mein daal do). **Cloud endpoints aur agent login abhi repo mein nahi hain** (sawal 5), Step 4 mein nahi banaye.
- `run_id` = naya `neia-<uuid>` per session (sawal 8 ka proposal).
- Dev flags ka check Step 5 mein jud gaya (`production=` parameter required hai): `docs/neia/STEP5_DEV_FLAGS.md`.
- App ke andar koi real caller (agent entry point) abhi nahi hai; sirf construction point bana hai.

## Checklist mein sirf yeh item badlo (`docs/neia/NEIA_MANUAL_CHECKLIST.md`, "Integration" section)
Purani line:
```
- [ ] App mein `NEIABridge` ko handlers ke saath construct karo (abhi koi production caller nahi hai)
```
Nayi (abhi bhi `[ ]`, kyunki ruff, mypy, poora pytest, CI aur real caller baaki hain):
```
- [ ] App mein `NEIABridge` ko handlers ke saath construct karo
      - Code maujood: `backend/app/neia/wiring.py` (`construct_bridge`, `neia_user_session`, `NEIASessionRegistry`, `build_db_handlers`), tests `backend/tests/test_neia_wiring.py`
      - 15 Dec 2026, Claude sandbox, Python 3.12 (`python -m unittest tests.test_neia_wiring`): 14 passed, 0 failed (Step 5 ke baad bhi). Sandbox mein sqlalchemy/pydantic nahi the, isliye `app.aisl` ek sandbox-only stub se badla gaya; real child process nahi, fake child script use hui.
      - **Abhi nahi chala**: `ruff check .`, `mypy app`, poora `pytest`, CI, real TypeScript child + Chrome ke saath, real `DatabaseApprovalBackend`.
      - Baaki: local agent ka entry point aur cloud endpoints (design doc sawal 1, 5), production mein `build_db_handlers` ya agent handlers ka asli use.
```
