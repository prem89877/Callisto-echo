# NEIA TypeScript ↔ Python bridge (neia.bridge/1)

Python (`backend/app/neia/bridge.py`) starts `neia/src/bridge/server.ts` and exchanges one JSON
object per line over stdin/stdout. No network port. **Local only:** Python, Node and Chrome run on
the same desktop machine. A cloud-hosted backend cannot reach the user's browser this way.

```python
async with NEIABridge(
    capability_handler=cims,   # async (origin, operation) -> camelCase decision | None
    aasf_handler=aasf,         # request_approval(request), verify_receipt(receipt, request)
    audit_sink=audit,          # async (event) -> None
) as neia:
    await neia.start_session(user_id, profile_id)
    tab = await neia.new_tab()
    request = build_request(request_id="r1", target_id=tab, kind="navigate", url=url)
    result = parse_result(await neia.execute(request), request_id="r1")
```

| Method | Params → result |
|---|---|
| `session.start` / `session.stop` | userId, profileId, headless → protocol |
| `tab.new` | → targetId |
| `context.capture` | targetId, query? → wire, ambiguous |
| `action.execute` | request → ActionResult |
| `capability.request` (server → Python) | origin, operation → CIMS decision or null |
| `aasf.request` (server → Python) | request → AASF receipt (may be `pending`) |
| `aasf.verify` (server → Python) | receipt, request → `{valid}` |
| `audit.event` (server → Python, no reply) | event |
| `approval.request` (server → Python) | legacy dev path: summary → decision |

- No handler, a handler exception, a timeout (CIMS 10 s, approval 300 s, verify 10 s), an
  unknown or malformed reply, or session stop all deny. Verification comes only from AASF.
- Dev only: `NEIA_REQUIRE_CAPABILITIES=0` drops the CIMS gate; `NEIA_ALLOW_LEGACY_APPROVALS=1`
  replaces AASF with `approve(summary) -> bool`. Both are off by default.
- `NEIABridgeError.outcome_unknown`: the action may have run; never retry it blindly.
- Policy comes from the spawn environment only: `NEIA_CHROME_PATH`, `NEIA_PROFILE_ROOT`,
  `NEIA_ALLOW_PRIVATE_HOSTS=1` (tests/intranet), `NEIA_NO_SANDBOX=1` (CI containers only).
- Requires Node 22.6+. The backend Docker image has no Node, so the bridge does not run there.

## Human handoff

| Direction | Method | Params |
|---|---|---|
| Python to NEIA | `handoff.begin` | `step` (`captcha`, `otp`, `authentication`), `requestId` of a challenge-blocked action |
| Python to NEIA | `handoff.complete` | none |
| NEIA to Python (notification) | `handoff.notice` | `notice`: type, correlationId, step, state, and at begin the page origin, path and title |

When an action ends in `human_step_required` with a step NEIA can verify (CAPTCHA/anti-bot,
OTP, login), the bridge starts the handoff itself (`NEIA_AUTO_HANDOFF=0` disables this), so Python
normally only calls `handoff.complete` after the user is done. The step also comes from CIMS: a
decision whose `humanSteps` are only `captcha`, `otp` or `authentication` stops the request the same
way, and is accepted for that origin once a later handoff verified every listed step. Other steps
stay a manual-route block.

No message carries an OTP, password or other user value. An action blocked with
`human_step_required` may be submitted again with the same id after the handoff; CIMS and AASF
are asked again. A failed or timed-out handoff leaves the gate closed until a later handoff
succeeds or the session restarts.

## Enforcement added in the engine

- CAPTCHA, anti-bot and OTP pages block element and key actions. A failed probe also blocks.
- Downloads are denied per session; the action reports `download_blocked`.
- A cross-origin frame needs its own CIMS decision, as well as the tab's origin.
- A click or key that leads to an unauthorized origin blanks the tab or closes the new tab.
  The network request has already been made by then.
- Page CSP does not block the CDP probe or hook registration (checked with a strict-CSP page),
  so no separate injection status exists for CSP.
  A probe that is blocked or fails anyway (CSP-style error) is never read as "no challenge": the
  request stops and the tab's frame is recorded as `inspection: failed`, so its
  `InspectionCapability` is `unavailable`.
