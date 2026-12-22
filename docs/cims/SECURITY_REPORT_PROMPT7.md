# CIMS Prompt 7 security report

## Implemented
- SSRF: `security/egress.py`; static check applied to sandbox/production metadata URLs and
  OAuth `token_url`.
- Fail-closed guards for AASF, AISL, BREM and NEIA ports.
- Admin reads: AASF permission, audit before data, redaction, bounded pages.
- Redaction now covers `access_token=`, `refresh_token=`, `client_secret=`, `api_key=`.

## Test status
| Item | Status |
|---|---|
| `test_cims_contracts_security.py` (35 cases) | passed with a stand-in runner that stubs package inits; NOT under pytest |
| `test_cims_contracts_failure_injection.py` | implemented, not executed |
| Existing CIMS tests after patch, ruff, mypy | not executed |
| Live provider validation | not done |

## Gaps and conflicts
1. `AuthorizationPort` has no `route_type` or tenant argument, but the prompt asks for AASF to
   decide on provider+operation+user/tenant+route. Changing it affects all callers: not changed.
2. `check_resolved_url` (DNS check) is not wired into HTTP clients. DNS rebinding stays open
   until clients pin the checked address or use an egress proxy.
3. Earlier CIMS areas (limiter, webhooks, usage, Google, LLM, FCM) rely on their existing
   tests; no new failure cases were added for them here.
4. Data retention and environment separation: no new code in this change.
