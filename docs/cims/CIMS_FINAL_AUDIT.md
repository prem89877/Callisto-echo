# CIMS Prompt 8: final audit

Status words: **implemented** = code and tests present; **partially implemented** = a stated gap
remains; **blocked** = waits for another module or provider setup. Tests were **not executed**
(see the manifest) and nothing is real-world validated. Paths are under `backend/app/cims/`,
tests under `backend/tests/`.

## Traceability
| # | Item | Source | Tests (`test_cims_*`) | Status |
|---|---|---|---|---|
| 1 | Provider and operation routing registries | foundation/registry.py | foundation_routing | implemented; tests not executed |
| 2 | CM1 routing and manual fallback | foundation/routing.py, service.py, compat/fallback.py | foundation_routing, compat | implemented; tests not executed |
| 3 | CM2 credentials | auth/ | auth | implemented; tests not executed |
| 4 | CM6 rate limiter | foundation/rate_limit.py, throttle.py | rate_limit | implemented; tests not executed |
| 5 | Gateway and adapter contracts | foundation/gateway.py, aasf_bridge.py | foundation_wiring, final_audit | partially implemented: AASF port has no route type; tests not executed |
| 6 | Native Browser boundary | foundation/ports.py, contracts/adapters.py | contracts_security | blocked (wiring): NEIA, BREM; tests not executed |
| 7 | CM7 drift detection | compat/ | compat | implemented; tests not executed |
| 8 | CM8 error mapping | compat/errors.py | compat | implemented; tests not executed |
| 9 | CM9 webhooks | webhooks/ | webhooks | implemented; real verifiers per provider only where documented; tests not executed |
| 10 | CM10 usage ledger | usage/ | usage_ledger, final_audit | implemented; tests not executed |
| 11 | CM3 LLM gateway | llm/gateway.py | registries_gateways | blocked (wiring): no provider adapter, AISL port; tests not executed |
| 12 | CM4 registries | capabilities/, llm/registry.py | registries_gateways, final_audit | implemented; tests not executed |
| 13 | CM5 Google gateway | google/ | registries_gateways | blocked (wiring): no scopes or endpoints configured; tests not executed |
| 14 | FCM adapter | notifications/ | notifications_metadata | blocked (wiring): AASF side-effect port, FCM setup; tests not executed |
| 15 | CM11 admin interfaces | ops/admin.py | contracts_security | blocked (wiring): no data source or audit store; tests not executed |
| 16 | CM12 permission metadata | metadata/ | notifications_metadata, final_audit | implemented; tests not executed |
| 17 | CM13 sandbox metadata | metadata/ | notifications_metadata | implemented; tests not executed |
| 18 | CM14 residency metadata | metadata/ | notifications_metadata | implemented; tests not executed |
| 19 | Module contracts | contracts/, module_ports.py | contracts_security, contracts_failure_injection | blocked (wiring): not connected at startup; tests not executed |
| 20 | Security, migrations, observability, docs | security/, redaction.py, migrations 0025, 0033-0038 | all above | partially implemented: see Open items; tests not executed |

## Fixed in this package
1. A bad adapter reply after a side effect raised an error; it is now `UNCERTAIN`.
2. `AASFProviderExecutor` did not tie the approval to its provider. `request.target` must now
   equal `approved_target`, set by trusted wiring (default: the provider id). URL targets, which
   AASF grants use, keep working when bound this way.
3. `CapabilityRegistry.resolve` listed routes with unknown legal status, unhealthy routes and
   Browser routes without a reviewed CM12 record as usable.
4. Invoice lines in different currencies could be summed for an event with no estimate.
5. The OAuth token host was not checked after DNS resolution.
6. A non-numeric or non-finite `retry_after_seconds`, or non-dict `data`, could raise or be
   accepted after a side effect; it is now `UNCERTAIN`.
7. Two concurrent invoice lines could both pass the currency check; the event row is now locked.

## Open items (not changed)
- `AuthorizationPort` has no `route_type` or tenant argument. Adding it changes every caller and
  the AASF side, so it needs an AASF contract decision.
- DNS rebinding: httpx resolves again at connect time. Pin addresses or use an egress proxy.
- FCM uses fixed Google hosts, so it needs no DNS check. The Google gateway makes no HTTP call
  itself; each future Google adapter must check any configurable URL.
- For actions AASF does not treat as external (for example reversible ones), AASF marks the
  intent completed on any returned result, including `FAILED` or `UNCERTAIN`. AASF/WORE decision.
- A target mismatch is detected inside the executor, after AASF has claimed the intent and
  consumed the approval. It fails closed, but the user needs a fresh approval.
- AASF has no side-effect authorization path for FCM or Google: both stay denied.
- No startup wiring builds the gateways, guards or admin service. No scheduler calls
  `dispatch_due`, rate-limit `cleanup` or `purge_receipts`.
- Older modules overlap newer ones: `ai_gateway.py` / `llm/`, `usage_aggregation.py` / `usage/`,
  `webhook_events.py` / `webhooks/`, `tool_gateway.py` and `provider_status.py` / registries.
  Other modules import some of them, so they were not removed.

## Manual setup
1. Apply the patch and new files, then `cd backend && alembic upgrade head` (no new migration).
2. For each AASF target that is not the CIMS provider id, trusted wiring must pass it as
   `approved_target` to `AASFProviderExecutor`.
3. Per provider: register provider, operations and routes; record legal review and Drive
   evidence; set real rate limits with their source; add credentials; pass activation gates.
4. Set the `CIMS_*` variables listed in `backend/.env.example` through the secret manager.
5. Wire the AASF, WORE, NEIA, BREM and AISL ports at startup.
