# CIMS foundation (Prompt 1/8)

Code: `backend/app/cims/foundation/`. Migration: `0033`.

## Flow
1. `ProviderRegistryRepository`: create provider, add operation, add route.
2. Onboarding: `discovered -> configured -> verifying`, then `activate_provider` (every gate must be true).
3. `RoutingService.decide_and_record`: loads routes, asks AASF, routes and stores the decision.
4. `IntegrationGateway.invoke`: asks AASF again, calls the adapter, returns a normalized outcome.

## Fail-closed defaults
- No AASF port: not authorized. No rate-limit callback: no automated route.
- Side-effecting operation with an earlier route: no switch without `reconciliation_confirmed=True`.
- Adapter error on a side effect: `uncertain`. `accepted` is not proof of success.

## Wired
- Rate limit: `DatabaseRateLimiter` (table `cims_rate_limits`). An admin must `set_limit`;
  without a row the route is not selected. The gateway consumes one call per invocation.
- AASF read-only check: `AASFAuthorizationAdapter` over `AASFExecutionGateway`.
- AASF side effects: `AASFExecutionGateway.execute(request, AASFProviderExecutor(...))`.

## Not wired yet (no implementation found to connect to)
- WORE reconciliation and the trusted `AuthorizationRequestSource` (run/step context).
- NEIA inspection transport.
- BREM Browser runtime: until it exists, `RoutingService` never selects a Browser route.
- Real provider adapters and credential readiness.
- App startup does not construct these classes; there are no HTTP endpoints.

## Known overlap (not changed)
`app/cims/tool_gateway.py` already has an in-memory `CIMSProviderRegistry` for AISL tool calls.
It is separate from this database registry and should be reconciled in a later task.

## Limits
- `subject_id` isolation is enforced by the repository query; RLS only locks out non-service roles.
- Route readiness flags are stored values until their owners are wired.
