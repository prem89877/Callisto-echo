# CIMS compatibility, error mapping and fallback (Prompt 3/8)

## Flow
`CompatibleExecutor.execute`: route state → request schema → (Browser) NEIA evidence →
`IntegrationGateway` → response schema. Calls made straight to `IntegrationGateway` skip these
checks, so callers must use the executor.

## States (per provider + operation + route)
| State | Read | Side effect |
|---|---|---|
| healthy | yes | yes |
| degraded (extra field / layout signature changed) | yes | no |
| unsafe, revalidation_required, unknown | no | no |

Observations only make a state worse. Only `revalidate` (AASF authorized, fresh healthy evidence)
restores a route. A new route is `unknown` until revalidated, including routes that already have
`compatible=true` from earlier setup.

## Contracts
Models subclass `ContractModel` (strict, extra fields reported). An adapter sends the API version
as `data["_meta"]["api_version"]`. NEIA evidence shape expected:
`{"origin", "selectors": {css: match_count}, "fields": {name: bool}, "anomalies": [], "layout_signature"}`.

## CM8
Uses the shared `app.shared_types.failures.FailureClass`. No new taxonomy. Unmapped provider errors
become `permanent` with `mapping_resolved=False`. A failed side effect that may have been applied
becomes `outcome_uncertain`.

## Fallback
`FallbackController` only returns a decision. Side effects need an idempotency key, a
reconciliation answer of `not_applied` and `idempotency_supported: true` on the target operation
(`metadata_json`). `applied` → do not repeat; anything else → manual reconciliation.

## Not wired (needs owners)
No real provider contracts, adapters or error codes are registered. NEIA evidence mapping,
WORE pause/reconcile (`applied` / `not_applied` strings are CIMS's proposal), BREM and AISL
signals are typed ports only. Without them, Browser calls and side-effect fallback fail closed.
The caller owns the DB transaction and must commit, also after a failed result, or the unsafe
state is lost.
