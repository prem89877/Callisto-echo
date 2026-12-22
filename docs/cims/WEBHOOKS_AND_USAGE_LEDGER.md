# CIMS Webhook Gateway (CM9) and Usage & Cost Ledger (CM10)

## Webhooks

`POST /api/v1/webhooks/cims/{endpoint_id}`

| Response | Meaning |
|---|---|
| 200 `accepted` / `duplicate` | stored once; a redelivery is a no-op |
| 202 `quarantined` | authentic but stale, future, unlisted type or schema mismatch |
| 400 / 401 / 415 / 413 | rejected, nothing stored |
| 404 / 503 | unknown, disabled, unsupported verifier or missing secret |
| 409 | same event id with a different body |

Only Razorpay has a verifier (the repository's existing contract). Other providers are rejected
until an adapter is written from their official documentation. The existing
`/webhooks/razorpay` route is unchanged; point Razorpay at only one of the two.

Register an endpoint with `register_endpoint(...)` (no HTTP admin API exists yet). Secrets are
environment variables named `CIMS_WEBHOOK_SECRET_*`; the database stores only
`env:CIMS_WEBHOOK_SECRET_*`. `previous_secret_ref` supports rotation. The raw body is never
stored, only its SHA-256 and the redacted `data_fields` allowlist. `max_age_seconds` must be
longer than the provider's redelivery window, or leave it unset.

Delivery: call `dispatch_due(session_factory, {"wore": handler})` from a scheduler. It is
at-least-once, so handlers must be idempotent. Rows go `dead` after 5 attempts.
`out_of_order=True` marks an event older than one already received for the same entity.
`purge_receipts` needs at least 7 days of retention.

## Usage and cost

`record_usage` / `record_gateway_result` append one `usage_event` per stable `event_id`.
A cost is estimated only for an `accepted` call with one applicable sourced price
(`add_price`); otherwise it is `unknown`, never zero. `reconcile` adds invoice actuals
without changing the estimate. `monthly_summary` and `export_csv` are admin-gated and keep
currencies apart. `set_budget` produces one alert per threshold per month; with concurrent
writers run `evaluate_budgets` periodically too. User pricing is not stored here.
Ledger rows are retained indefinitely until a retention policy is decided.

## Not wired (fail closed)

- AASF `AdminAccessPort`: every admin function raises `AdminAccessDenied` without it.
- Dispatcher scheduler and module handlers: rows stay `pending`.
- Automatic usage recording from the gateway: callers must call `record_gateway_result`.
- Releasing quarantined events: not implemented.

## Deploy

1. `alembic upgrade head` (0036).
2. Set `CIMS_WEBHOOK_SECRET_*` for each endpoint.
