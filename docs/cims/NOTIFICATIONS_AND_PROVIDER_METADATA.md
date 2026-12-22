# CIMS notification adapters and provider metadata (Prompt 6/8)

## Ownership
| Concern | Owner |
|---|---|
| Notification lifecycle, user-to-token binding, channel, preferences, retry/fallback, UNCERTAIN reconciliation | SREM |
| Authorization and admin RBAC | AASF |
| Content security / DLP | AISL |
| Provider transport, credentials, quota, health, error mapping, usage, provider metadata | CIMS |

CIMS creates no notification table and stores no content or device token. The FCM payload
check is transport validation only, not DLP.

## Dispatch contract
`FcmNotificationGateway.dispatch(NotificationDispatch) -> NotificationDispatchResult`

| Outcome | Meaning |
|---|---|
| accepted | FCM took the message. `delivery_confirmed` is always False |
| rejected | Not accepted (bad input, quota, permission, unregistered token) |
| failed | Not sent |
| uncertain | May or may not have been sent (read timeout, 500, unknown reply). CIMS never retries it |

- Inline retry (default 2 attempts, max 3) only for "connection never made" and FCM
  `UNAVAILABLE`, and only if the wait is at most 5 s.
- Quota rejection returns `retry_after_seconds` (header, else 60 s) and blocks the route in
  the PostgreSQL limiter.
- `provider_error_code == "UNREGISTERED"`: SREM should drop that token.
- A 200 reply without a message name marks the route `unsafe`; revalidate before reuse.
- FCM has no idempotency key here: SREM must not blindly resend an uncertain dispatch.
- No delivery callbacks are assumed, so no CM9 webhook is registered.

## FCM setup (all manual; disabled until done)
1. Register provider `fcm`, operation `push.send` (side-effecting), API route; complete the
   legal review and every activation gate.
2. Configure the real quota with `DatabaseRateLimiter.configure(..., source=...)`.
3. Store the service-account JSON: `PlatformCredentialStore.put("fcm", env, Secret(json),
   auth_type="service_account", correlation_id=...)`. Its `project_id` must equal
   `CIMS_FCM_PROJECT_ID`.
4. Set `CIMS_FCM_ENABLED`, `CIMS_FCM_ENVIRONMENT`, `CIMS_FCM_PROJECT_ID` and build the
   gateway with `FcmConfig.from_env`.
5. Wire AASF (see below).

A price is not seeded, so usage cost is `unknown`.

## Not wired
- **AASF:** `push.send` has a side effect. The existing `AASFAuthorizationAdapter` allows
  read-only calls only, so it denies sends. Production needs an AASF-owned port that
  authorizes this side effect. CIMS does not bypass it.
- App startup does not construct these classes; there are no HTTP endpoints.
- APNs, email and Slack/PagerDuty adapters are not implemented and are not dependencies.

## Sandbox (CM13)
`SandboxMetadata` lives in `cims_providers.sandbox_metadata`. Known facts need `source_ref`.
`resolve_endpoint` never falls back between environments. FCM has no sandbox endpoint; use a
separate Firebase project. Test transports are mocks, never sandboxes.

## Browser permission (CM12)
Status values: `allowed`, `pending` (pending review), `restricted`, `prohibited` (not
allowed), `unknown`. Per provider and operation. `allowed` needs a Drive evidence reference
(`LegalEvidenceRefs`), review status `reviewed` and a review date.

**Behavior change:** a route column of `allowed` is no longer enough. `RoutingService` also
needs the record, and `IntegrationGateway` refuses Browser calls without a `browser_policy`
(`DatabaseBrowserPolicy`). Pass it to any Browser gateway, including the one given to
`CompatibleExecutor` and `AASFProviderExecutor`.

## Data residency (CM14)
`ResidencyMetadata` keeps processing and storage country separate; defaults are `unknown`.
Any known value needs `source_ref`. It is not a compliance claim.

## Admin writes
`ProviderMetadataStore` requires `AdminAccessPort` for actions `cims.provider.sandbox.set`,
`cims.provider.residency.set` and `cims.provider.browser_permission.set`, and appends to
`cims_provider_metadata_events`. The caller commits. No Supabase compliance data is entered.
