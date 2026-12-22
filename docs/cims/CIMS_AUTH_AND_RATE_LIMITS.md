# CIMS authentication and rate limits (Prompt 2/8)

## Setup
1. Apply `TASK.patch` from the repository root (`patch -p1 < TASK.patch`), then copy the new files.
2. Set `CIMS_CREDENTIAL_ENCRYPTION_KEY` (base64, 32 random bytes) and `..._KEY_ID` in the secret
   manager. No KMS exists in the repository; `EncryptionProvider` is the seam for one.
3. `alembic upgrade head` (revision 0034). It moves `cims_rate_limits` rows to the new tables
   and drops the old table. Downgrade recreates it empty (unconfigured means denied).

## Credentials
| Category | Table | Scope |
|---|---|---|
| Platform | `cims_platform_credentials` | provider, environment, auth type |
| User OAuth grant | `cims_user_oauth_grants` | user, provider, environment |
| Browser session reference | `cims_user_browser_sessions` | user, provider, environment |

- `CentralAuthManager` calls the AASF `AuthorizationPort` before every read and audits the result.
  Unwired port: denied. `AASFAuthorizationAdapter` allows read-only operations only; side
  effects go through `AASFExecutionGateway.execute`.
- Store mutations (`put`, `revoke`, `rekey`) do not authorize: the caller must do so via AASF.
- Isolation is enforced by the stores and by ciphertext context binding. RLS only closes the
  tables to `anon`/`authenticated`; `service_role` can read all ciphertext rows.
- Revoke erases ciphertext. It does not call a provider revocation endpoint.
- Key rotation: set the new key as active and the old as `_PREVIOUS`, run `rekey()` on all three
  stores, then remove `_PREVIOUS`.
- OAuth refresh is single-flight across instances (database lease). If a provider rotates the
  refresh token and the process dies before saving it, the user must re-authorize.

## Rate limits
- `configure(provider, operation or "*", windows={60: rpm, 86400: rpd}, max_concurrency=n,
  source=...)`. Use only documented or account-specific numbers. No limit configured: denied.
- `reserve` / `release` hold a concurrency lease (expires after 300 s by default; set it above
  the longest provider call). `penalize` records a 429. `wait_for_slot` is the queue hook,
  `call_with_retry` the bounded retry helper (3 attempts). `cleanup()` removes expired leases.
- `penalize` without `operation="*"` blocks only that operation.
- Token-endpoint refresh calls are bounded by single-flight and a cooldown, not by this limiter.
- Redis: future only. A replacement implements `RateLimitPort`.

## Not wired / manual steps
- No real provider, token URL, scope or limit is configured.
- The concrete AASF `AuthorizationRequestSource` (WORE context) is still required.
- Provider adapters must take `AuthMaterial` from a strategy; none exists yet.
- `cleanup()` needs a scheduler. Audit-event retention policy is undecided.
- `rekey()` and mutations have no admin interface (the shared Admin Website is deferred).
