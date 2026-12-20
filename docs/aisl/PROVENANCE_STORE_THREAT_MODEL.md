# AISL shared provenance store: threat model (G5, D-147)

Store: PostgreSQL `public.aisl_provenance_records` (migration 0032), key `(owner, source_id)`, holds only
signed `ProvenanceMetadata` (jsonb) + `content_sha256`, never content. The store is never trusted: every
read re-verifies HMAC + owner + content hash. Miss or error = unverified, never verified.

| # | Threat | Attack | Mitigation | Residual |
|---|---|---|---|---|
| S1 | Forgery | Fake VERIFIED/own-owner row (SQLi, stolen DB cred) | HMAC verified on every read; key only in app secret | Signing key leak: rotate, secret manager |
| S2 | Cross-tenant shadow | Tenant B reuses A's source_id | PK (owner, source_id); owner-scoped get; verifier owner == tenant | none |
| T1 | Tampering | Edit hash/owner/trust in row | Signature covers record; app role SELECT only; trigger blocks UPDATE/DELETE/TRUNCATE | DB admin delete = DoS only |
| T2 | Replay | Valid record for other content | content_sha256 + owner + TTL | Same owner + same content replay is intended |
| R1 | Repudiation | Who registered | asserted_by/source_kind signed; content-free audit events | Audit sink down: put fails (503) |
| I1 | Disclosure | Content/PII leak | Hash + metadata only; RLS FORCE; no anon/authenticated access; driver errors re-raised content-free | source_uri may be sensitive: capped, not logged |
| D1 | Flood | Huge row count | Per-owner quota in the SQL function; size caps; TTL | Purge is manual/external (open item) |
| D2 | Store down | PG outage | Fail closed (verify False / 503) | Availability traded for no false VERIFIED |
| E1 | Elevation | Client sets trust/owner | Records built server-side only | n/a |
| E2 | Old key abuse | Records signed with a rotated-out key | Previous key kept for a limited window | Operational discipline |
| X1 | Stale record | Expired record accepted | `retention_until > now()` on read (DB clock) | Minimal clock skew |
| X2 | SECURITY DEFINER abuse | Escalation via function | Fixed search_path, REVOKE PUBLIC/anon/authenticated, EXECUTE service_role only, args validated | Standard pattern (0030) |

Write path: only `public.aisl_provenance_put(...)` (SECURITY DEFINER). It validates arguments, locks per owner,
drops that owner's expired rows, enforces the quota, then upserts. Same-key replace uses the
transaction-local marker `aisl.provenance_replace` (key must be unchanged); delete uses
`aisl.provenance_purge` and only for expired rows (rechecked per row). Both markers are reset to `off`.

## Key rotation rule
Move the old key to `AISL_PROVENANCE_SIGNING_KEY_PREVIOUS` and keep it at least `AISL_PROVENANCE_TTL_SECONDS`
(default 24h) after the switch, so live records still verify.

## Open items
- Purge scheduler is external: `SELECT public.aisl_provenance_purge_expired();`
- Extraction candidate provenance registration (D-146 open list) builds on this store.
