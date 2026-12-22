# CIMS module contracts (v1.0)

Source of truth: `backend/app/cims/contracts/specs.py` (caller, receiver, purpose, request,
response, canonical errors, auth context, IDs, timeout, retry, owner, wiring).
Adapters: `contracts/adapters.py`. Admin reads: `ops/admin.py`.

| Contract | Direction | Timeout | Owner / retry |
|---|---|---|---|
| aasf.authorize, aasf.admin_access | CIMS → AASF | 5 s | AASF; fail closed |
| wore.outcome | CIMS → WORE | n/a | WORE retries and reconciles |
| neia.inspect | CIMS → NEIA | 15 s | NEIA; evidence IDs must match |
| brem.available | CIMS → BREM | 3 s | BREM runtime recovery |
| aisl.model_approved | CIMS → AISL | 5 s | AISL; fail closed |
| iare.generate | IARE → CIMS | 60 s | IARE chooses the model |
| drem.no_device_capabilities | DREM ↔ CIMS | 5 s | DREM owns device domain |
| tome.google, srem.google | TOME/SREM → CIMS | 30 s | no blind side-effect retry |
| srem.notify | SREM → CIMS | 30 s | SREM owns lifecycle |
| admin.read | Admin Website → CIMS | 10 s | AASF RBAC and audit required |

Timeouts in the table are contract values. Only the guarded adapters enforce them.
Errors use the shared CM8 `FailureClass`. Auth context: verified user, `tenant_id == user_id`.

## Not wired
No guarded adapter or admin service is connected at application startup. `AdminDataSource`
and `AdminAuditPort` have no database implementation yet.
