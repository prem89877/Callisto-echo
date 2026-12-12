# UMCS — Prompt 8: Context Assembly & Token-Budget Management

## Overview

Prompt 8 adds the **context assembly pipeline** on top of the existing
memory/context retrieval layer. The pipeline produces a structured,
token-budgeted bundle for the LLM while preserving:

- the current user command (never truncated),
- system/application instructions (trusted, never truncated),
- TOME task dependencies (passed in opaquely, never truncated),
- WORE execution state (passed in opaquely, never truncated),
- long-term memories (relevance-scoped, deduped by `content_sha256`),
- short-term conversation context (conversation-scoped),
- temporary instructions,
- security/authorization decisions.

Internal memory records are **never** surfaced as ordinary chat messages.
Sensitive/vault fields are stripped before the bundle is returned.

## Pipeline

```
User Command
  → Context Manager (POST /umcs/context/assemble)
  → Intent/Task Identification (caller-supplied TOME/WORE data)
  → Relevant Memory Retrieval (lifecycle.assemble_context)
  → Recent History Retrieval (conversation-scoped)
  → Context Filtering (sensitivity, vault, dedup)
  → Source/Trust Assessment (AISL-derived fields preserved)
  → Token Budget Management (model-specific, safety margin)
  → Context Assembly (priority-ordered, overflow-reported)
  → CIMS Model Interface (caller-owned)
  → LLM Processing (caller-owned)
```

## Priority tiers

| Tier | Section | Behavior on overflow |
|------|---------|----------------------|
| 10 | System instructions | **Never** silently dropped |
| 20 | User command | **Never** silently dropped |
| 30 | Task dependencies | **Never** silently dropped |
| 40 | Execution state | **Never** silently dropped |
| 50 | Security decisions | Dropped, section flagged |
| 60 | Temporary instructions | Dropped, section flagged |
| 70 | Long-term memories | Dropped, section flagged |
| 80 | Short-term context | Dropped, section flagged |

When any critical tier does not fit the safe budget, the response sets
`overflow=true` and lists the affected sections in `truncated_sections`.
The caller is expected to escalate, split the request, or refuse — UMCS
never silently truncates critical content.

## Model configuration

Model metadata lives in `app/umcs/model_context_config.py`. Historical
Gemini values (3.8 Flash / 3.6 Flash / 3 Flash / 2.5 Flash with RPM 5,
TPM 250 000, RPD 20) are recorded **UNVERIFIED** from the original
planning document. Operators MUST validate them against current official
documentation before relying on them in production.

CIMS owns provider integration and routing. UMCS only consumes model
metadata through the registry and never implements a competing provider
registry.

## Endpoints

- `POST /api/v1/umcs/context/assemble` — full pipeline (this prompt).
- `GET  /api/v1/umcs/contexts/{conversation_ref}` — legacy lifecycle-only
  assembly (unchanged, still available).

# UMCS — Prompt 1–6 Architecture & Contracts

UMCS is implemented inside the existing FastAPI/SQLAlchemy backend. It reuses the canonical
`memory_records` ownership anchor and does not create another task, provider, or authorization
store.

## Implemented boundaries

- UMCS owns memory/context persistence, UUIDv7 `memory_id` identity, immutable version history,
  embedding metadata/lifecycle, active embedding space state, migration orchestration, conflict
  state, retention expiry, archive/restore/delete lifecycle, and context assembly.
- UUIDv7 `memory_id` is identity, never authorization: verified ownership (`user_id` + `tenant_id`)
  is enforced on every read and write.
- AISL remains the owner of prompt-injection/poisoning screening, trust assessment, and
  sensitivity classification (`PUBLIC`, `INTERNAL`, `CONFIDENTIAL`, `SECRET`). UMCS never
  performs trust assessment or sets `VERIFIED` on its own; it stores AISL results bound to
  `assessed_version` and invalidates stale `trust_status` / `taint` / `is_instruction_like`
  whenever content changes without lowering `sensitivity`.
- AASF remains the sole authorization/approval decision point.
- CIMS exclusively owns provider integrations, credentials, routing, model availability, and
  gateway policy via `CIMSEmbeddingPort` (`app/umcs/embedding_engine.py`, documented in
  `PROMPT5_CIMS_EMBEDDING_CONTRACT.md`).
- TOME/WORE task state (`task_ref`/`run_ref` stored only as opaque references), SREM scheduling,
  PostgreSQL RLS, pgvector, and ANN remain external owners.
  `run_retention_sweep` and `purge_stale_embeddings` are bounded callable operations; scheduling
  them is intentionally left to SREM/operations.
- Sensitive Vault stores only pointer/metadata rows (`CONFIDENTIAL` / `SECRET`) in UMCS.
  Plaintext vault bytes and KMS keys are not stored in this database module; a deployment must
  inject the concrete managed-KMS adapter before enabling vault operations.

## API surface

- `GET /api/v1/umcs/memories` (owner-scoped, paginated, optional `status` filter including `OUTDATED`)
- `POST /api/v1/umcs/memories` (returns canonical memory + non-blocking `possible_duplicate_ids`)
- `GET/PATCH /api/v1/umcs/memories/{memory_id}` (`PATCH` requires `expected_version` and rejects no-ops)
- `GET /api/v1/umcs/memories/{memory_id}/duplicates`
- `GET /api/v1/umcs/memories/{memory_id}/versions` (includes `updated_at` and derived `embedding_version`)
- `POST /api/v1/umcs/memories/{memory_id}/rollback` (restores prior version as a new version)
- `POST /api/v1/umcs/memories/{memory_id}/restore` (restores `ARCHIVED` or `OUTDATED` to `ACTIVE`)
- `POST /api/v1/umcs/memories/{memory_id}/archive`, `DELETE /api/v1/umcs/memories/{memory_id}`
- `POST /contexts`, `GET /contexts/{conversation_ref}` (separate short/long-term assembly)
- `POST /memories/{memory_id}/embeddings` (server-side CIMS generation only; fails closed `503` without `app.state.umcs_cims_embedding_port`; client vectors are never accepted)
- `POST /memories/search` (query text screened via AISL + embedded via CIMS + PostgreSQL pgvector against `ActiveEmbeddingSpace`; fails closed `503` without CIMS)
- `POST /memories/{memory_id}/conflicts`, `GET /conflicts`, `POST /conflicts/{id}/resolve|dismiss`
- Retention worker entry points: `run_retention_sweep(...)` and `purge_stale_embeddings(...)`.

Every request API uses the existing verified Supabase user dependency and user-bound database
session. Repository queries also filter by owner and tenant. Database RLS enforces both
owner/tenant isolation and transaction-local write markers (`app.umcs_internal_write`, plus
`app.umcs_lifecycle_delete` for version erasure) under the `authenticated` role so direct
PostgREST writes without backend mediation are denied. Vector search rejects non-PostgreSQL
backends rather than pretending SQLite supports pgvector.

## Lifecycle, versioning, and embedding semantics

- Primary key is UUIDv7 `memory_id` (controlled retry up to 3 attempts on primary-key collision
  only, never reusing a rejected UUID and never silently overwriting existing records).
- Long-term content remains canonical with server-computed `content_sha256` and monotonic
  `version_number`; embeddings are derived (`source_version_number` physical column, `memory_version`
  ORM synonym).
- Content updates and rollbacks mark prior `READY` embeddings as `STALE` and reset
  `memory.embedding_status = 'PENDING'`. Non-content version bumps (`archive`, `restore`,
  `create_conflict`, `resolve_conflict`) advance matching `READY` embeddings to the new version
  via `_rebind_matching_embeddings` and reconcile `embedding_status`.
- `generate_and_store_embedding` never holds a DB row lock during the CIMS network call; if the
  memory changes in flight, the returned vector is discarded (`SupersededEmbedding`).
- Background re-embedding (`start_embedding_migration`, `process_embedding_migration_batch`)
  never mutates live memory pointers; switching spaces requires an explicit atomic
  `activate_embedding_migration()` after completion, and `rollback_embedding_migration()`
  restores the exact recorded previous pointers and `ActiveEmbeddingSpace`.
- Delete, retention expiry, and reclassification to `CONFIDENTIAL` / `SECRET` / vault-linked
  remove **all** associated embeddings (`READY`, `STALE`, `FAILED`). `purge_stale_embeddings`
  enforces bounded age/version retention on remaining `STALE` vectors.
- **1536-dimension constraint:** `umcs_memory_embeddings` (`vector(1536)` + HNSW cosine index)
  and `umcs_active_embedding_spaces` hard-code 1536 dimensions. Changing vector dimensions
  requires a separate schema and HNSW index migration and cannot be performed by batch
  migration alone.

## Integration gates (not represented as completed)

The application-level write path must be wired through AISL `MemorySecurityGate` and AASF's PDP
before accepting user-originated persistent memory candidates. A concrete owner/provenance verifier,
KMS-backed Sensitive Vault adapter, and `CIMSEmbeddingPort` implementation must be injected by the
owning architectures. Migrations `0018`–`0023` are not applied automatically.

## Prompt 6 — memory lifecycle and retention

- `memory_records.retention_class` separates `LONG_TERM` (default; never expired by the
  temporary 30-day policy) from explicitly `TEMPORARY` records. Temporary records receive a
  30-day deadline from creation/last relevant use. `mark_temporary_memory_completed` resets
  the deadline to exactly 30 days after the TOME-reported completion timestamp.
- Conversation history and follow-up context are stored separately in
  `umcs_conversation_context`, with explicit source references, task/run references, creation,
  last-relevant-use and expiry timestamps. Context assembly is scoped to one conversation and
  bounded; it never loads all historical conversations. Relevant retrieval refreshes its
  inactivity deadline to 30 days from the retrieval time.
- The retention worker expires only eligible `TEMPORARY` memory. `LONG_TERM` preferences and
  requirements are excluded even if a legacy `retention_until` value is populated. Unused
  temporary records expire from their last relevant-use deadline. Completed temporary records
  expire 30 days after completion.
- TOME owns task lifecycle and WORE owns execution-run lifecycle. UMCS consumes their status via
  `task_status_resolver`; it does not infer or mutate task/run status. Active, running, pending,
  paused and resumable context is protected. Missing, failed or unknown lifecycle lookups fail
  closed. Both memory and conversation context use this protection in retrieval and expiry.
- Memory versions remain available while the canonical memory remains retained. On explicit
  deletion or expiry, historical plaintext versions, related conflict payloads and derived
  embeddings are removed in the same database transaction. Repeated delete calls are idempotent;
  tombstones prevent duplicate deletion work/audit entries. A failed database transaction rolls
  back the whole memory/embedding/version deletion. Vault objects use an independent retryable
  `PENDING_DELETE` state and are marked `DELETED` only after the injected adapter confirms success.
- UMCS audit references record relevant deletion/expiry actions and are not swept by the
  temporary-memory worker. Audit-system logs retain their own audit-system-owned policy. Sensitive
  Vault records keep their independent retention deadline and deletion audit. TOME task rows and
  WORE execution/checkpoint state are never copied into UMCS.
- Migration `0023` (revises `0022`) adds `retention_class`, the context last-use/source-reference columns and the
  context expiry index. It is a local migration artifact only; it has not been executed against
  any production database. The scheduler remains owned by SREM/operations, and PostgreSQL RLS,
  TOME/WORE adapters and the production Vault adapter require deployment-level verification.

## Prompt 7 — Semantic Memory Retrieval & Search Reliability

Retrieval pipeline orchestrates semantic/exact/filtered search with:
- Modular pipeline: validation → embedding → filtering → RLS-protected search → threshold → dedup → ranking
- Iterative pgvector scan with increasing `ef_search` for better ANN recall
- Bounded timeout (default 5s, max 30s)
- Content-SHA256 deduplication
- Configurable similarity threshold with controlled fallback
- Metadata filters: category, origin_type, memory_type, retention_class, sensitivity_allow

**Security**: RLS never bypassed; vault-linked and CONFIDENTIAL/SECRET memories excluded; cross-user/tenant blocked.

**Ownership**: UMCS (orchestration), PostgreSQL RLS (isolation), pgvector (search), CIMS (query embedding), AISL (classification), AASF (authorization).

See `PROMPT7_RETRIEVAL_CONTRACT.md` for full contract.

## Prompt 9 — Task Continuity & Context Recovery

UMCS rebuilds the *context* an interrupted task needs; it never owns execution.
- `task_recovery.py`: 8-step recovery flow (TOME task → WORE run → WORE checkpoint → UMCS context →
  external-state check → completed/pending → context rebuild → advisory resume point). Read-only.
- `save_recovery.py`: save-status tracking, bounded idempotent retry, persistence verification and a
  bounded in-process hold for unsaved memory. Failed save text is always "Something went wrong. Try again."
- `recovery_adapters.py`: binds both to the existing repository (fresh session per call).
- New routes: `POST /umcs/memories/save`, `GET /umcs/memories/save-status/{idempotency_key}`,
  `POST /umcs/tasks/{user_task_id}/recover` (503 until TOME/WORE adapters are installed).

TOME/WORE/SREM have no concrete contract in this repo; see `PROMPT9_TASK_CONTINUITY_CONTRACT.md`
(unresolved items are marked, adapter interfaces only).
