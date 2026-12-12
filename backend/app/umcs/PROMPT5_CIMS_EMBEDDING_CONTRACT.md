# UMCS Prompt 5 — CIMS embedding adapter contract

## Ownership boundary

CIMS exclusively owns provider integrations, provider registry, credentials, routing, model
availability and gateway policy. UMCS owns source-memory version association, embedding
persistence, status, active embedding space state, re-embedding jobs and retrieval
orchestration. This document defines a port only; it does not claim that a production CIMS
implementation exists.

## Required application injection

The composition root must assign an implementation to
`app.state.umcs_cims_embedding_port`. The implementation must satisfy
`app.umcs.embedding_engine.CIMSEmbeddingPort.generate_embedding` and return
`CIMSVector(model, version, dimensions, vector)`.

- CIMS selects the active model/version for normal memory writes and queries.
- UMCS never exposes user-controlled model-routing fields or client-supplied raw vectors over HTTP.
- A background migration may pass a CIMS-approved `target_model` and `target_version` as a
  constraint; CIMS remains responsible for validating and executing that target.
- `UMCSExtractionPipeline` (`app/umcs/extraction.py`) uses this same canonical
  `CIMSEmbeddingPort` contract (no separate provider embedding protocol).

Required request fields:

- `text`: AISL-screened eligible memory or query text.
- `purpose`: `memory_write` or `memory_query`.
- `expected_dimensions`: current storage constraint (`1536`).
- `target_model`, `target_version`: optional CIMS-approved migration target only; normal
  writes/queries omit them so CIMS owns routing.
- `request_id`: stable idempotency key for a memory/version/target/dimension; query requests
  use unique IDs.
- `user_id`, `tenant_id`: authenticated UMCS scope for CIMS policy/audit. These values must
  not be trusted from user input.

Required response guarantees:

- Exact `model` and `version` actually used, plus actual `dimensions`. CIMS must return these
  even when UMCS did not request a specific model/version.
- Finite numeric vector (`int | float`, never `bool`, finite, `abs(v) < 1e38`) of the
  requested dimension.
- No provider credentials, raw provider errors or routing configuration in the response.
- Timeouts and provider errors propagate as failures; no fabricated/local fallback vector.
- Idempotency for repeated `request_id` calls, where supported by CIMS.

## Active embedding space & migration lifecycle

- `umcs_active_embedding_spaces` stores the single active `(active_model, active_version,
  active_dimensions)` per owner.
- Background migration batches write new `umcs_memory_embeddings` rows (`status='READY'`,
  `migration_id` set) without changing live `memory_records` pointers or mixing vector spaces.
- Live pointers and `umcs_active_embedding_spaces` switch only in an explicit atomic
  `activate_embedding_migration()` call after every eligible memory has a `READY` target
  embedding at its current `version_number` and `content_sha256`.
- `retrieve_similar_memories()` resolves the owner's `ActiveEmbeddingSpace` and rejects any
  query vector whose model/version/dimension disagrees.

## Fail-closed state

No CIMS adapter is present in the supplied repository composition root. The HTTP embedding
generation (`POST /api/v1/umcs/memories/{memory_id}/embeddings`) and semantic search
(`POST /api/v1/umcs/memories/search`) routes therefore fail closed (`503`) until the real CIMS
implementation is injected. No provider endpoint, API key, SDK or routing behavior has been
invented here.

## Supported storage space (1536-dimension constraint)

The current `pgvector` schema (`umcs_memory_embeddings.embedding` as `vector(1536)`,
`CHECK (dimensions = 1536)`, `CHECK (active_dimensions = 1536)`, and HNSW index
`ix_umcs_embeddings_hnsw_cosine`) is fixed at **1536 dimensions**.

Migrating to a model with a different dimension **cannot** be handled by the batch
re-embedding process (`start_embedding_migration` / `process_embedding_migration_batch`)
alone; it requires a separately reviewed schema and HNSW index migration (new vector
column/table and new HNSW index).
