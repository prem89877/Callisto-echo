# Prompt 8 — UMCS integration contract (AISL screening boundary)

AISL owns screening and security signals only. UMCS remains authoritative for memory persistence, append-only versions, expiry, retention, deletion, rollback, optimistic/concurrent-write checks and user-facing memory lifecycle operations.

## Required UMCS adapter

`MemorySecurityGate` consumes a server-only `UMCSMemoryPort` implementing:

- `write_memory(user_id, tenant_id, content, memory_type, source_id, content_sha256, sensitivity, relevance, taint, provenance, idempotency_key, expected_version)`: stores atomically, enforces optimistic versioning and rejects or de-duplicates a repeated `idempotency_key` (replay protection). `content_sha256` is the hash of the minimized content actually stored.
- `retrieve_memories(user_id, tenant_id, query, limit)`: tenant/user scoped. Each row must return `user_id`, `tenant_id`, `content`, `content_sha256`, `memory_type`, `relevance`, `sensitivity`, `trust_status`, `provenance`, `taint`, and where set `expires_at`, `deleted`, `revoked`. A row missing a required field is dropped.

AISL rechecks ownership, hash, classification, relevance, sensitivity, expiry/deletion flags and injection. A memory write needs a trusted ownership check and an AASF PERMIT. Trust becomes VERIFIED only through the server-side `verify_provenance` callback. AISL creates no tables and runs no lifecycle.

## AASF actions

`memory.read`, `memory.write`, `rag.document.ingest`, `rag.retrieve`, `rag.chunk.read` are registered in the AASF action catalog. The server-side authorize adapter must build a full `AuthorizationRequest` (authenticated user, owner, original instruction, scope, run/step IDs, target) with `session_required=False`, and return the PDP decision object.

## Existing taint transport

`app.aisl.taint_transport.AISLTaintedPayload` and `app.umcs.taint_adapter.UMCSTaintBoundary` remain the transport envelope contracts. Implementations must not drop the envelope when serializing, summarizing, retrieving or deleting memory.

# Prompt 8 — Vector/RAG owner integration contract

No concrete vector database or vector-storage owner was present in the supplied repository. `RAGVectorStore` is a port, not a claim that AISL owns vector persistence. The actual platform owner must implement:

- `upsert_chunks(chunks)`: persist every `RAGChunk` field, including `embedding`, `embedding_sha256`, `integrity_tag`, `sensitivity` and `taint`.
- `search(query_vector, tenant_id, user_id, document_acl, limit)`: apply ACL filters inside the storage query; return all persisted fields as a flat row. Rows without a valid embedding hash and integrity tag are dropped.
- `delete_document_version(tenant_id, document_id, source_hash)`: acknowledge deletions, with retry/reconciliation.

The platform owns re-indexing, embedding version migration, access revocation, deletion propagation, backups and retention. Embeddings inherit the source document's access controls.

`RAGSecurityPipeline` needs a server-side `integrity_key` (32+ bytes, from the secret manager). Rotating it requires re-indexing. Order: `retrieve` → `build_context` → LLM → `verify_citations`.
