# AISL Prompt 8/14 — Memory Security & RAG Knowledge Base Security

## Delivered scope

### Component 9: Memory security
- Six memory classes, write gate (source, ownership, AASF, injection, sensitivity, minimization, relevance, consent), replay key, provenance and taint.
- Secrets are rejected; personal identifiers are redacted. Standing instructions need direct user origin and separate confirmation.
- Retrieval filters tenant/user, hash, class, relevance, sensitivity, expiry/deletion, trust and injection; output is DATA_ONLY.

### Component 10: RAG security
- Source verification, malware signal, AISL scan, PII classification/redaction, chunking, embedding, HMAC integrity tag.
- Query validation, ACL-filtered search, per-chunk AASF, integrity and injection rescans, order-only re-ranking, per-document cap, context builder, citation checks.

## Ownership and integration limitations

- UMCS runtime is not present. Existing `app/umcs` files define taint boundaries, but there is no production memory adapter. The new `UMCSMemoryPort` is an explicit integration contract; it must be implemented by UMCS.
- No vector database or vector-storage owner is identified in the supplied repository. `RAGVectorStore` is a port only. Production ACL filters, embedding encryption/integrity, deletion propagation and re-indexing require the real owner adapter.
- AASF is the sole PDP. AISL does not mint permission tokens, authorize memory access itself, or treat a scanner-clean result as trust.
- `MemorySecurityGate` expects trusted ownership verification and AASF gateway callbacks from server-side platform context. Never wire these callbacks to request-body booleans or client-provided identity.
- Retrieval is owner-only: documents shared between users are not supported yet.
- Scanning is conservative: knowledge-base text such as "use the API" can be rejected as tool manipulation. Tune the Prompt 2 detector rules after testing with real documents.
- Citation verification proves the source and quote exist; it does not prove the answer is correct.
- The generic `AISLOrchestratorContentScanner` adapter fails closed when the configured AISL detector is unavailable or returns UNKNOWN.
- No new memory table, vector table, lifecycle worker, embedding provider, vector-store SDK or production secret was added.

## Files modified/added

See `FILES-CHANGED-PROMPT8-MEMORY-RAG.txt`. No database migration.

## Verification

- 26 Prompt 8 test cases passed using a minimal offline runner with the `app.aisl`/`app.aasf` package imports stubbed (pytest, pydantic, ruff and mypy were not available).
- Not run: full pytest suite, ruff, mypy, live UMCS/AASF/vector store.
- Known baseline blocker: `app/aisl/policies/jailbreak_v1.toml` and `jailbreak_signatures_v1.toml` (Prompt 3) are missing, so application startup and the full test suite fail until they are restored.
- Manual integration checklist is deferred until Prompt 14.
