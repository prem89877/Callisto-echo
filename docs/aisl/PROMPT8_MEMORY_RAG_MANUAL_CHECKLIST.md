# Prompt 8 — Manual Integration Checklist

**Do not execute these manual checks until Prompt 14 is implemented and the full AISL architecture is assembled.** Automated unit tests may run during implementation. No live integration is marked complete.

## Memory / UMCS
- [ ] Implement the real server-only UMCS adapter; confirm UMCS remains sole owner of memory persistence and lifecycle.
- [ ] Verify trusted ownership context is sourced from authenticated platform state, not request payloads.
- [ ] Verify AASF fresh PERMIT is required for every memory write/read; test DENY, timeout, unknown and unavailable outcomes.
- [ ] Verify persistent instruction creation requires explicit user confirmation and cannot be created from external evidence.
- [ ] Verify external webpage/email/document content cannot be promoted into a verified user fact or trusted instruction.
- [ ] Verify PII/payment masking and secure-flow rejection against representative sensitive samples.
- [ ] Verify cross-user and cross-tenant reads/writes are denied by UMCS and independently filtered by AISL.
- [ ] Verify prompt-injection rescan, taint/provenance retention, hash/signature integrity and trust filtering on retrieval.
- [ ] Verify append-only version history, optimistic concurrency, conflict handling, rollback, expiry, retention, user deletion and deletion propagation are performed by UMCS.
- [ ] Verify deletion and rollback are auditable and do not leave stale retrieval results.

## RAG / vector owner
- [ ] Identify and approve the actual vector database owner and implement the `RAGVectorStore` adapter; do not treat AISL as the owner.
- [ ] Verify source verification and Prompt 7 malware scanning happen before ingestion.
- [ ] Verify document and chunk scans reject malicious injection, unknown scanner outcomes and tampered source hashes.
- [ ] Verify duplicate flooding, maximum document size, chunk count, chunk size and overlap bounds.
- [ ] Verify embeddings and vector metadata are encrypted/protected, integrity-checked and versioned; no embedding is treated as non-sensitive.
- [ ] Verify taint and provenance survive chunking, embedding, indexing, retrieval, re-ranking and context assembly.
- [ ] Verify tenant/user/document ACL filters are applied inside vector search and every returned chunk receives fresh AASF authorization.
- [ ] Test cross-tenant, cross-user, revoked-document and stale-index retrieval attempts.
- [ ] Verify re-ranking cannot reintroduce unauthorized, tampered or injection-bearing chunks.
- [ ] Verify citations map to an actually retrieved source chunk and matching content hash; reject fabricated/altered citations.
- [ ] Verify deletion propagation, embedding deletion, re-indexing, access revocation, retention and backup expiry with the actual vector owner.

## Deployment gates
- [ ] Confirm AASF gateway and ownership-verification callbacks are trusted server-side dependencies, never client-controlled.
- [ ] Confirm scanner, UMCS, embedding and vector-store failures fail closed for risky ingestion/retrieval.
- [ ] Confirm no raw prompts, sensitive memory contents, secrets or embedding vectors leak into ordinary logs/traces.
- [ ] Run end-to-end memory poisoning, replay, concurrent write, cross-user retrieval, RAG poisoning, chunk injection, embedding tampering, citation manipulation and deletion propagation tests after Prompt 14.
