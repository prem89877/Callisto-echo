# UMCS Prompt 7 — Retrieval Pipeline Contract

## Ownership

- **UMCS**: retrieval orchestration, relevance validation, timeout/fallback policy
- **PostgreSQL RLS**: user/tenant isolation (never bypassed)
- **pgvector**: vector storage and similarity search
- **ANN (HNSW)**: approximate search performance
- **CIMS**: query embedding generation
- **AISL**: security classification
- **AASF**: authorization decisions

## Retrieval Modes

### Semantic Search
- Query text → CIMS embedding → pgvector cosine similarity
- Iterative scan with increasing `ef_search` when threshold not met
- Bounded timeout (default 5s, max 30s)

### Exact Match
- Content equality on the query text (via `content_sha256` + equality); no CIMS embedding or vector search
- UID lookup remains `GET /memories/{id}`

### Filtered Retrieval
- Requires at least one filter (otherwise 422); filters are ANDed onto the fixed security predicates
- Filters: category, origin_type, memory_type, retention_class, sensitivity_allow
- RLS always enforced

## Similarity Threshold

- `min_similarity` (0.0–1.0): minimum cosine similarity
- Fallback: if threshold yields 0 results and `fallback_enabled=true`, return the top candidates (that already passed all security filters) with `fallback_used=true`
- Never bypass security filters for fallback

## Deduplication

- Content-SHA256 based dedup
- Keeps highest-similarity version of duplicate content
- Reported in `dedup_removed` metric

## Iterative Scan

- Starts with `ef_search` (default 40)
- Doubles up to `max_ef_search` (default 400)
- Stops when `limit` results above threshold or max reached
- Improves ANN recall under restrictive filters

## Failure Handling

| Failure | Behavior |
|---------|----------|
| Missing embedding | `active_embedding_space_missing` (409) |
| Incompatible model/version | `embedding_space_mismatch` (409) |
| Incorrect query vector | `ValueError` (422) |
| Low similarity | Empty result or fallback |
| Timeout | `retrieval_timeout_exceeded` (503), session rolled back |
| DB unavailable | `UMCSRepositoryError` (503) |
| Sensitive content | Excluded by RLS + application filters |

## Security

- Vault-linked memories: excluded (`vault_record_id IS NULL`)
- CONFIDENTIAL/SECRET: excluded by sensitivity filter
- QUARANTINED trust: excluded
- Cross-user/tenant: blocked by RLS + explicit `user_id`/`tenant_id` filters
- Service-role key: never used; all queries run under `authenticated` role

## Performance

- HNSW index: `ix_umcs_embeddings_vector_hnsw` (cosine, 1536-dim)
- Composite indexes: owner+status+kind, owner+category, owner+origin; exact match via owner+content_sha256
- Iterative scan: trade-off between latency and recall
- Timeout: bounded to prevent runaway queries

## Metrics

- `elapsed_ms`: total retrieval time
- `ef_search_used`: final ef_search value
- `dedup_removed`: duplicates filtered
- `scanned_candidates`: total rows examined
- `fallback_used`: whether threshold fallback triggered
