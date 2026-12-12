# UMCS Prompt 3 — extraction adapter contract

Status: **PROPOSED adapter contracts. No production adapter is connected or claimed.**
`UMCSExtractionPipeline` (`app/umcs/extraction.py`) only orchestrates; every adapter below is injected.

| Adapter | Signature | Missing / failing behaviour |
|---|---|---|
| Extractor (proposed) | `extract(user_input, context) -> list[ExtractedMemory]` | missing -> REJECTED, error/timeout -> FAILED |
| `CIMSEmbeddingPort` (canonical Prompt 5 port; see `PROMPT5_CIMS_EMBEDDING_CONTRACT.md`) | `generate_embedding(text, purpose, request_id, user_id, tenant_id, expected_dimensions=1536, ...)` -> `CIMSVector(model, version, dimensions, vector)` (1536 finite floats) | missing -> REJECTED, error/timeout/invalid -> FAILED. Not called for CONFIDENTIAL (`EmbeddingGenerator` in `extraction.py` is a deprecated alias) |
| ConflictDetector (proposed) | `find_conflict(session, owner, content, category) -> MemoryRecord \| None` | missing -> REJECTED, error/foreign record -> FAILED |
| `aasf_authorize` (proposed callback to the AASF PDP) | `(action, resource_id, owner_user_id, tenant_id)` | see AASF mapping |
| `verify_ownership` (AISL contract) | `(user_id, tenant_id, resource_id) -> True` | missing/False -> REJECTED, error/timeout -> FAILED |
| `verify_provenance` (optional, AISL contract) | `(source_id, tenant_id, content_sha256) -> True` | only `True` sets `source_trust=VERIFIED` |

`consent_confirmed` / `instruction_confirmed` on `ExtractedMemory` must come from a server-side confirmation record, never from model output.

## Statuses
SAVED, DUPLICATE, CONFLICT, NEEDS_CONFIRMATION, REJECTED, FAILED.
- AASF `PERMIT` + `allowed is True` is the only pass. `REQUIRE_HUMAN_APPROVAL` / `REQUIRE_CLARIFICATION` / `REQUIRE_USER_INTERVENTION` -> NEEDS_CONFIRMATION. `REJECT`, `REQUIRE_AUTHENTICATION`, unknown -> REJECTED. Timeout/exception -> FAILED. Missing adapter -> REJECTED.
- AISL findings `memory_write_requires_consent_or_confirmation` / `persistent_instruction_requires_confirmation` -> NEEDS_CONFIRMATION (only if no hard finding exists). Any other finding -> REJECTED.

## Stage order
extraction, eligibility, provenance identification, AISL screening (`MemorySecurityGate.screen` + `injection_findings`), ownership verification, provenance verification, duplicate check (ACTIVE, owner+tenant, `content_sha256` AND exact content), conflict detection, **AASF authorization**, conflict persistence or UUIDv7 allocation, embedding generation, atomic persistence, persistence verification. Nothing (including a conflict row) is written before AASF permits.

## Persistence
Only through `app.umcs.repository.create_extracted_memory_with_embedding` (RLS write marker, quota lock + check, idempotency key, UUIDv7 PK-collision retry, version row, audit ref, safe post-commit refresh; memory + embedding in one transaction) and `lifecycle.create_conflict`. After commit `verify_extracted_memory` re-reads by memory_id + owner + tenant (hash, ACTIVE, version 1, READY embedding row with `source_version_number = 1`, `embedding_dimension = 1536`, `content_sha256`, `embedded_at`). SAVED is returned only after it passes.

## Vocabularies
- `origin_type`: USER / WEB / EMAIL / SYSTEM (records and conflicts). SYSTEM is never stored by the pipeline. Origin never changes trust.
- `source_trust` (new column): reliability of the **source** — VERIFIED / UNVERIFIED / BLOCKED. `trust_status` (existing): AISL assessment of the **current content version**. Both reset to UNVERIFIED on content change/tombstone. Only AISL `verify_provenance` may yield VERIFIED.
- `content_hash`: ORM synonym + public API field of the single physical column `content_sha256`, computed server-side from final stored content.
- Sensitivity: AISL LOW -> INTERNAL, PERSONAL -> CONFIDENTIAL (saved without embedding), SECRET/UNKNOWN -> rejected.
- MemoryKind -> UMCS `memory_type`: USER_FACT -> FACT, USER_PREFERENCE -> PREFERENCE, TASK_HISTORY -> EPISODIC, EXTERNAL_EVIDENCE -> EVIDENCE (new). USER_FACT/USER_PREFERENCE require origin USER.
- `is_instruction_like` comes only from AISL output and is never the sole security decision.

## API
`POST /umcs/memories` keeps its Prompt 2 behaviour (direct write; no client trust/security fields are accepted; `source_trust` is always UNVERIFIED). The pipeline is not exposed over HTTP until the adapters are wired by the composition root.
