# UMCS — Prompt 8 Context Assembly Contract

## Scope

This contract defines the context assembly pipeline that produces a
token-budgeted, prioritized bundle for the LLM. UMCS coordinates retrieval
and budgeting; it does **not** own TOME task state, WORE execution state,
CIMS provider routing, or AISL trust decisions.

## Inputs

`POST /api/v1/umcs/context/assemble` accepts:

| Field | Required | Notes |
|-------|----------|-------|
| `user_command` | yes | Current user command; never truncated |
| `conversation_ref` | yes | Conversation scope for short-term history |
| `system_instructions` | no | Trusted instructions; never truncated |
| `temporary_instructions` | no | Dropped first on overflow |
| `tome_task_info` | no | Opaque TOME payload; passed through unchanged |
| `wore_execution_state` | no | Opaque WORE payload; passed through unchanged |
| `security_decisions` | no | AASF outcomes; dropped on overflow |
| `model_id` | no | Falls back to `UMCS_CONTEXT_DEFAULT_MODEL` |
| `budget_tokens` | no | Falls back to model's context window |
| `reserved_system_tokens` | no | Falls back to `UMCS_CONTEXT_RESERVED_SYSTEM_TOKENS` |
| `reserved_user_tokens` | no | Falls back to `UMCS_CONTEXT_RESERVED_USER_TOKENS` |
| `limit` | no | Max items per section (default 50, max 100) |

## Priority tiers

| Tier | Section | Overflow behavior |
|------|---------|-------------------|
| 10 | System instructions | Never silently dropped |
| 20 | User command | Never silently dropped |
| 30 | Task dependencies | Never silently dropped |
| 40 | Execution state | Never silently dropped |
| 50 | Security decisions | Dropped, section flagged |
| 60 | Temporary instructions | Dropped, section flagged |
| 70 | Long-term memories | Dropped, section flagged |
| 80 | Short-term context | Dropped, section flagged |

## Output

The response contains:

- `user_command` — echoed back.
- `system_instructions` — kept trusted instructions.
- `temporary_instructions` — kept temporary instructions.
- `task_dependencies` — opaque TOME payload (unchanged).
- `execution_state` — opaque WORE payload (unchanged).
- `long_term_memories` — deduped, sensitive fields stripped.
- `short_term_context` — conversation-scoped, sensitive fields stripped.
- `security_decisions` — kept AASF outcomes.
- `metrics` — non-sensitive token accounting.
- `overflow` — true when any section could not fit.
- `truncated_sections` — list of sections that were dropped or flagged.
- `model_id`, `model_verified` — chosen model and its verification status.

## Model configuration

Model metadata is registered in `app/umcs/model_context_config.py`. Historical
Gemini values (3.8 Flash / 3.6 Flash / 3 Flash / 2.5 Flash with RPM 5,
TPM 250 000, RPD 20) are recorded **UNVERIFIED**. Operators MUST validate
each value against current official documentation before relying on it.

## Security

- Sensitive/vault fields (`vault_record_id`, `sensitivity`, `key_reference`,
  `vault_object_ref`) are stripped before the bundle is returned.
- Vault-linked and CONFIDENTIAL/SECRET memories are already excluded by the
  lifecycle retrieval layer.
- Metrics are logged without leaking content.

## UI separation

Internal memory records are returned under `long_term_memories`. They are
**not** surfaced as ordinary chat messages. The frontend must render them
in a separate "memory" panel, not in the chat stream.
