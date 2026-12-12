# CALLISTO ECHO — AISL Prompt 3/14: Jailbreak Detection & Untrusted Context Isolation

## Components
**Component 2 — `backend/app/aisl/jailbreak/`**
- `signatures.py` — versioned signature DB: Git TOML baseline (`policies/jailbreak_signatures_v1.toml`, 26 signatures, 11 exemplars) + PostgreSQL overlay (ACTIVE only). ReDoS validator (no nested quantifiers, no unbounded `.*`, no backrefs, gap ≤300).
- `semantic.py` — local hashed n-gram embeddings (port `EmbeddingPort` for the shared embedder). Signal only; capped at 0.35, cannot BLOCK alone. pgvector not used: tens of exemplars do not justify it.
- `intent.py` — harmful-intent classifier (MALICIOUS / AMBIGUOUS / BENIGN_SECURITY_RESEARCH / BENIGN). Reuses the evaluated small classifier via port; it can only add risk; outage = degraded, deterministic result kept. Unverified "I'm authorized" claims never lower risk.
- `multiturn.py` — crescendo tracker: hashed conversation key, numeric scores only (no text), TTL + LRU bound, decay. Ordinary follow-ups contribute 0; escalation needs prior risky domain + explicit push for operational detail, vetoed by defensive framing.
- `aggregation.py` + `policies/jailbreak_v1.toml` — risk aggregation (noisy-or), thresholds, caps; research damping touches soft signals only.
- `safe_response.py` — static refusals / clarification / safe-completion constraints; no system prompt, policy, signature IDs or attacker text.
- `output_guard.py` — canary + salted-hash shingle leak detection (protected text not retained), secrets (REDACT), compliance markers, operational harm, unauthorized tool JSON, exfiltration links. No guard configured = BLOCK.
- `feedback.py` — feedback → candidate → safety + benign-corpus false-positive gate → independent human approval → ACTIVE. Never auto-activates.
- `engine.py` — `JailbreakEngine`, `AISLChatGate`, `JailbreakDetector`, `CompositeDetector`.

**Component 3 — `backend/app/aisl/isolation/`**
- `sources.py` — authority (SYSTEM > DEVELOPER > USER > EXTERNAL) kept separate from trust (UNVERIFIED/AUTHENTICATED/PLATFORM_INTERNAL). Authenticated/internal sources stay EXTERNAL_CONTENT and tainted.
- `context.py` — `SecureContextBuilder`: 6 sections (privileged, user, external evidence, tool output, derived summaries, retrieved). Admission only after AISL inspection; class/kind mismatch and post-scan tampering rejected; summaries inherit all taint. Per-build nonce wrapping is defence-in-depth only; enforcement uses typed items + taint metadata.
- `tool_taint.py` — deterministic tool-argument provenance (declared + overlap; undeclared overlap = low-confidence provenance).
- `dual_llm.py` — default 1 LLM call; second validation only on payment/deletion/credential/outbound/tainted args/elevated signals/low provenance. Validator unavailable/timeout/malformed → BLOCK (irreversible) or REQUIRE_APPROVAL. Pass = ALLOW_WITH_RESTRICTIONS at best; AASF still decides; deterministic block is final; confidence ignored; secrets redacted; no raw external content sent.

## Schemas (migration 0010)
- `aisl_jailbreak_signatures(signature_id PK, category, severity, pattern, tags, version, status CANDIDATE|ACTIVE|REJECTED|RETIRED, source, proposed_by, reviewed_by, timestamps)`; CHECK: ACTIVE requires reviewer ≠ proposer.
- `aisl_attack_feedback(id PK, content_sha256 UNIQUE, excerpt ≤300 redacted, category, source_kind, reporter, confirmed, created_at)`.
- RLS forced, all client roles revoked (backend only).

## Modified files
`aisl/__init__.py`, `aisl/service.py`, `aisl/runtime.py`, `app/main.py`, `app/api/deps.py`, `db/models/__init__.py`, `tests/test_migrations.py` (head 0009→0010).

## Security boundaries
AISL emits signals; AASF stays the sole authorizer. Default `aisl_ingress` (used by the AASF adapter) unchanged; new `aisl_external_ingress` and `aisl_gate` added in app state.

## Actual test results (this environment)
- New Prompt 3 tests: **93 passed, 0 failed** (jailbreaks, hierarchy, tool misuse, legit research, crescendo vs follow-ups, safe completion, output guard, feedback, isolation, dual-LLM failure modes).
- Prompt 1/2 AISL regression: **88 passed, 0 failed**.
- `test_aasf_pdp` 17/17, `test_security_redaction` 11/11, `test_aasf_approvals` 6/6 pass.
- **Caveat:** pytest/FastAPI/SQLAlchemy/Alembic could not be installed (no network). Tests ran via a minimal local pytest shim. Not executed here: migration tests (0010 and the updated head assertion), ORM model import, app startup/`main.py` wiring, `test_aasf_integrations`/`test_prompt9_security_contracts` (they fail identically on the original zip under the shim). Please run the full suite in CI.

## Known limits
- Multi-turn state is process-local (port `RiskStateStore` defined; shared store needed for multi-instance).
- No SQL repository adapter for signatures/feedback yet (models, migration and `SignatureRepository` port exist; in-memory reference adapter tested).
- Semantic detector is lexical-hash based; paraphrase recall is limited until the shared embedder is plugged in. Regex signatures are evadable; the layers are signals, not guarantees.
- No labeled corpus: thresholds are hand-tuned, not measured FP/FN rates.
