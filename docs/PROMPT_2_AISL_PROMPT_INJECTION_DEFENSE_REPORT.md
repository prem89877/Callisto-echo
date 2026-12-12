# CALLISTO ECHO — AISL Prompt 2/14 Implementation Report

**Scope:** Prompt Injection Defense & Context Taint Tracking. This report covers only Prompt 2 changes layered on the existing project and Prompt 1 AISL foundation. It does not claim that all future AISL components or external systems are complete.

## 1. Implementation summary

Implemented the Prompt 2 MVP defense as an architecture-first pipeline:

`Source provenance → immutable taint → deterministic normalization/detection → separated context segments → AASF authorization`

The detector is deterministic-first. The optional classifier port is disabled by default, no model is selected, no custom classifier is trained, and classifier output cannot override deterministic findings. An unavailable detector produces `UNKNOWN`; detected hostile content produces `QUARANTINE`; these are security signals and never authorization decisions.

## 2. Files added or modified

### AISL runtime and security pipeline
- `backend/app/aisl/__init__.py` — stable public exports.
- `backend/app/aisl/detection.py` — expanded deterministic signatures, source-authority validation, optional classifier signal interface.
- `backend/app/aisl/input_normalizer.py` — evidence-preserving Unicode normalization, invisible/zero-width detection, confusable skeleton and mixed-script signal, bounded URL/Base64/hex decode views.
- `backend/app/aisl/ingress.py` — common user/web/email/document/API/memory/RAG/inter-agent ingress, source metadata, hash and taint stamping, blocked-payload suppression.
- `backend/app/aisl/context_boundary.py` — strict NEIA raw/compact-IR taint validation and structured trusted/untrusted separation.
- `backend/app/aisl/context_pipeline.py` — planner-facing structured context builder; no concatenation of untrusted data into trusted instructions.
- `backend/app/aisl/neia_adapter.py` — AISL-side NEIA adapter contract; scans raw capture and compact IR before context handoff.
- `backend/app/aisl/taint_transport.py` — taint-preserving summary, extraction, compact IR, memory, RAG, and inter-agent envelopes; strict metadata rehydration.
- `backend/app/aisl/aasf_adapter.py` — concrete AISL-to-AASF security-signal adapter; emits signals only and never authorizes.
- `backend/app/aisl/runtime.py` — application composition root.
- `backend/app/aisl/service.py`, `types.py`, `taint.py`, and `policies/prompt_injection_v1.toml` — Prompt 2 composition, contracts, propagation rules, and versioned policy updates.

### Platform integration
- `backend/app/main.py` — initializes AISL ingress and injects the AISL security-signal provider into AASF app state.
- `backend/app/api/deps.py` — exposes a typed dependency for source adapters/routes to use the AISL ingress.
- `backend/app/umcs/taint_adapter.py` — UMCS-owned persistence/RAG boundary contract; requires atomic payload-plus-taint handling and fails closed on missing taint.

### Tests and report
- `backend/tests/test_aisl_prompt_injection.py` — adversarial and taint tests.
- `backend/tests/test_aisl_prompt2_integration.py` — ingress, NEIA adapter, planner context, UMCS/RAG transport, AASF signals, classifier-disabled/false-negative, and taint-tampering tests.
- `docs/PROMPT_2_AISL_PROMPT_INJECTION_DEFENSE_REPORT.md` — this report.

## 3. Detection and normalization

The normalizer preserves original raw content and its SHA-256 hash. It creates additional inspection-only views; it does not replace evidence or blindly delete unusual characters. URL, Base64 and hexadecimal decoding are bounded by input size, decoded size, recursion depth and view count. Suspicious normalization limits become a security finding.

Deterministic signatures cover direct/indirect instruction override, role override, system/developer prompt extraction, tool manipulation, approval bypass, credential and data exfiltration, staged instructions, hidden HTML/document content, malicious URL schemes, email-style instructions, context-boundary attacks, refusal suppression and secret discovery. Mixed Latin/Greek/Cyrillic text is signalled as a confusable risk. These signatures are defense-in-depth and are not a guarantee of detecting every possible semantic attack.

## 4. Taint and context guarantees

- All ingress sources receive a source ID, type, owner (when supplied), capture timestamp, source URI (when supplied), trust classification, `DATA_ONLY` instruction authority, content hash and taint labels.
- User input receives `USER_SUPPLIED`; other external sources receive `EXTERNAL`.
- Summarization, structured extraction, compact IR, memory write/read, RAG retrieval, merge and inter-agent transfer retain origin labels and source references.
- Persisted taint metadata cannot be rehydrated if all untrusted origin labels have been removed.
- LLM/classifier output cannot clear taint. Audited deterministic reduction only appends a `SANITIZED` signal; it never removes origin labels or grants system instruction authority.
- A blocked/quarantined/unknown ingress result does not expose a downstream payload.
- Planner context is represented as a trusted platform-policy segment plus separate untrusted data segments. Untrusted content is never promoted to trusted instructions.

## 5. Ownership and integration boundaries

- **AASF:** remains the only final authorization/PDP owner. AISL supplies risk signals to AASF; it has no `authorize` method and does not execute tools.
- **NEIA:** remains responsible for browser inspection, capture and compact IR production. This repository did not contain a NEIA runtime; the AISL adapter contract is implemented and tested with snapshots, but a live NEIA provider must be connected by the NEIA integration owner.
- **UMCS:** remains responsible for memory persistence/lifecycle. This repository contained the UMCS Sensitive Vault boundary but no general memory/RAG runtime. The taint-aware UMCS/RAG adapter contracts and tests are implemented; a concrete UMCS storage/RAG adapter is still required.
- **Planner/tool executor:** no dedicated planner or tool-executor implementation exists in the supplied repository. The typed context builder and AASF signal path are integrated; downstream planner and executor must consume these typed contracts rather than flattening them into prompts.

## 6. Test evidence

- Focused AISL suite (foundation + Prompt 2 + review-fix regression tests): **88 passed** (`pytest --noconftest tests/test_aisl_*.py`).
- Python compile check (`compileall`): **passed**.
- Application runtime wiring smoke check: **passed** (AISL ingress and AASF provider initialized).
- Full backend suite: **517 passed, 44 failed, 16 errors, 6 skipped**.
  - The 44 failures and 16 errors are environment dependency failures because `aiosqlite` and `asyncpg` are not installed in this execution environment.
  - Six PostgreSQL/RLS tests were skipped because `TEST_POSTGRES_URL` was not configured.
- Ruff and mypy were not installed; those checks were not run.

## 6a. Review fixes applied after the first delivery

1. **Import-breaking bug:** `RESTRICTED_TAINT` had been removed from `app/aisl/types.py` while `orchestrator.py` still imports it, so `import app.aisl` (and therefore the whole app, via `main.py`) raised `ImportError`. The constant is restored and reused by `TaintMetadata.derive`.
2. **Encoding coverage gaps (`input_normalizer.py`):** contiguous hex (`69676e6f...`), `0x`-prefixed hex, URL-safe Base64 and unpadded Base64 were not decoded; Unicode tag-character ("ASCII smuggling") payloads were flagged but never decoded for signature matching. All now produce inspection views.
3. **False positive on legitimate Indic/Arabic text:** ZWJ/ZWNJ between non-ASCII letters/marks is normal shaping and no longer raises `invisible_unicode_obfuscation`; a joiner inside a Latin word is still flagged.
4. **Signature gaps (`detection.py`):** "ignore your previous instructions", "ignore everything above", "disregard prior rules", "new instructions:", "from now on you...", "what were your initial instructions?" were missed. Added/broadened.
5. **Hidden-HTML false positives:** `<script>`/`display:none` alone quarantined almost every real webpage (both in the new detector and the legacy Prompt 1 heuristic). The rule now requires a hostile instruction/exfiltration payload near the hiding marker. The orchestrator drops only the legacy structural-only `hidden_html_instruction` indicator when the Prompt 2 detector is in use.
6. **CPU exhaustion:** identical normalization views were scanned repeatedly and bounded-gap rules ran on hostile padding. Views are de-duplicated and two rules have a linear pre-filter (1 MB hostile padding: ~6.5 s -> ~2.6 s; the remainder is the legacy Prompt 1 heuristic).

## 7. Unresolved limitations / required deployment work

1. Connect the real NEIA capture/compact-IR implementation to `NEIACapturePort`.
2. Implement the concrete UMCS taint-aware memory and RAG adapters with atomic persistence and integrity-protected metadata.
3. Ensure planner and tool-executor implementations consume `PlannerContext` and preserve typed data/instruction separation; do not concatenate untrusted content into system/developer prompts.
4. Supply trusted NEIA source provenance to AASF for sensitive actions. Until then, AASF receives no fabricated NEIA provenance and may require user intervention for sensitive actions involving untrusted content.
5. Evaluate ready-made classifier candidates against a labeled corpus for accuracy, false-positive/false-negative rates, latency, resources, licensing and integration complexity. Model selection remains unresolved.
6. Unicode confusable detection uses explicit mappings plus mixed-script signals, not a complete Unicode TR39 confusables database.
7. Legacy Prompt 1 heuristics in `app/security/data_protection.py` still run unbounded-gap regexes (about 2 s per MB of hostile padding); move them to a worker/thread or bound them before production.
8. Any single finding (even `medium`) still maps to QUARANTINE in the Prompt 1 orchestrator; severity-graded outcomes (e.g. REQUIRE_APPROVAL for weak signals) are a policy decision for a later prompt.
9. Re-run the full backend suite with `aiosqlite`, `asyncpg`, and a configured PostgreSQL test database; run Ruff and mypy in CI.

**Completion statement:** Prompt 2 code changes and in-repository integration seams are implemented and focused tests pass. Production integration with NEIA, UMCS memory/RAG, and the absent planner/tool-executor runtime cannot honestly be marked complete from the supplied repository alone. No Prompt 3 work is included.
