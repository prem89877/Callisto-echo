# CALLISTO ECHO — Problem 2, Prompt 3/7 — Fix Round Report

## Results
- `pytest -q` (full backend): 1813 passed, 46 skipped, 0 failed. Skips include tests that need PostgreSQL.
- `ruff check .`: passed. `mypy app`: no issues in 219 files.
- Python 3.12 locally. Not run: GitHub CI, PostgreSQL tests, any live provider call.

## Fixed (prompt items 1-19)
Evidence agreement and verification reuse; literal-True AISL approval; sanitized and time-bounded
dependencies; schema and finish-reason checks; operation-bound idempotency keys and UNCERTAIN state;
task-class, context, output, privacy, reliability and cost routing filters; failure metadata; retry
with fallback; AISL registry adapter; JSON contracts; provider status interface.

## Item 20
Tests expect `docs/verification/`; the folder was `docs/verfication/`. Files are copied to the
correct path. Delete the old `docs/verfication/` folder.

## Breaking changes
`OperationalModel.model_version` and `RetryState.operation` are required. The policy method also
receives `model_version`. Critical tasks need `critical_approved=True`. Models must declare the
task-class capabilities. Adapters must return normalized `finish_reason`.

## Process note
The original bugs were reproduced with probe scripts first; regression tests were written with the
fixes, not strictly failing-first.

## Not implemented
Concrete provider adapters, production credential backend, shared rate-limit/outage store, circuit
breaker and health probes, durable usage and retry persistence, IARE runtime, CCTDE `LLMPort`
adapter, AASF wiring. `gateway_error.schema.json` has no serializer in code yet.
