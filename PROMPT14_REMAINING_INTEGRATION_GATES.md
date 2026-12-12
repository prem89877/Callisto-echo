# Prompt 14 — Remaining Integration Gates (Final)

This file distinguishes repository code from external integration work. It is included so no proposed or unavailable interface is mistaken for completed implementation.

## Locally implemented and verified

- 18 AISL logical components are present in the source tree.
- AASF remains the only final authorization authority; AISL emits security signals only.
- Seven shared outcomes, restrictive unknown handling, deterministic hard-rule precedence and contract version checks are implemented.
- NEIA adapter locally scans raw capture and compact IR and carries source taint into a DATA_ONLY context segment.
- New Prompt 14 resilience tests cover compact-IR taint, capture identity mismatch, compact-IR injection rejection, RAG vector-store outage propagation, and the AASF signal-only boundary.
- Existing focused regression evidence is listed in `PROMPT14_IMPLEMENTATION_REPORT.md`.

## Cannot be safely implemented without owner contracts or infrastructure

| Gate | Status | Required input/evidence |
|---|---|---|
| NEIA capture and compact-IR provenance | PROPOSED | NEIA-owned API/schema, authenticated capture identity, provenance/signature contract and live conformance environment |
| IARE | UNDEFINED / ASSUMPTION | Finalized owner-approved interface |
| WORE | PROPOSED | Final run/step/action schema and real runtime adapter |
| TOME | UNDEFINED / ASSUMPTION | Finalized owner-approved interface |
| SREM | PROPOSED | Final notification lifecycle/event schema and delivery adapter |
| BREM | UNDEFINED / ASSUMPTION | Finalized owner-approved interface |
| DREM | UNDEFINED / ASSUMPTION | Finalized owner-approved interface |
| SRE | UNDEFINED / ASSUMPTION | Finalized owner-approved interface |
| AASF PDP/admin MFA | CODE INTERFACE EXISTS | Non-production AASF endpoint, identity/MFA provider and allow/deny/outage evidence |
| UMCS Vault | LOCAL ADAPTER EXISTS | Non-production Supabase Vault, service-role scope, rotation and recovery test |
| CIMS feeds | PROPOSED/PARTIAL | CIMS provider IDs, signed notifications, terms/advisory feeds and owner adapter |
| Redis/mTLS | ADAPTER PORTS EXIST | Shared Redis deployment, certificate authority, peer identity and replay tests |
| RAG vector store | PORT EXISTS | Owner-selected vector database and tenant/document ACL query enforcement evidence |
| AV/reputation/quarantine | ADAPTER PORTS EXIST | Supported scanner, reputation source, private object store and release workflow |
| PostgreSQL/Supabase | MIGRATIONS GENERATED ONLY | Disposable non-production DB to verify RLS, grants, triggers, retention, advisory locks and hash chain |

## S1–S10

The dedicated Prompt 12 `RedTeamRunner` registry still records 42 `NOT_RUN` probes. Do not change them to PASS based on unit tests or fake adapters. Run them only after the owner interfaces above are finalized and concrete adapters are supplied. Local tests are supporting component evidence, not cross-architecture conformance proof.

## Safety

- Final security recommendation: **B — NOT READY FOR PILOT**.
- No legal compliance or absolute security claim is made.
- No AISL SQL migration has been applied.
- Do not run migrations until the migration graph and generated SQL are reviewed and explicitly approved.
