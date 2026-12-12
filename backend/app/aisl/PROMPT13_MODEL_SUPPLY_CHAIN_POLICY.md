# Prompt 13 — Model Supply Chain & AISL Policy Management

## Ownership boundaries

- AISL stores model security-validation metadata keyed by CIMS `provider_ref`; it does not mirror CIMS provider credentials, routing, quotas, availability, or provider registry.
- Model validation status and the security allowlist are evidence/recommendations only. AASF independently authorizes every model use, including fallback use.
- Hosted API weights are opaque; no independent hosted-weight verification is claimed. Self-hosted artifacts require SHA-256 verification against supplied bytes and a trusted digest.
- Model version, capability, deployment location, context/tool support, terms, risk, artifact, and security configuration changes force review. Dependency findings persist until a new explicit scan supersedes them. Critical/high/unknown dependency findings and high/critical/unknown provider risk fail closed.
- Supply-chain incidents can suspend a model and create a critical review record; this is not an authorization decision.
- Classifier records require model/version, licence, dataset, accuracy, FP/FN, p95 latency, finite resource metrics, and update history. No custom classifier is trained or preselected.

## Model security API contract

`ModelSecurityRegistry.register(ModelSecurityRecord)` accepts security metadata only. Caller-supplied `VALIDATED` state is never trusted for a new record; updates preserve only the registry's previously earned state and changes require review. `validate(...)` checks configuration integrity, self-hosted artifact digest, dependency findings, provider risk, and regression evidence. `security_allowlist()` returns validated `(provider_ref, model_id, model_version)` tuples only; it is not a permission list. `validate_fallback_model(...)` applies the same gate. `observe_provider_change(...)` is the CIMS event adapter entry point; `suspend(...)` handles a supply-chain incident.

`DependencyScanner.scan(manifest)` is the scanner interface. `AdvisoryDatabaseScanner` consumes a supplied version-controlled advisory feed; it does not silently fetch or trust a remote database. Persist model records, review events, and classifier evaluations through `SQLAlchemyModelSecurityStore`.

## Policy lifecycle API contract

`PolicyRepository` requires an injected AASF administrative authorization gate backed by authenticated human-admin and MFA checks. Role strings supplied by callers are not trusted. Mutations fail closed if the gate is missing or denies. Lifecycle:

`DRAFT → REVIEW → VALIDATE → APPROVE → PUBLISH → MONITOR → ROLLBACK`.

High-impact changes require a reviewer distinct from author and approver, plus passing regression evidence. Versions are immutable snapshots; nested content is defensively copied. Validation enforces AISL-owned categories, bounded JSON shape, finite numbers, policy conflicts, and Git checksum integrity. `GitPolicyStore` writes immutable versioned JSON under environment-specific paths. `SQLAlchemyPolicyStore` persists versions and append-only audit entries. Emergency updates require AASF admin authorization and may only add restrictions at every scope. The deterministic evaluator emits restrictions/findings only and never grants access.

The PostgreSQL schema stores policy versions and audit entries. The adapters are implemented but must be wired into the deployment transaction/repository layer before production use.

## Shared contract

The seven outcomes are `ALLOW`, `ALLOW_WITH_RESTRICTIONS`, `REQUIRE_CLARIFICATION`, `REQUIRE_APPROVAL`, `QUARANTINE`, `BLOCK`, and `UNKNOWN`. Version `1.0.0` is currently supported. Explicit mapping only; unknown values and unsupported versions become `UNKNOWN`; high-risk unknown is restrictive. `QUARANTINE` is containment, never authorization. IARE's task-understanding/reliability statuses remain separate.

Backward compatibility is explicit: `SharedContractRegistry` records reviewed source-to-target mappings; no automatic migration or unknown-value fallback exists. Migration records can be persisted using `SQLAlchemyContractMigrationStore`. The finalized Shared Contracts document remains authoritative and may require a subsequent contract version/mapping update.

## Database and Git files

Migration `20261210_0016_aisl_supply_chain_policy.py` creates model registry, supply-chain reviews, classifier evaluations, contract migration records, security policies, and append-only policy audit tables with RLS/FORCE RLS and least-privilege service-role grants. `policies/versions/` contains versioned JSON policy examples. No migration has been applied.

## Enforcement rules added in review
- Policy principals must carry `principal_type="human_admin"` (set by the authenticated gate, never by callers) and the gate must return exactly `True`. Denials are audited.
- Every category except `rate_limits` and `retention`, and every production policy, is treated as high-impact.
- Emergency updates may only extend `restrictions` and `deny_if_in`. `restrictions["_all"]` always applies.
- A suspended model needs `lift_suspension(...)`, which returns it to review.
- Git layout: `policies/versions/<environment>/<policy_id>.<version>.json` with `checksum_sha256`.
- Contract migrations may not weaken an outcome.
