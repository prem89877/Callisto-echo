# Prompt 13 — Implementation Report (reviewed and corrected)

## Fixed in this review
Integration
- `ingress.py` imported a non-existent `app.aisl.persistence`, built the Prompt 3 assessment with wrong fields (crash on a benign turn with `conversation_id`) and added a second jailbreak engine. Restored to the project version; `jailbreak_compat.py` removed.
- `aisl/__init__.py` had again dropped four Prompt 10 exports.
- Migration 0016 ran PostgreSQL-only statements on SQLite and assumed Supabase roles exist.
- `test_migrations.py` still expected head 0013.
- Checklist had been cut from the full project checklist to 26 lines.

Model security
- Suspended models could be revalidated; rejected models could pass without regression.
- Re-registration erased vulnerability findings; unrecognised severities passed.
- Classifier version evidence could be silently replaced.

Policy and contracts
- Authors could mark a change low-impact and approve it alone.
- Emergency "restrict only" updates could loosen thresholds and deny lists.
- `restrictions["_all"]` was never applied; a restriction entry could replace the default deny.
- A truthy non-boolean gate reply counted as approval; agent principals were not refused.
- Rollback could target the current version itself.
- Contract migrations could map BLOCK to ALLOW.
- Checked-in policy files did not match the Git store layout or carry checksums.

## Deliverables
- Model security registry: `supply_chain.py`
- Policy management: `policy_management.py`; contracts: `shared_contracts.py`
- API contracts: `PROMPT13_MODEL_SUPPLY_CHAIN_POLICY.md`
- Database: migration 0016 (six `aisl_*` tables) and two ORM model files
- Git policies: `policies/versions/<environment>/`
- Modified files: `FILES-CHANGED-PROMPT13.txt`

## Test evidence
32 Prompt 13 tests and 24 Prompt 12 tests passed, using Python 3.12 with a minimal pytest stand-in and
`app/aisl/__init__.py` skipped (pytest, pydantic, SQLAlchemy and Alembic unavailable, no network).
NOT run: migration tests, SQL generation, ORM import, persistence adapters, app startup, full suite.

- PASS `test_hosted_model_is_validated_without_claiming_weight_verification`
- PASS `test_self_hosted_artifact_digest_must_match`
- PASS `test_model_version_and_terms_change_require_review_and_regression`
- PASS `test_configuration_tampering_and_dependency_vulnerability_fail_closed`
- PASS `test_dependency_scanner_uses_versioned_advisory_feed`
- PASS `test_classifier_requires_evaluation_metadata_and_valid_metrics`
- PASS `test_fallback_requires_same_security_validation`
- PASS `test_policy_lifecycle_requires_aasf_admin_gate_and_two_person_high_impact`
- PASS `test_policy_git_integrity_validation_conflict_and_rollback`
- PASS `test_policy_validation_rejects_unknown_categories_and_conflicts`
- PASS `test_emergency_policy_update_can_only_add_restrictions`
- PASS `test_policy_evaluator_only_adds_restrictions_and_never_authorizes`
- PASS `test_shared_outcomes_unknown_version_and_quarantine_semantics`
- PASS `test_registration_never_trusts_caller_supplied_validated_status`
- PASS `test_provider_risk_and_dependency_findings_cannot_be_cleared_by_default_validation`
- PASS `test_cims_change_notification_requires_new_regression_and_keeps_history`
- PASS `test_emergency_update_cannot_remove_scoped_restrictions`
- PASS `test_policy_validator_rejects_nested_nonfinite_values_and_git_versions_are_immutable`
- PASS `test_shared_contract_explicit_compatibility_migration_and_metadata_schema`
- PASS `test_classifier_rejects_nonfinite_resource_and_latency_metrics`
- PASS `test_policy_repository_snapshots_and_returns_defensive_policy_copies`
- PASS `test_model_capability_change_requires_review_and_supply_chain_incident_suspends`
- PASS `test_suspended_model_cannot_be_revalidated_or_reregistered_out_of_suspension`
- PASS `test_reregistration_cannot_erase_dependency_findings`
- PASS `test_classifier_update_needs_history_and_version_evidence_is_immutable`
- PASS `test_agents_are_refused_even_if_gate_allows_and_denial_is_audited`
- PASS `test_author_cannot_self_approve_by_declaring_low_impact`
- PASS `test_emergency_update_cannot_weaken_other_settings`
- PASS `test_global_and_deny_restrictions_are_always_enforced`
- PASS `test_rollback_to_same_version_is_rejected`
- PASS `test_contract_migration_cannot_weaken_outcomes`
- PASS `test_checked_in_git_policies_pass_integrity_verification`

## Unresolved
- Missing from the project: `jailbreak_v1.toml`, `jailbreak_signatures_v1.toml`, `notification_dlp.py`.
- Registry, policy repository and audit are in memory; SQLAlchemy adapters only save, are not wired, and nothing reloads state after restart.
- `regression_passed` is a caller-supplied flag, not linked to actual test-run evidence.
- Existing detectors do not yet read thresholds from published policies.
- AASF admin/MFA gate, CIMS change feeds, advisory feed, classifier selection and final Shared Contracts are pending.
- No admin HTTP API.
- An earlier report mentioned a duplicate Alembic revision `0010`; the uploaded project has only one. Check your working copy with `alembic heads`.
