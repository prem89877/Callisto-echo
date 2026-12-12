# Prompt 6 — Manual Checklist (DEFERRED)

**DO NOT EXECUTE BEFORE PROMPT 14**

**All manual checks below must be performed only after Prompt 14 implementation is complete and the full AISL architecture has been assembled.** Do not treat this Prompt 6 delivery as a request to apply migrations, change live Supabase settings, enable production enforcement, or run manual integration checks now.

## Deferred manual checks — run after Prompt 14

- [ ] Review the final Shared Contracts and reconcile the AISL security-signal envelope with the authoritative field names/version. Do not add speculative fields before that review.
- [ ] Confirm the deployed AASF execution gateway loads trusted persisted user grants, agent identity, delegated identity, resource ownership, permission scope and approval state.
- [ ] Confirm all AISL-controlled execution/release paths invoke the PEP and cannot bypass it.
- [ ] Confirm AASF remains the only PDP; verify AISL has no independent permission-grant or authorization path.
- [ ] Apply migration `20261210_0012_aisl_policy_audit.py` to a non-production database first; verify RLS and service-role-only access.
- [ ] Configure a dedicated 32-byte-or-longer context-hash HMAC key in the approved secret manager (never in Git or client config).
- [ ] Verify audit rows contain keyed context hashes/IDs/policy metadata only and never raw prompts, raw tool arguments, credentials or sensitive values.
- [ ] Verify Git policy change review, policy-version increment and regression-test gates in the deployment workflow.
- [ ] Verify AASF denial, approval-required, clarification-required, unknown outcome and unavailable response all fail closed.
- [ ] Verify AISL block/quarantine/unknown and restrictive taint cannot be overridden by AASF PERMIT.
- [ ] Verify sensitive execution revalidates user, agent/delegated identity, resource and action immediately before execution.
- [ ] Verify AISL cache expiry and context-key separation; verify AASF authorization decisions are never cached.
- [ ] Run end-to-end staging tests across the completed AISL/AASF/WORE/NEIA/CIMS architecture.
- [ ] Only after all staging evidence is reviewed, decide separately whether any production migration or rollout is approved.

**Status:** Deferred by design until Prompt 14 completion. No item above is marked complete in this delivery.
