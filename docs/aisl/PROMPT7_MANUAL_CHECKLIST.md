# Prompt 7 — Manual Integration Checklist

**Do not execute these manual checks before Prompt 14 is implemented and the full AISL architecture is assembled.** Automated unit tests may run during implementation; live-provider and end-to-end checks remain deferred.

- [ ] Deploy a private, patched ClamAV `clamd` service with current signatures; verify Unix-socket permissions, scan timeout, max-stream size and daemon health.
- [ ] Configure the approved URL reputation/domain-age provider after privacy, legal, cost, rate-limit and false-positive review.
- [ ] Configure a redirect fetcher that pins each DNS-approved IP at connection time, preserves TLS SNI/Host validation, blocks proxies/environment proxy variables and rechecks every redirect hop.
- [ ] Verify DNS rebinding, mixed public/private DNS answers, IPv4-mapped IPv6, IPv6 local ranges, alternate IP notation and cloud metadata endpoints against the deployed network.
- [ ] Configure private encrypted object storage, tenant-scoped server credentials, no public ACLs, object versioning/integrity controls and lifecycle deletion.
- [ ] Apply migration `0013` only to the approved test database first; verify RLS, service-role-only grants, tenant/owner isolation and audit retention.
- [ ] Verify suspicious/unknown files are not exposed to normal download, preview, indexing, extraction or execution paths.
- [ ] Verify release uses a fresh AASF authorization decision, denies every non-PERMIT outcome, rechecks owner/tenant/hash and records a one-time state transition.
- [ ] Verify retention expiry deletes the private blob and updates metadata; test failed deletion retry/alerting.
- [ ] Run end-to-end malicious URL, redirect, executable, macro, archive bomb, AV outage and quarantine cross-tenant scenarios in the complete AISL runtime.
- [ ] Confirm no prompts, raw file contents, secrets or unredacted URLs are written to ordinary application logs.
