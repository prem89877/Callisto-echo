# Future real-world test plan (PLAN ONLY — nothing here has been run)

Every case below is **NOT_RUN** with `provider_validation = REAL_AUTHORIZED`. No result in this file may be changed to PASS without a real, authorized execution and its evidence record (`docs/p2_prompt6/test_evidence.schema.json`).

## Preconditions (all required before any case starts)

| Area | Requirement |
|---|---|
| Provider permissions | Written authorization from the provider/partner for the specific cases, accounts and time window |
| Test-account availability | Provider-issued test or sandbox accounts; never a customer's or a production financial account |
| Authorized browser/API access | Only access the provider's terms allow; credentials held in the approved secret store, never in fixtures |
| Transaction restrictions | Limits, biller list and capabilities come from the signed partner contract; none are assumed here |
| Human approval | A named human approves each case immediately before it runs; AASF approval bound to the exact action fingerprint |
| Audit requirements | Every step emits an audit envelope with task/execution/correlation IDs; no raw credentials or payloads |
| Rollback / reconciliation | Written procedure per case; unknown outcomes are reconciled with the provider before any retry |
| Evidence collection | One schema-valid record per case; redacted failure codes only; artifacts referenced by opaque ID |
| Provider limitations | Record every provider limitation observed; do not work around it |

**Hard rule:** never bypass CAPTCHA, MFA, provider terms of service or regulatory controls. If a control blocks a case, record the case as BLOCKED.

## Cases

| Case ID | Description | Result | provider_validation |
|---|---|---|---|
| RW-BBPS-001 | Bill fetch through an authorized partner test account | NOT_RUN | REAL_AUTHORIZED |
| RW-BBPS-002 | Payment initiation with approval and idempotency in partner sandbox | NOT_RUN | REAL_AUTHORIZED |
| RW-BBPS-003 | Status reconciliation after a simulated timeout | NOT_RUN | REAL_AUTHORIZED |
| RW-BBPS-004 | Duplicate initiation refused by the duplicate guard | NOT_RUN | REAL_AUTHORIZED |
| RW-BBPS-005 | Refund/complaint only if the partner explicitly grants the capability | NOT_RUN | REAL_AUTHORIZED |
| RW-LLM-001 | Provider usage metadata and cost fields against real provider responses | NOT_RUN | REAL_AUTHORIZED |
| RW-LLM-002 | Provider outage and rate-limit behaviour | NOT_RUN | REAL_AUTHORIZED |
| RW-BROWSER-001 | Authorized browser read-only status check on a provider test account | NOT_RUN | REAL_AUTHORIZED |
| RW-STT-001 | Real STT engine transcripts for Hindi/English/Hinglish test speakers (consenting) | NOT_RUN | REAL_AUTHORIZED |
| RW-AUDIT-001 | Envelope producer wiring end to end on a PostgreSQL test database with RLS | NOT_RUN | REAL_AUTHORIZED |
| RW-INTENT-001 | Multiple-bookings disambiguation against a real CCTDE booking lookup (authorized test account) | NOT_RUN | REAL_AUTHORIZED |
| RW-INTENT-002 | Already-completed task detection from real UMCS task history | NOT_RUN | REAL_AUTHORIZED |
| RW-INTENT-003 | Context-dependent references ("usi ko cancel karo") resolved through the real planner and UMCS context | NOT_RUN | REAL_AUTHORIZED |
| RW-STT-002 | Spoken similar-sounding amounts ("fifty or fifteen") with real STT confidence on consenting speakers | NOT_RUN | REAL_AUTHORIZED |
