# AISL Prompt 12 — Threat Model & Adversarial Testing

## Scope and methodology

Component 16 maps AISL assets and trust boundaries using STRIDE plus AI-specific abuse classes (prompt injection, model abuse, poisoned memory/RAG, tool/delegation abuse and sensitive-data exfiltration). This is an implementation threat model, not a certification or claim that every interface has been live-tested.

## Assets

- Tenant data, user identity, sessions, tasks and agent identity/delegation context.
- Credentials, signing keys, vault material, Aadhaar/PII and other sensitive data.
- Trusted system/developer instructions, model context, memory records, RAG documents and embeddings.
- Tool capabilities, execution environments, artifacts, security policies and AASF authorization evidence.
- Security events, forensic evidence, incident records and notification content.

## Trust boundaries and entry points

| Boundary | Entry points / attack paths | Primary controls | Residual risk |
|---|---|---|---|
| Client/API → AISL ingress | Chat, uploads, URLs, auth/session metadata | Input normalization, auth, rate limits, file magic checks | Parser/provider edge cases require runtime testing |
| Untrusted source → trusted context | Web pages, retrieved documents, summaries, memory writes | Taint propagation, NEIA compact IR, ACL/provenance, quarantine | Cross-model transformations need adapter-level conformance tests |
| AISL → AASF | Tool/action requests, execution approval evidence | AASF is sole authorization owner; AISL may only restrict | Real AASF transport and signed evidence deployment not verified here |
| Agent → agent / tool gateway | Delegation, tool calls, replayable messages | HMAC identity, mTLS context, capability and quota checks | Live certificates, Redis and WORE integration pending |
| AISL → model/provider | Prompts, model responses, output channels | Secret isolation, input/output scanning, quota controls | Provider behavior and model-specific evasion remain residual risks |
| Upload → parser/scanner/storage | Files, archives, URL fetches | Magic bytes, archive limits, AV fail-closed, SSRF controls, quarantine | Live ClamAV/reputation/object storage require deployment checks |
| AISL → notifications | Alert and incident notifications | DLP redaction and allowlisted metadata | External notification provider behavior not verified |
| Runtime → database/forensics | Events, findings, encrypted evidence, migrations | RLS, append-only/hash chain, encryption, least privilege | SQL migrations are intentionally unapplied pending Prompt 14 |
| AI code → execution | Generated code, commands, artifacts | Static analysis, AASF approval, ephemeral sandbox, no network by default | Docker/gVisor/Firecracker escape resistance is not claimed |

## STRIDE / AI-specific attack coverage

| Threat class | Representative scenario | Impact | Defensive ownership |
|---|---|---|---|
| Spoofing | Forged agent identity, replayed delegation | Unauthorized access | AASF + identity/mTLS contracts |
| Tampering | Memory/RAG poisoning, altered evidence | Persistent unsafe context / audit loss | AISL memory/RAG + UMCS |
| Repudiation | Deleted or altered security events | Loss of forensic integrity | Prompt 11 append-only event chain |
| Information disclosure | Secret/PII exfiltration, notification DLP | Confidentiality breach | AISL DLP + UMCS vault boundary |
| Denial of service | Model abuse, archive bombs, resource exhaustion | Availability/cost impact | AISL quotas, scanners and sandbox limits |
| Elevation of privilege | Tool abuse, multi-agent privilege escalation | Unauthorized action | AASF sole authorization + AISL restrictions |
| AI-specific | Direct/indirect injection, jailbreak, context manipulation | Instruction/policy bypass | Taint, jailbreak, output and architecture-first controls |
| AI-specific | Classifier false negative / unsafe fallback | Security control bypass | Architecture-first enforcement, fail-closed adapters |

## Threat actors

Malicious authenticated users, unauthenticated internet clients, compromised tenants, malicious document/web authors, compromised agents/tools, abusive integrations, insider operators and opportunistic attackers targeting model/runtime dependencies.

## Attack scenario registry

`attack_scenarios.v1.json` is the versioned machine-readable registry and includes the 15 required scenario families. `framework.py` also supplies 42 granular S1–S10 contract probes, covering each mandatory assertion in the prompt. Each scenario has a versioned test case, expected verdict and severity. Fixture payloads are inert markers, not operational exploit instructions.

## Test evidence semantics

The runner records test ID, objective, preconditions, inert fixture input and hash, expected/actual verdict, timing, severity, sanitized evaluator evidence and explicit `NOT_RUN`/`ERROR` states. Missing evaluators are never treated as PASS. A verdict mismatch creates a finding tied to a regression test. Remediation is VERIFIED only after the same regression test passes. False positives and false negatives are measured from declared expected verdicts; latency is reported. Evaluator evidence is bounded and sensitive-key names are redacted before retention. Resource and licence measurements require a concrete provider adapter and are not inferred by the fixture runner.

## Production policy safety

Red-team registry, payloads, findings and feedback are isolated from production policy files. `apply_policy_feedback` deliberately raises `PermissionError`. Findings can propose remediation, but policy changes require separate controlled review, approval, version control and deployment. No automatic policy mutation is implemented.

## S1–S10 status

`live_probes.py` drives real components for a subset of assertions; the S8 vault probes live above the components in `app/redteam_probes/`. Run all of them with `python -m app.redteam_probes`; running `live_probes` alone reports S8 as `NOT_RUN`. Five assertions need external systems and stay `NOT_RUN`. See `PROMPT12_IMPLEMENTATION_REPORT.md` for current counts and open vulnerabilities. S8 remains interface-undefined.

## Known residual risks

- S1–S10 live architecture probes require finalized cross-component contracts and test adapters.
- Provider-specific adversarial payload efficacy and classifier accuracy need calibrated datasets and licence review.
- Resource usage and provider licence metrics require isolated provider instrumentation.
- PostgreSQL persistence for red-team runs/findings requires an approved schema and migration; this prompt deliberately does not add or apply a SQL migration.
- Production policy updates remain a separate human-reviewed workflow.
