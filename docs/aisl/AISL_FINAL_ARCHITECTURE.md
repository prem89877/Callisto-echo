# AISL Final Architecture — Prompt 14

```mermaid
flowchart TD
    subgraph Sources[Untrusted / External Sources]
      USER[User Input]
      NEIA[NEIA Capture + Compact IR\nPROPOSED adapter]
      TOOL[Tool / WORE Run-Step\nPROPOSED owner runtime]
      MEMORY[UMCS Memory / RAG]
      AGENT[Inter-agent Messages]
    end

    subgraph AISL[AISL — Security Signals Only]
      INGRESS[Ingress + Provenance + Taint]
      DETECT[Deterministic Injection / Jailbreak / DLP]
      CONTEXT[Context Isolation + Compact IR Boundary]
      TOOLSEC[Tool / URL / File / Malware Security]
      MEMORYSEC[Memory / RAG Screening]
      AGENTSEC[Agent / Abuse / Execution Guards]
      SUPPLY[Model Supply Chain + AISL Policy Registry]
      AGG[Most-Restrictive Signal Aggregator]
      EVENTS[PostgreSQL Security Events / Alerts]
      INCIDENT[Incident Coordinator + Encrypted Evidence]
    end

    AASF[AASF — Sole Final PDP]
    OWNER[Owner Execution / Storage Services\nWORE · UMCS · CIMS · SREM]
    PLANNER[Planner / Model Runtime]

    USER --> INGRESS
    NEIA --> INGRESS
    TOOL --> INGRESS
    MEMORY --> MEMORYSEC
    AGENT --> AGENTSEC
    INGRESS --> DETECT
    INGRESS --> CONTEXT
    DETECT --> AGG
    CONTEXT --> AGG
    TOOLSEC --> AGG
    MEMORYSEC --> AGG
    AGENTSEC --> AGG
    SUPPLY --> AGG
    AGG -->|SECURITY_SIGNAL only| AASF
    AASF -->|Permit / Deny / Approval| OWNER
    CONTEXT -->|Tainted data-only segment| PLANNER
    AGG --> EVENTS
    EVENTS --> INCIDENT
    INCIDENT -->|Containment/recovery request| AASF
    AASF --> OWNER
```

## Boundary rules

- AISL never creates an authorization decision.
- AASF alone decides whether an action is permitted.
- Taint and provenance survive derivation; summarization is not sanitization.
- NEIA owns browser capture and compact IR creation; AISL inspects and labels it.
- UMCS owns memory and sensitive Vault persistence.
- CIMS owns model/provider registry, provider credentials and quota state.
- WORE owns workflow state and checkpoint transitions.
- SREM owns notification delivery/lifecycle.
- PostgreSQL is the MVP security-event system of record; OTel is optional metadata-only export.
- Undefined architecture contracts remain explicitly `UNDEFINED / ASSUMPTION` until their owners provide the authoritative interface.
