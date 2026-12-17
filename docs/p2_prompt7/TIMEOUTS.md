# Timeouts (approved 17 Dec 2026; engineering starting values, not measured)

Settings are in `app/core/config.py`; each must be a positive, finite number.

| Call | Setting | Seconds | Status |
|---|---|---|---|
| AISL inspection, `POST /aasf/decisions` | `aisl_inspection_timeout_seconds` | 5 | Wired; timeout gives 503 `aisl_unavailable` |
| UMCS retrieval read | `umcs_retrieval_default_timeout_seconds` (existing) | 5 | Already wired, same value |
| AASF decision | `aasf_decision_timeout_seconds` | 5 | Not wired |
| UMCS checkpoint | `umcs_checkpoint_timeout_seconds` | 5 | Not wired (no checkpoint write path) |
| CIMS model call | `cims_model_timeout_seconds` | 60 | Not wired |
| SWIRE page retrieval | `swire_page_timeout_seconds` | 30 | Not wired |
| NEIA page retrieval | `neia_page_timeout_seconds` | 30 | Not wired |
| Source verification lookup | `source_verification_timeout_seconds` | 15 | Not wired |
| BBPS call | `bbps_call_timeout_seconds` | none | Not wired (BBPS inactive) |

Changing a "Not wired" setting has no effect.

## Conflicts with timeouts that already existed (left unchanged)
| Where | Existing | Approved |
|---|---|---|
| `umcs/task_recovery.py` `port_timeout` (TOME/WORE reads, memory retrieval) | 10 | 5 |
| `aisl/policy_enforcement.py`, `memory_security.py`, `rag_security.py` external ports | 10 | 5 |
| `aisl/quarantine.py` AASF call | 15 | 5 |
| `umcs/extraction.py` `external_timeout_seconds` (AISL, AASF) | 10 | 5 |
| `cims/ai_gateway.py` `timeout_seconds` | 30 | 60 |
| `swire/engine.py` `timeout` | 20 | 30 |
| `neia/bridge.py`, `neia/wiring.py` request / action | 120 / 600 | 30 |
| `verification/engine.py` `timeout` | 10 | 15 |

`task_recovery.verify_timeout` is already 5. CIMS embedding calls keep their own 30 s limit.

A timeout after an external dispatch stays UNKNOWN: reconcile, never auto-retry.
