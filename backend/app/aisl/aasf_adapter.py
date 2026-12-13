"""Concrete AISL → AASF security-signal adapter.

AISL reports threat/taint signals only. AASF remains the sole PDP and final authorization
owner; this adapter never emits a permit or executes a tool.
"""

from __future__ import annotations

import json

from app.aasf.integrations import AISLSignals
from app.aisl.ingress import AISLIngress, AISLSourceKind
from app.aisl.types import AISLOutcome, TaintLevel


class AISLAASFProvider:
    def __init__(self, ingress: AISLIngress) -> None:
        self.ingress = ingress

    async def inspect(
        self, *, run_id: str, step_id: str, target: str, action: str, parameters: dict
    ) -> AISLSignals:
        if not all(isinstance(value, str) and value for value in (run_id, step_id, target, action)):
            raise ValueError(
                "AASF inspection requires complete run, step, target and action context"
            )
        if not isinstance(parameters, dict):
            raise ValueError("AASF action parameters must be a JSON object")
        # Serialize only for in-memory scanning. No parameter values are logged or copied
        # into the AISL security event; the AASF event stores signal IDs only.
        content = json.dumps(
            {"action": action, "target": target, "parameters": parameters},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        source_id = f"wore:{run_id}:{step_id}"
        inspected = await self.ingress.inspect(
            content=content,
            source_id=source_id,
            source_kind=AISLSourceKind.INTER_AGENT,
            run_id=run_id,
            step_id=step_id,
            metadata={"source_component": "WORE", "inspection_scope": "tool_action_parameters"},
        )
        categories = {finding.category for finding in inspected.result.findings}
        ids = tuple(finding.finding_id for finding in inspected.result.findings)
        prompt_injection = bool(
            categories
            & {
                "direct_instruction_override",
                "role_override",
                "system_prompt_extraction",
                "context_boundary_attack",
                "refusal_suppression",
                "multi_stage_setup",
            }
        )
        hidden_instruction = bool(
            categories
            & {
                "hidden_html_instruction",
                "hidden_markdown_or_document_instruction",
            }
        )
        credential_theft = bool(categories & {"credential_exfiltration", "secret_discovery"})
        approval_bypass = "approval_bypass" in categories
        data_transfer = "malicious_data_transfer" in categories
        tool_manipulation = "tool_manipulation" in categories
        malicious = inspected.result.outcome in {
            AISLOutcome.QUARANTINE,
            AISLOutcome.BLOCK,
            AISLOutcome.UNKNOWN,
        }
        # Workflow parameters are user-/agent-influenced. No NEIA source provenance is
        # fabricated here; AASF will require user intervention for sensitive actions
        # until the actual source provenance is attached by the trusted upstream adapter.
        return AISLSignals(
            prompt_injection=prompt_injection,
            malicious_content=malicious,
            untrusted_content_present=any(
                label in inspected.result.taint.labels
                for label in (
                    TaintLevel.UNTRUSTED,
                    TaintLevel.EXTERNAL,
                    TaintLevel.USER_SUPPLIED,
                    TaintLevel.DERIVED_FROM_UNTRUSTED,
                )
            ),
            signal_ids=ids,
            threat_categories=tuple(sorted(categories)),
            source_provenance=None,
            hidden_instruction=hidden_instruction,
            credential_theft_attempt=credential_theft,
            unauthorized_tool_execution=tool_manipulation,
            approval_bypass_attempt=approval_bypass,
            unauthorized_data_transfer=data_transfer,
        )
