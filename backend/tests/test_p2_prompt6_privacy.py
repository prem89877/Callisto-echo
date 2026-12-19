"""Prompt 6 privacy tests (a)-(d) plus evidence-record hygiene."""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from pathlib import Path

import pytest

from app.cims import ai_gateway as gw
from app.cims.usage_aggregation import aggregate_task_usage, make_usage_record
from app.language.contracts import InputMode
from app.reliability.token_policy import TaskComplexity, select_processing_profile
from app.security import audit
from app.security.audit_envelope import build_envelope, to_security_audit_event_kwargs
from tests.iare_fakes import say
from tests.p2_prompt6_evidence import build_evidence_record

pytestmark = pytest.mark.p2_case(
    suite="privacy",
    requirement_id="P6-PRIVACY",
    fixture_version="1",
    provider_validation="NOT_APPLICABLE",
)
ENVELOPE = dict(
    task_id="task:t1",
    execution_id="run_1",
    correlation_id="corr-1",
    user_reference="user:u1",
    component="WORE",
    actor="system:wore",
    source_architecture="WORE",
    outcome="success",
)


def test_a_mapper_output_has_no_forbidden_keys_and_details_are_redacted():
    env = build_envelope(event_type="request_received", **ENVELOPE)
    kwargs = to_security_audit_event_kwargs(env, user_id=uuid.uuid4())
    text = json.dumps(kwargs["details"], default=str).lower()
    for fragment in ("password", "secret", "api_key", "otp", "cookie", "authorization"):
        assert fragment not in text


def test_b_failing_audit_write_logs_only_action_and_fixed_codes(caplog):
    caplog.set_level(logging.DEBUG)
    secret = "super-secret-value-123"
    result = asyncio.run(
        audit.record_access(
            None,
            user_id=uuid.uuid4(),
            action="task.read",
            resource_type="task",
            resource_id=secret,
            outcome="success",
            details={"note": secret},
        )
    )
    assert result is False
    assert "task.read" in caplog.text
    assert secret not in caplog.text
    assert "Traceback" not in caplog.text


def test_c_usage_records_contain_no_prompt_or_response_body():
    meta = gw.UsageMetadata(
        **{
            k: v
            for k, v in {
                "request_id": "r",
                "provider_id": "p",
                "model_id": "m",
                "estimated_cost_usd": None,
                "latency_ms": 5,
                "error_code": None,
                "usage": gw.Usage(1, 1, 2),
            }.items()
            if k in gw.UsageMetadata.__dataclass_fields__
        }
    )
    record = make_usage_record(
        meta,
        task_id="t",
        execution_id="e",
        attempt=1,
        task_class="simple_extraction",
        privacy_tier="standard",
        is_retry=False,
        outcome="success",
        token_source="provider_measured",
    )
    aggregated = {str(k): v for k, v in aggregate_task_usage([record]).items()}
    summary = json.dumps(aggregated, default=str).lower()
    for word in ("prompt", "response_body", "messages", "api_key", "authorization"):
        assert word not in summary


def test_d_simple_profile_voice_tasks_still_preserve_original_utterance():
    profile = select_processing_profile(TaskComplexity.SIMPLE)
    assert profile.preserve_original_utterance is True
    voice = say("flight cancel mat karo", mode=InputMode.VOICE, confidence=0.8)
    assert len(voice.sha256) == 64  # the original utterance is referenced by hash, not rewritten


def test_evidence_record_has_fixed_fields_only():
    record = build_evidence_record(
        test_id="t::x",
        suite="s",
        case_id="c",
        requirement_id="r",
        fixture_version="1",
        result="FAIL",
        provider_validation="SYNTHETIC",
        failure_code="AssertionError",
    )
    assert set(record) == {
        "test_id",
        "suite",
        "case_id",
        "requirement_id",
        "environment",
        "fixture_version",
        "execution_timestamp",
        "result",
        "assertions",
        "artifact_references",
        "redacted_failure_code",
        "provider_validation",
        "operator_or_ci_run_reference",
    }
    schema = json.loads(
        (
            Path(__file__).resolve().parents[2] / "docs/p2_prompt6/test_evidence.schema.json"
        ).read_text(encoding="utf-8")
    )
    assert set(record) == set(schema["required"]) and schema["additionalProperties"] is False
