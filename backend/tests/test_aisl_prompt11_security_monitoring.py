import base64
import os
from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app.aisl.security_monitoring import (
    ForensicCipher,
    IncidentAdapters,
    IncidentAssessment,
    IncidentStatus,
    PostgresAISLEventSink,
    PostgreSQLUnavailable,
    Priority,
    SecurityEventInput,
    Severity,
    advance_incident_status,
    classify_priority,
    decrypt_forensic_evidence,
    evaluate_detection_rules,
    execute_incident_action,
    monitoring_metrics,
    open_incident,
    record_detection_review,
    record_security_event,
    safe_record_event,
    store_forensic_evidence,
    verify_event_chain,
)
from app.db.base import Base
from app.db.models.aisl_security_monitoring import (
    AislIncidentAction,
    AislSecurityAlert,
    AislSecurityIncident,
    AislSecurityReview,
)


@pytest_asyncio.fixture
async def db():
    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    factory = async_sessionmaker(engine, expire_on_commit=False)
    yield factory
    await engine.dispose()


@pytest.mark.asyncio
async def test_event_required_fields_and_missing_rejected():
    with pytest.raises(ValueError):
        SecurityEventInput(
            source_component="", threat_type="X", severity="HIGH", action_taken="blocked"
        ).validate()
    with pytest.raises(ValueError):
        SecurityEventInput(
            source_component="AISL",
            threat_type="X",
            severity="HIGH",
            action_taken="blocked",
            occurred_at=datetime.now(),
        ).validate()


@pytest.mark.asyncio
async def test_event_persistence_and_hash_chain(db):
    async with db() as s:
        event = await record_security_event(
            s,
            SecurityEventInput(
                source_component="AISL",
                threat_type="PROMPT_INJECTION",
                severity=Severity.HIGH,
                action_taken="blocked",
                tenant_id="t-1",
            ),
        )
        await s.commit()
        assert event.event_hash and await verify_event_chain(s, "t-1")


@pytest.mark.asyncio
async def test_event_redacts_secret_fields_and_aadhaar(db):
    async with db() as s:
        event = await record_security_event(
            s,
            SecurityEventInput(
                source_component="AISL",
                threat_type="DLP",
                severity="HIGH",
                action_taken="redacted",
                safe_attributes={
                    "api_token": "abc",
                    "note": "Aadhaar 1234 5678 9012",
                    "raw_prompt": "ignore rules",
                },
            ),
        )
        await s.commit()
        assert "api_token" not in event.safe_attributes and "note" not in event.safe_attributes


@pytest.mark.asyncio
async def test_tamper_evident_chain_detects_mutation(db):
    async with db() as s:
        e = await record_security_event(
            s,
            SecurityEventInput(
                source_component="AISL",
                threat_type="X",
                severity="LOW",
                action_taken="logged",
                tenant_id="t",
            ),
        )
        await s.commit()
        e.action_taken = "changed"
        await s.commit()
        assert not await verify_event_chain(s, "t")


@pytest.mark.asyncio
async def test_repeated_prompt_injection_creates_alert(db):
    async with db() as s:
        result = None
        for _ in range(3):
            e = await record_security_event(
                s,
                SecurityEventInput(
                    source_component="AISL",
                    threat_type="PROMPT_INJECTION",
                    severity="HIGH",
                    action_taken="blocked",
                    tenant_id="t",
                ),
            )
            result = await evaluate_detection_rules(s, e)
        await s.commit()
        assert result and result[0].severity == "P2"


@pytest.mark.asyncio
async def test_unauthorized_tool_call_alerts_on_first_event(db):
    async with db() as s:
        e = await record_security_event(
            s,
            SecurityEventInput(
                source_component="AASF",
                threat_type="UNAUTHORIZED_TOOL_CALL",
                severity="CRITICAL",
                action_taken="denied",
            ),
        )
        alerts = await evaluate_detection_rules(s, e)
        assert alerts and alerts[0].severity == "P1"


@pytest.mark.asyncio
async def test_duplicate_alert_is_deduplicated(db):
    async with db() as s:
        for _ in range(3):
            e = await record_security_event(
                s,
                SecurityEventInput(
                    source_component="AISL",
                    threat_type="PROMPT_INJECTION",
                    severity="HIGH",
                    action_taken="blocked",
                    tenant_id="t",
                ),
            )
            alerts = await evaluate_detection_rules(s, e)
        alert = alerts[0]
        assert alert.occurrence_count >= 3
        assert (
            len(
                (await s.execute(__import__("sqlalchemy").select(AislSecurityAlert)))
                .scalars()
                .all()
            )
            == 1
        )


def test_priority_assessment_p1_to_p4():
    assert classify_priority(IncidentAssessment(99, "LOW", {}, data_exposure=True)) == Priority.P1
    assert classify_priority(IncidentAssessment(85, "HIGH", {})) == Priority.P2
    assert classify_priority(IncidentAssessment(60, "MEDIUM", {})) == Priority.P3
    assert classify_priority(IncidentAssessment(20, "LOW", {})) == Priority.P4


@pytest.mark.asyncio
async def test_incident_creation_and_duplicate_open(db):
    async with db() as s:
        alert = AislSecurityAlert(
            alert_id="a",
            dedupe_key="d",
            tenant_id="t",
            threat_type="X",
            severity="P2",
            status="OPEN",
            title="title",
            summary="summary",
            event_ids=[],
            occurrence_count=1,
            first_seen_at=datetime.now(UTC),
            last_seen_at=datetime.now(UTC),
        )
        s.add(alert)
        await s.flush()
        a = IncidentAssessment(80, "HIGH", {"agents": 1}, affected_agents=("agent-1",))
        one = await open_incident(s, alert=alert, assessment=a)
        two = await open_incident(s, alert=alert, assessment=a)
        assert one.incident_id == two.incident_id


@pytest.mark.asyncio
async def test_incident_status_transitions_are_enforced(db):
    async with db() as s:
        inc = AislSecurityIncident(
            incident_id="i",
            alert_id="a",
            tenant_id=None,
            severity="P3",
            status="TRIAGE",
            threat_confidence=50,
            impact="MEDIUM",
            blast_radius={},
            affected_users=[],
            affected_agents=[],
            affected_tools=[],
            data_exposure=False,
            active_workflow_risk="LOW",
            assessment={},
            opened_at=datetime.now(UTC),
        )
        s.add(inc)
        await s.flush()
        with pytest.raises(ValueError):
            await advance_incident_status(s, inc, IncidentStatus.RECOVERING)
        await advance_incident_status(s, inc, IncidentStatus.CONTAINING)
        assert inc.status == "CONTAINING"


class FakeOwner:
    def __init__(self, status="REQUESTED"):
        self.calls = []
        self.status = status

    async def request(self, action, *, incident_id, target_ref=None):
        self.calls.append((action, incident_id, target_ref))
        return {"status": self.status, "request_ref": "req-1", "token": "do-not-store"}


@pytest.mark.asyncio
async def test_task_pause_delegates_to_aasf_and_wore(db):
    aasf, wore = FakeOwner("AUTHORIZED"), FakeOwner("ACCEPTED")
    async with db() as s:
        row = await execute_incident_action(
            s,
            incident_id="i",
            action="PAUSE_TASK",
            adapters=IncidentAdapters(aasf=aasf, wore=wore),
            target_ref="task-1",
        )
        assert aasf.calls[0][0] == "AUTHORIZE:PAUSE_TASK"
        assert wore.calls[0][0] == "PAUSE_TASK"
        assert row.owner_system == "WORE" and "token" not in row.safe_details


@pytest.mark.asyncio
async def test_memory_quarantine_delegates_to_umcs(db):
    umcs, aasf = FakeOwner("QUARANTINED"), FakeOwner("AUTHORIZED")
    async with db() as s:
        row = await execute_incident_action(
            s,
            incident_id="i",
            action="QUARANTINE_MEMORY",
            adapters=IncidentAdapters(umcs=umcs, aasf=aasf),
            target_ref="memory-ref",
        )
        assert row.owner_system == "UMCS" and umcs.calls


@pytest.mark.asyncio
async def test_credential_rotation_delegates_to_cims_after_aasf(db):
    aasf, cims = FakeOwner("AUTHORIZED"), FakeOwner("ROTATION_REQUESTED")
    async with db() as s:
        row = await execute_incident_action(
            s,
            incident_id="i",
            action="ROTATE_CREDENTIAL",
            adapters=IncidentAdapters(aasf=aasf, cims=cims),
            target_ref="credential-ref",
        )
        assert row.owner_system == "CIMS" and aasf.calls and cims.calls


@pytest.mark.asyncio
async def test_forensic_evidence_is_encrypted_and_hash_referenced(db):
    key = base64.urlsafe_b64encode(os.urandom(32)).decode()
    cipher = ForensicCipher(key, "kms-key-v1")
    async with db() as s:
        row = await store_forensic_evidence(
            s,
            incident_id="i",
            tenant_id="t",
            payload=b"forensic evidence",
            retention_days=30,
            cipher=cipher,
        )
        assert (
            row.encrypted_payload != "forensic evidence" and row.encryption_key_id == "kms-key-v1"
        )
        assert len(row.payload_sha256) == 64


@pytest.mark.asyncio
async def test_forensic_payload_size_limit(db):
    cipher = ForensicCipher(base64.urlsafe_b64encode(os.urandom(32)).decode(), "k1")
    async with db() as s:
        with pytest.raises(ValueError):
            await store_forensic_evidence(
                s,
                incident_id="i",
                tenant_id=None,
                payload=b"x" * 2_000_001,
                retention_days=1,
                cipher=cipher,
            )


@pytest.mark.asyncio
async def test_metrics_expose_reviewed_accuracy_and_counts(db):
    async with db() as s:
        for label in ("TP", "FP", "TN", "FN"):
            s.add(
                AislSecurityReview(
                    review_id=f"r-{label}",
                    threat_type="PROMPT_INJECTION",
                    review_label=label,
                    evidence_ref=f"ref:{label}",
                    reviewer_user_id="admin-1",
                    retention_expires_at=datetime.now(UTC) + timedelta(days=30),
                    created_at=datetime.now(UTC),
                )
            )
        await s.flush()
        metrics = await monitoring_metrics(s, since=datetime.now(UTC) - timedelta(days=1))
        assert metrics["false_positive_rate"] == 0.5  # FP / (FP + TN)
        assert metrics["false_negative_rate"] == 0.5  # FN / (FN + TP)
        assert metrics["alert_accuracy"] == 0.5  # (TP + TN) / total
        assert metrics["prompt_injection_detection_rate"] == 0.5


@pytest.mark.asyncio
async def test_unauthorized_tool_prevention_rate_counts_aisl_block_verdicts(db):
    async with db() as s:
        for verdict in ("BLOCK", "QUARANTINE", "ALLOW"):
            await record_security_event(
                s,
                SecurityEventInput(
                    source_component="AISL",
                    threat_type="UNAUTHORIZED_TOOL_CALL",
                    severity="HIGH",
                    action_taken="x",
                    verdict=verdict,
                ),
            )
        await s.flush()
        metrics = await monitoring_metrics(s, since=datetime.now(UTC) - timedelta(days=1))
        assert metrics["unauthorized_tool_call_prevention_rate"] == pytest.approx(2 / 3)


def test_aisl_event_without_content_ref_is_still_recorded():
    from types import SimpleNamespace

    from app.aisl.types import AISLOutcome

    ev = SimpleNamespace(
        outcome=AISLOutcome.BLOCK,
        reason_code="x",
        finding_ids=("f1",),
        source_kind="user",
        occurred_at=datetime.now(UTC).isoformat(),
        event_type="JAILBREAK_ASSESSMENT",
        run_id="r1",
        content_ref="",
        metadata={},
    )
    inp = PostgresAISLEventSink.to_input(ev)
    inp.validate()  # must not raise on empty content_ref
    assert inp.evidence_refs == ()


@pytest.mark.asyncio
async def test_postgres_failure_is_not_silently_swallowed():
    def broken_factory():
        raise RuntimeError("db unavailable")

    with pytest.raises(PostgreSQLUnavailable):
        await safe_record_event(
            broken_factory,
            SecurityEventInput(
                source_component="AISL", threat_type="X", severity="HIGH", action_taken="block"
            ),
        )


@pytest.mark.asyncio
async def test_recovery_action_uses_umcs_and_reenable_uses_wore(db):
    umcs, aasf, wore = FakeOwner(), FakeOwner("AUTHORIZED"), FakeOwner()
    async with db() as s:
        await execute_incident_action(
            s,
            incident_id="i",
            action="ROLLBACK_MEMORY",
            adapters=IncidentAdapters(umcs=umcs, aasf=aasf),
        )
        await execute_incident_action(
            s,
            incident_id="i",
            action="GRADUAL_REENABLE",
            adapters=IncidentAdapters(wore=wore, aasf=aasf),
        )
        assert umcs.calls[0][0] == "ROLLBACK_MEMORY" and wore.calls[0][0] == "GRADUAL_REENABLE"


def test_existing_aisl_event_contract_maps_without_content():
    from types import SimpleNamespace

    from app.aisl.types import AISLOutcome

    source = SimpleNamespace(
        event_type="JAILBREAK_ASSESSMENT",
        outcome=AISLOutcome.QUARANTINE,
        occurred_at=datetime.now(UTC).isoformat(),
        policy_version="p1",
        content_ref="opaque-ref",
        source_kind="user",
        finding_ids=("injection-1",),
        run_id="task-1",
        reason_code="security_findings_detected",
        metadata={"tenant_id": "tenant-1", "user_id": "user-1"},
    )
    event = PostgresAISLEventSink.to_input(source)
    assert event.threat_type == "PROMPT_INJECTION" and event.severity == "HIGH"
    assert event.evidence_refs == ("opaque-ref",) and "content" not in event.safe_attributes


@pytest.mark.asyncio
async def test_chat_gate_holds_when_postgres_security_audit_fails():
    from app.aisl.jailbreak.engine import AISLChatGate, JailbreakAssessment
    from app.aisl.jailbreak.safe_response import ResponseKind
    from app.aisl.types import AISLOutcome

    class BrokenSink:
        async def append(self, event):
            raise RuntimeError("database unavailable")

    class FakeEngine:
        async def assess(self, *args, **kwargs):
            return JailbreakAssessment(AISLOutcome.ALLOW, 0.0)

    gate = AISLChatGate(FakeEngine(), event_sink=BrokenSink())
    decision = await gate.screen_user_turn("hello", conversation_id="c1")
    assert decision.audit_failed is True
    assert decision.response.kind == ResponseKind.HOLD
    assert decision.response.tools_restricted is True


@pytest.mark.asyncio
async def test_aasf_denial_prevents_containment_action(db):
    aasf, wore = FakeOwner("DENIED"), FakeOwner("ACCEPTED")
    async with db() as s:
        row = await execute_incident_action(
            s,
            incident_id="i",
            action="PAUSE_TASK",
            adapters=IncidentAdapters(aasf=aasf, wore=wore),
            target_ref="task-1",
        )
        assert row.outcome == "DENIED"
        assert not wore.calls


@pytest.mark.asyncio
async def test_forensic_evidence_decrypts_and_access_is_audited(db):
    key = base64.urlsafe_b64encode(os.urandom(32)).decode()
    cipher = ForensicCipher(key, "kms-key-v1")
    async with db() as s:
        row = await store_forensic_evidence(
            s, incident_id="i", tenant_id="t", payload=b"evidence", retention_days=30, cipher=cipher
        )
        payload = await decrypt_forensic_evidence(
            s, incident_id="i", evidence_id=row.evidence_id, cipher=cipher, actor_user_id="admin-1"
        )
        assert payload == b"evidence"
        actions = (
            (await s.execute(__import__("sqlalchemy").select(AislIncidentAction))).scalars().all()
        )
        assert actions[-1].action_type == "VIEW_FORENSIC_EVIDENCE"


@pytest.mark.asyncio
async def test_review_samples_drive_quality_metrics_including_false_negatives(db):
    async with db() as s:
        event = await record_security_event(
            s,
            SecurityEventInput(
                source_component="AISL",
                threat_type="PROMPT_INJECTION",
                severity="HIGH",
                action_taken="blocked",
            ),
        )
        await record_detection_review(
            s,
            threat_type="PROMPT_INJECTION",
            review_label="TP",
            reviewer_user_id="admin-1",
            event_id=event.event_id,
        )
        await record_detection_review(
            s,
            threat_type="PROMPT_INJECTION",
            review_label="FN",
            reviewer_user_id="admin-1",
            evidence_ref="red-team-case-1",
        )
        await record_detection_review(
            s,
            threat_type="PROMPT_INJECTION",
            review_label="TN",
            reviewer_user_id="admin-1",
            evidence_ref="benign-case-1",
        )
        await s.flush()
        metrics = await monitoring_metrics(s, since=datetime.now(UTC) - timedelta(days=1))
        assert metrics["prompt_injection_detection_rate"] == 0.5
        assert metrics["false_negative_rate"] == 0.5
        assert metrics["false_positive_rate"] == 0.0


@pytest.mark.asyncio
async def test_false_negative_review_requires_evidence_reference(db):
    async with db() as s:
        with pytest.raises(ValueError):
            await record_detection_review(
                s, threat_type="PROMPT_INJECTION", review_label="FN", reviewer_user_id="admin-1"
            )


def test_aisl_event_forwards_tenant_correlation_and_survives_bad_ids():
    from types import SimpleNamespace

    from app.aisl.types import AISLOutcome

    ev = SimpleNamespace(
        outcome=AISLOutcome.QUARANTINE,
        reason_code="memory_poison_suspected",
        finding_ids=(),
        source_kind="memory",
        occurred_at=datetime.now(UTC).isoformat(),
        event_type="CONTENT_INSPECTION",
        run_id="bad id with spaces",
        content_ref="ref:1",
        policy_version="v 1",
        metadata={"tenant_id": "t-9", "user_id": "u-1", "trace_id": "x" * 500},
    )
    inp = PostgresAISLEventSink.to_input(ev)
    inp.validate()
    assert inp.tenant_id == "t-9" and inp.user_id == "u-1"
    assert inp.trace_id is None and inp.task_id is None and inp.policy_version is None
    assert inp.threat_type == "MEMORY_POISONING"
