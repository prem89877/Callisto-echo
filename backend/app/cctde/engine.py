"""Deterministic CCTDE pipeline around one untrusted LLM call."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Sequence
from datetime import UTC, datetime

from app.aasf.contracts import RiskLevel, SideEffect
from app.aasf.flows import flow_requires_human_approval
from app.aasf.risk import classify_action
from app.cctde.booking import MAX_AGE, resolve_booking
from app.cctde.contracts import (
    AUTHORITATIVE_SOURCES,
    CRITICAL_FIELDS,
    TRUSTED_SOURCES,
    Condition,
    Evidence,
    FieldValue,
    Outcome,
    PlanStatus,
    Provenance,
    Subtask,
    TaskSpecification,
)
from app.cctde.parsing import ContractError, LLMPlan, RawSubtask, parse_llm_output
from app.cctde.ports import BookingPort, ContextPort, LLMPort, ScreenPort
from app.umcs.identity import uuid7

# Inputs the application demands even if the model forgets to list them.
CANCELLATION_ACTIONS = frozenset({"final_cancellation", "non_refundable_booking_cancellation"})
ACTION_INPUTS = {
    "final_cancellation": ("booking_ref",),
    "non_refundable_booking_cancellation": ("booking_ref",),
    "bill_payment": ("consumer_number", "amount"),
    "payment_execution": ("amount",),
    "address_change": ("address",),
}
BOOKING_TYPES = frozenset({"flight", "hotel", "train", "order", "subscription"})
_NO_SIDE_EFFECT = frozenset({SideEffect.READ_ONLY, SideEffect.PRIVACY})


def has_side_effect(action: str) -> bool:
    return not set(classify_action(action).side_effects) <= _NO_SIDE_EFFECT


def _said_by_user(value: str, user_texts: Sequence[str]) -> bool:
    pattern = rf"(?<!\w){re.escape(value.casefold())}(?!\w)"
    return any(re.search(pattern, text.casefold()) for text in user_texts)


def can_prove(item: Evidence, name: str, now: datetime) -> bool:
    """Amounts change, so only a fresh authoritative source can prove one."""
    if name == "amount":
        return item.source in AUTHORITATIVE_SOURCES and now - item.observed_at <= MAX_AGE
    return item.source in TRUSTED_SOURCES


def ground_fields(
    plan: LLMPlan, evidence: Sequence[Evidence], user_texts: Sequence[str], now: datetime
) -> tuple[dict[str, FieldValue], list[str]]:
    """Recompute provenance; the model's label is only a claim."""
    by_id = {e.evidence_id: e for e in evidence}
    fields: dict[str, FieldValue] = {}
    findings: list[str] = []
    for entity in plan.entities:
        if entity.provenance is Provenance.UNKNOWN:
            continue
        if any(i not in by_id for i in entity.evidence_ids):
            raise ContractError("fabricated_evidence")
        proof = tuple(
            i
            for i in entity.evidence_ids
            if can_prove(by_id[i], entity.name, now)
            and by_id[i].fields.get(entity.name) == entity.value
        )
        if _said_by_user(entity.value, user_texts):
            provenance = Provenance.EXPLICIT
        elif proof:
            provenance = Provenance.TRUSTED_RETRIEVED
        else:
            # A critical value with no source is rejected unless it is honestly labelled
            # as inferred and backed by some cited evidence (e.g. UMCS memory).
            remembered = any(
                by_id[i].fields.get(entity.name) == entity.value for i in entity.evidence_ids
            )
            if entity.name in CRITICAL_FIELDS and not remembered:
                raise ContractError("fabricated_identifier")
            if entity.provenance is not Provenance.INFERRED:
                findings.append("provenance_downgraded")
            provenance = Provenance.INFERRED
        fields[entity.name] = FieldValue(entity.name, entity.value, provenance, proof)
    return fields, findings


def fill_from_context(
    name: str, evidence: Sequence[Evidence], now: datetime
) -> FieldValue | None:
    """Use trusted context only when it gives exactly one value."""
    hits = [e for e in evidence if can_prove(e, name, now) and e.fields.get(name)]
    if len({e.fields[name] for e in hits}) != 1:
        return None
    return FieldValue(
        name,
        hits[0].fields[name],
        Provenance.TRUSTED_RETRIEVED,
        tuple(e.evidence_id for e in hits),
    )


def _required_inputs(raw: RawSubtask) -> tuple[str, ...]:
    return tuple(dict.fromkeys((*ACTION_INPUTS.get(raw.action, ()), *raw.required_inputs)))


def _produced_upstream(raw: RawSubtask, by_key: dict[str, RawSubtask]) -> set[str]:
    """Names a read-only ancestor will produce at run time."""
    names: set[str] = set()
    stack, seen = list(raw.depends_on), set[str]()
    while stack:
        key = stack.pop()
        if key in seen:
            continue
        seen.add(key)
        parent = by_key[key]
        if not has_side_effect(parent.action):
            names.update(parent.produces)
        stack.extend(parent.depends_on)
    return names


def _idempotency_key(
    owner: str, task_id: str, flow: str, action: str, inputs: dict[str, str]
) -> str:
    """Stable across re-planning when a record identifier exists, so duplicates collide."""
    identified = bool(set(inputs) & (CRITICAL_FIELDS - {"amount"}))
    payload = json.dumps(
        [owner, None if identified else task_id, flow, action, inputs], sort_keys=True
    )
    return hashlib.sha256(payload.encode()).hexdigest()


def build_subtasks(
    plan: LLMPlan, fields: dict[str, FieldValue], *, owner_user_id: str, task_id: str
) -> tuple[Subtask, ...]:
    ids = {s.key: f"{task_id}:{n}" for n, s in enumerate(plan.subtasks, 1)}
    built: list[Subtask] = []
    for raw in plan.subtasks:
        risk = classify_action(raw.action)
        side_effect = has_side_effect(raw.action)
        approval = flow_requires_human_approval(raw.flow, raw.action) or risk.level in (
            RiskLevel.HIGH,
            RiskLevel.CRITICAL,
        )
        inputs = _required_inputs(raw)
        preconditions = [f"input_verified:{name}" for name in inputs]
        preconditions += [f"completed:{ids[d]}" for d in raw.depends_on]
        if approval:
            preconditions.append("aasf_permit_with_human_approval")
        elif side_effect:
            preconditions.append("aasf_permit")
        known = {name: fields[name].value for name in inputs if name in fields}
        built.append(
            Subtask(
                subtask_id=ids[raw.key],
                description=raw.description,
                flow=raw.flow,
                action=raw.action,
                required_inputs=inputs,
                depends_on=tuple(ids[d] for d in raw.depends_on),
                condition=Condition(ids[raw.condition[0]], raw.condition[1])
                if raw.condition
                else None,
                expected_output=raw.expected_output,
                preconditions=tuple(preconditions),
                verification_conditions=(
                    ("provider_or_ledger_confirms_result",)
                    if side_effect
                    else ("result_from_named_source",)
                ),
                risk_level=risk.level,
                risk_signals=tuple(dict.fromkeys((*risk.factors, *plan.risk_signals))),
                requires_human_approval=approval,
                side_effects=risk.side_effects,
                failure_handling="verify_external_state_before_retry"
                if side_effect
                else "retry_then_report_unavailable",
                retry_eligible=not side_effect,
                idempotency_key=_idempotency_key(
                    owner_user_id, task_id, raw.flow, raw.action, known
                )
                if side_effect
                else None,
            )
        )
    return tuple(built)


class CCTDEngine:
    def __init__(
        self,
        *,
        screen: ScreenPort,
        context: ContextPort,
        llm: LLMPort,
        bookings: BookingPort,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._screen = screen
        self._context = context
        self._llm = llm
        self._bookings = bookings
        self._clock = clock

    async def plan(
        self, *, owner_user_id: str, conversation_ref: str, command: str
    ) -> TaskSpecification:
        """``owner_user_id`` must come from the authenticated session, never from input."""
        task_id = str(uuid7())

        def stop(status: PlanStatus, code: str) -> TaskSpecification:
            return TaskSpecification(task_id=task_id, status=status, findings=(code,))

        if not owner_user_id or not command.strip():
            return stop(PlanStatus.REJECTED, "empty_input")
        try:
            if not await self._screen.is_allowed(owner_user_id=owner_user_id, text=command):
                return stop(PlanStatus.REJECTED, "input_blocked")
        except Exception:  # fail closed
            return stop(PlanStatus.REJECTED, "screen_unavailable")
        try:
            context = await self._context.retrieve(
                owner_user_id=owner_user_id, conversation_ref=conversation_ref, command=command
            )
            evidence = tuple(e for e in context.evidence if e.owner_user_id == owner_user_id)
            user_texts = (*context.recent_user_turns, command)
            raw = await self._llm.complete_plan(
                command=command, user_turns=context.recent_user_turns, evidence=evidence
            )
        except Exception:
            return stop(PlanStatus.VERIFICATION_UNAVAILABLE, "dependency_unavailable")
        try:
            plan = parse_llm_output(raw)
            fields, findings = ground_fields(plan, evidence, user_texts, self._clock())
        except ContractError as exc:
            return stop(PlanStatus.REJECTED, exc.code)

        outcome: Outcome | None = None
        questions: list[str] = []
        status: PlanStatus | None = None
        if any(s.action in CANCELLATION_ACTIONS for s in plan.subtasks):
            stated = fields.get("booking_ref")
            kind = fields.get("booking_type")
            try:
                lookup = await self._bookings.lookup(owner_user_id=owner_user_id)
            except Exception:
                return stop(PlanStatus.VERIFICATION_UNAVAILABLE, "booking_lookup_failed")
            # Only a reference the user actually said may narrow the search.
            resolution = resolve_booking(
                lookup,
                owner_user_id=owner_user_id,
                now=self._clock(),
                booking_ref=stated.value
                if stated and stated.provenance is Provenance.EXPLICIT
                else None,
                booking_type=kind.value
                if kind and kind.value.casefold() in BOOKING_TYPES
                else None,
            )
            outcome = resolution.outcome
            fields.pop("booking_ref", None)  # only a verified record may supply it
            if outcome is Outcome.ONE_ACTIVE:
                fields["booking_ref"] = FieldValue(
                    "booking_ref",
                    resolution.candidates[0].booking_ref,
                    Provenance.TRUSTED_RETRIEVED,
                    ("booking_lookup",),
                )
            elif outcome is Outcome.MULTIPLE_ACTIVE:
                refs = ", ".join(r.booking_ref for r in resolution.candidates)
                questions.append(f"choose_booking: {refs}")
                status = PlanStatus.NEEDS_CLARIFICATION
            elif outcome is Outcome.STATUS_UNAVAILABLE:
                status = PlanStatus.VERIFICATION_UNAVAILABLE
            else:
                status = PlanStatus.NOTHING_TO_DO

        missing: list[str] = []
        by_key = {s.key: s for s in plan.subtasks}
        for sub in plan.subtasks:
            produced = _produced_upstream(sub, by_key)
            for name in _required_inputs(sub):
                current = fields.get(name)
                usable = current is not None and not (
                    has_side_effect(sub.action) and current.provenance is Provenance.INFERRED
                )
                if usable or name in produced:
                    continue
                # booking_ref of a cancellation comes only from the lookup above.
                if name == "booking_ref" and sub.action in CANCELLATION_ACTIONS:
                    continue
                found = fill_from_context(name, evidence, self._clock())
                if found:
                    fields[name] = found
                elif name not in missing:
                    missing.append(name)

        questions += [f"provide: {name}" for name in missing]
        questions += [f"clarify: {item}" for item in plan.ambiguities]
        if status is None:
            if not plan.subtasks:
                status = PlanStatus.NOTHING_TO_DO
            elif questions:
                status = PlanStatus.NEEDS_CLARIFICATION
            else:
                status = PlanStatus.READY_FOR_AUTHORIZATION
        # Subtasks are released only for a ready plan, so nothing partial can be executed.
        subtasks = (
            build_subtasks(plan, fields, owner_user_id=owner_user_id, task_id=task_id)
            if status is PlanStatus.READY_FOR_AUTHORIZATION
            else ()
        )
        return TaskSpecification(
            task_id=task_id,
            status=status,
            intent=plan.intent,
            language=plan.language,
            fields=tuple(fields.values()),
            subtasks=subtasks,
            missing=tuple(missing),
            questions=tuple(questions),
            booking_outcome=outcome,
            findings=tuple(findings),
        )
